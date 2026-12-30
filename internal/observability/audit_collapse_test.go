package observability

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestAuditCollapseGroupingAndThreshold(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "ru.txt")
	content := strings.Join([]string{
		"# comment",
		"full:a.alpha.com",
		"full:b.alpha.com",
		"full:c.alpha.com",
		"full:d.alpha.com",
		"full:e.alpha.com",
		"full:e.alpha.com", // duplicate should not inflate count
		"full:a.below.com",
		"full:b.below.com",
		"full:c.below.com",
		"full:d.below.com",
		"full:d.below.com", // duplicate still only 4 unique hosts
		"",
	}, "\n")
	if err := os.WriteFile(input, []byte(content), 0o644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	report, err := runAuditCollapse(auditCollapseOptions{
		Input:         input,
		MinSubdomains: 5,
	})
	if err != nil {
		t.Fatalf("runAuditCollapse failed: %v", err)
	}

	if report.Summary.TotalFullRules != 11 {
		t.Fatalf("TotalFullRules = %d, want 11", report.Summary.TotalFullRules)
	}
	if report.Summary.UniqueFullHosts != 9 {
		t.Fatalf("UniqueFullHosts = %d, want 9", report.Summary.UniqueFullHosts)
	}
	if len(report.Candidates) != 1 {
		t.Fatalf("len(Candidates) = %d, want 1 (%+v)", len(report.Candidates), report.Candidates)
	}

	c := report.Candidates[0]
	if c.ETLD1 != "alpha.com" || c.FullCount != 5 || c.LinesSaved != 4 {
		t.Fatalf("unexpected candidate: %+v", c)
	}
	wantHosts := []string{"a.alpha.com", "b.alpha.com", "c.alpha.com", "d.alpha.com", "e.alpha.com"}
	if !reflect.DeepEqual(c.Hosts, wantHosts) {
		t.Fatalf("Hosts = %v, want %v", c.Hosts, wantHosts)
	}
	if report.Summary.TotalLinesSaved != 4 {
		t.Fatalf("TotalLinesSaved = %d, want 4", report.Summary.TotalLinesSaved)
	}
}

func TestAuditCollapseSkipsExistingDomainAndRegionalSuffixes(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "ru.txt")
	content := strings.Join([]string{
		"domain:covered.com",
		"full:a.covered.com",
		"full:b.covered.com",
		"full:c.covered.com",
		"full:d.covered.com",
		"full:e.covered.com",
		// Regional suffixes (18 compact roots) must be skipped.
		"full:a.regional.ru",
		"full:b.regional.ru",
		"full:c.regional.ru",
		"full:d.regional.ru",
		"full:e.regional.ru",
		"full:a.service.sber",
		"full:b.service.sber",
		"full:c.service.sber",
		"full:d.service.sber",
		"full:e.service.sber",
		// Eligible candidate.
		"full:a.eligible.net",
		"full:b.eligible.net",
		"full:c.eligible.net",
		"full:d.eligible.net",
		"full:e.eligible.net",
	}, "\n")
	if err := os.WriteFile(input, []byte(content), 0o644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	report, err := runAuditCollapse(auditCollapseOptions{
		Input:         input,
		MinSubdomains: 5,
	})
	if err != nil {
		t.Fatalf("runAuditCollapse failed: %v", err)
	}

	if report.Summary.SkippedAlreadyCovered != 5 {
		t.Fatalf("SkippedAlreadyCovered = %d, want 5", report.Summary.SkippedAlreadyCovered)
	}
	if report.Summary.SkippedRegionalTLD != 10 {
		t.Fatalf("SkippedRegionalTLD = %d, want 10", report.Summary.SkippedRegionalTLD)
	}
	if len(report.Candidates) != 1 || report.Candidates[0].ETLD1 != "eligible.net" {
		t.Fatalf("Candidates = %+v, want only eligible.net", report.Candidates)
	}
}

func TestAuditCollapseFiltersSharedPlatformsAndDenylist(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "ru.txt")
	denylist := filepath.Join(dir, "shared-denylist.txt")

	if err := os.WriteFile(denylist, []byte("# extra shared hostings\ncustom-cloud.example\n"), 0o644); err != nil {
		t.Fatalf("write denylist: %v", err)
	}

	var lines []string
	addFive := func(suffix string) {
		for _, sub := range []string{"a", "b", "c", "d", "e"} {
			lines = append(lines, "full:"+sub+"."+suffix)
		}
	}
	// Built-in shared platforms (including PSL private suffixes).
	addFive("org.github.io")
	addFive("s3.amazonaws.com")
	addFive("tenant.amazonaws.com")
	addFive("bucket.storage.googleapis.com")
	addFive("site.pages.dev")
	addFive("cdn.cloudfront.net")
	addFive("app.vercel.app")
	addFive("shop.tilda.ws")
	// Project exclusions.
	addFive("4pda.to")
	addFive("habr.com")
	// External --shared-denylist entry.
	addFive("custom-cloud.example")
	// Genuine candidate that should survive.
	addFive("genuine-corp.org")

	if err := os.WriteFile(input, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	report, err := runAuditCollapse(auditCollapseOptions{
		Input:          input,
		MinSubdomains:  5,
		SharedDenylist: denylist,
	})
	if err != nil {
		t.Fatalf("runAuditCollapse failed: %v", err)
	}

	if len(report.Candidates) != 1 {
		t.Fatalf("len(Candidates) = %d, want 1 (%+v)", len(report.Candidates), report.Candidates)
	}
	if report.Candidates[0].ETLD1 != "genuine-corp.org" {
		t.Fatalf("Candidate = %q, want genuine-corp.org", report.Candidates[0].ETLD1)
	}
	if report.Summary.SkippedSharedPlatform != 55 {
		t.Fatalf("SkippedSharedPlatform = %d, want 55", report.Summary.SkippedSharedPlatform)
	}
}

func TestAuditCollapseDeterministicSortingAndOutputs(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "ru.txt")
	outJSON := filepath.Join(dir, "out", "collapse.json")
	reportMD := filepath.Join(dir, "out", "collapse.md")

	lines := []string{
		// zebra.com: 5 hosts
		"full:5.zebra.com", "full:4.zebra.com", "full:3.zebra.com", "full:2.zebra.com", "full:1.zebra.com",
		// alpha.com: 5 hosts (tie with zebra.com -> alpha.com first)
		"full:e.alpha.com", "full:d.alpha.com", "full:c.alpha.com", "full:b.alpha.com", "full:a.alpha.com",
		// mega.org: 7 hosts (highest count -> first overall)
		"full:7.mega.org", "full:6.mega.org", "full:5.mega.org", "full:4.mega.org", "full:3.mega.org", "full:2.mega.org", "full:1.mega.org",
	}
	if err := os.WriteFile(input, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatalf("write input: %v", err)
	}

	err := AuditCollapseCommand([]string{
		"--input", input,
		"--min-subdomains", "5",
		"--out-json", outJSON,
		"--report-md", reportMD,
	})
	if err != nil {
		t.Fatalf("auditCollapseCommand failed: %v", err)
	}

	rawJSON, err := os.ReadFile(outJSON)
	if err != nil {
		t.Fatalf("read out-json: %v", err)
	}
	var got auditCollapseReport
	if err := json.Unmarshal(rawJSON, &got); err != nil {
		t.Fatalf("unmarshal out-json: %v", err)
	}

	if len(got.Candidates) != 3 {
		t.Fatalf("len(Candidates) = %d, want 3", len(got.Candidates))
	}
	wantOrder := []struct {
		etld1 string
		count int
		saved int
	}{
		{"mega.org", 7, 6},
		{"alpha.com", 5, 4},
		{"zebra.com", 5, 4},
	}
	for i, want := range wantOrder {
		c := got.Candidates[i]
		if c.ETLD1 != want.etld1 || c.FullCount != want.count || c.LinesSaved != want.saved {
			t.Fatalf("candidate[%d] = %+v, want %+v", i, c, want)
		}
	}
	if len(got.Candidates[0].Samples) != 5 || got.Candidates[0].Samples[0] != "1.mega.org" {
		t.Fatalf("unexpected mega.org samples: %v", got.Candidates[0].Samples)
	}

	rawMD, err := os.ReadFile(reportMD)
	if err != nil {
		t.Fatalf("read report-md: %v", err)
	}
	md := string(rawMD)
	idxMega := strings.Index(md, "| `mega.org` | 7 | 6 |")
	idxAlpha := strings.Index(md, "| `alpha.com` | 5 | 4 |")
	idxZebra := strings.Index(md, "| `zebra.com` | 5 | 4 |")
	if idxMega < 0 || idxAlpha < 0 || idxZebra < 0 {
		t.Fatalf("markdown missing expected rows:\n%s", md)
	}
	if !(idxMega < idxAlpha && idxAlpha < idxZebra) {
		t.Fatalf("markdown rows out of order:\n%s", md)
	}
	if !strings.Contains(md, "(+2 more)") {
		t.Fatalf("expected truncated sample indicator (+2 more) in markdown:\n%s", md)
	}
}

func TestAuditCollapseValidationErrors(t *testing.T) {
	if err := AuditCollapseCommand([]string{"--min-subdomains", "0"}); err == nil {
		t.Fatal("expected error for --min-subdomains 0")
	}
	if err := AuditCollapseCommand([]string{"--input", filepath.Join(t.TempDir(), "missing.txt")}); err == nil {
		t.Fatal("expected error for missing --input file")
	}
	dir := t.TempDir()
	input := filepath.Join(dir, "ru.txt")
	if err := os.WriteFile(input, []byte("full:a.example.com\n"), 0o644); err != nil {
		t.Fatalf("write input: %v", err)
	}
	if err := AuditCollapseCommand([]string{"--input", input, "--shared-denylist", filepath.Join(dir, "missing-deny.txt")}); err == nil {
		t.Fatal("expected error for missing --shared-denylist file")
	}
}

func TestAuditCollapseApplyPreservesUnrelatedLinesAndIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "ru.txt")
	assertions := filepath.Join(dir, "assertions.json")
	content := "# before\nfull:a.alpha.example # moved comment\n\nfull:b.alpha.example\nfull:c.alpha.example\nfull:d.alpha.example\nfull:e.alpha.example\nfull:outside.other.example\n# after\n"
	if err := os.WriteFile(input, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(assertions, []byte(`{"must_not_match_ru":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	opts := auditCollapseOptions{Input: input, MinSubdomains: 5, Apply: true, Assertions: assertions, MaxCollapse: 5}
	report, err := runAuditCollapse(opts)
	if err != nil {
		t.Fatal(err)
	}
	if report.Summary.AppliedRoots != 1 || report.Summary.AppliedLinesSaved != 4 {
		t.Fatalf("applied=%d saved=%d", report.Summary.AppliedRoots, report.Summary.AppliedLinesSaved)
	}
	got, err := os.ReadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	want := "# before\ndomain:alpha.example # moved comment\n\nfull:outside.other.example\n# after\n"
	if string(got) != want {
		t.Fatalf("collapsed input:\n%q\nwant:\n%q", got, want)
	}
	second, err := runAuditCollapse(opts)
	if err != nil {
		t.Fatal(err)
	}
	if second.Summary.AppliedRoots != 0 {
		t.Fatalf("second run applied roots=%d, want 0", second.Summary.AppliedRoots)
	}
	got2, _ := os.ReadFile(input)
	if string(got2) != want {
		t.Fatalf("second run changed input: %q", got2)
	}
}

func TestAuditCollapseApplyProtectsAssertionsAndEnforcesCap(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "ru.txt")
	assertions := filepath.Join(dir, "assertions.json")
	var lines []string
	for _, root := range []string{"protected.example", "a-first.example", "b-second.example"} {
		for _, sub := range []string{"a", "b", "c", "d", "e"} {
			lines = append(lines, "full:"+sub+"."+root)
		}
	}
	if err := os.WriteFile(input, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(assertions, []byte(`{"must_not_match_ru":["api.protected.example"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	report, err := runAuditCollapse(auditCollapseOptions{Input: input, MinSubdomains: 5, Apply: true, Assertions: assertions, MaxCollapse: 1})
	if err != nil {
		t.Fatal(err)
	}
	if report.Summary.AppliedRoots != 1 || report.Summary.SkippedAssertionRoots != 1 {
		t.Fatalf("applied=%d skipped=%d", report.Summary.AppliedRoots, report.Summary.SkippedAssertionRoots)
	}
	got, err := os.ReadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "domain:protected.example") {
		t.Fatal("protected root was collapsed")
	}
	if strings.Count(string(got), "domain:") != 1 {
		t.Fatalf("expected one capped domain rule, got:\n%s", got)
	}
	if strings.Count(string(got), "full:") != 10 {
		t.Fatalf("expected ten full rules to remain, got %d", strings.Count(string(got), "full:"))
	}
}

func TestAuditCollapseSynchronizesApprovedManifest(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "ru.txt")
	manifest := filepath.Join(dir, "approved.txt")
	lines := []string{"# approved rules", "full:a.example.com", "full:b.example.com", "full:c.example.com", "full:d.example.com", "full:e.example.com"}
	if err := os.WriteFile(input, []byte(strings.Join(lines, "\n")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifest, []byte("# manifest\nfull:a.example.com\nfull:b.example.com\nfull:c.example.com\nfull:d.example.com\nfull:e.example.com\n"), 0644); err != nil {
		t.Fatal(err)
	}
	report, err := runAuditCollapse(auditCollapseOptions{Input: input, MinSubdomains: 5, Apply: true, Assertions: "", MaxCollapse: 1, ApprovedManifest: manifest})
	if err != nil {
		t.Fatal(err)
	}
	if report.Summary.AppliedRoots != 1 {
		t.Fatalf("applied roots=%d", report.Summary.AppliedRoots)
	}
	got, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "# manifest\ndomain:example.com\n" {
		t.Fatalf("unexpected approved manifest:\n%s", got)
	}
}
