package discovery

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

func TestNormalizeFeedHost(t *testing.T) {
	cases := []struct {
		raw  string
		want string
		ok   bool
	}{
		{"Example.COM", "example.com", true},
		{"\uFEFF  https://BÜCHER.DE:443/path?a=1 # inline comment", "xn--bcher-kva.de", true},
		{"http://Sub.Example.Org:8080/a/b // trailing comment", "sub.example.org", true},
		{"example.net:8443/foo", "example.net", true},
		{"example.net/bar/baz", "example.net", true},
		{"EXAMPLE.NET.", "example.net", true},
		{"пример.рф", "xn--e1afmkfd.xn--p1ai", true},
		{"тест.москва", "xn--e1aybc.xn--80adxhks", true},
		{"domain:foo.example.org", "foo.example.org", true},
		{"full:bar.example.org", "bar.example.org", true},
		{"DOMAIN-SUFFIX,baz.example.org,DIRECT", "baz.example.org", true},
		{"DOMAIN-FULL,qux.example.org", "qux.example.org", true},
		{"DOMAIN,exact.example.org", "exact.example.org", true},

		// Reject invalid names, IPs, wildcards, comments, non-domain rules.
		{"", "", false},
		{"# comment", "", false},
		{"// comment", "", false},
		{"*.example.com", "", false},
		{"*example.com", "", false},
		{"a.*.example.com", "", false},
		{".example.com", "", false},
		{"example.com..", "", false},
		{"bad..example.com", "", false},
		{"-bad.example.com", "", false},
		{"1.2.3.4", "", false},
		{"127.0.0.1:8080", "", false},
		{"http://192.168.1.1/login", "", false},
		{"2001:db8::1", "", false},
		{"[2001:db8::1]:443", "", false},
		{"https://[2001:db8::1]:443/path", "", false},
		{"https://user:pass@example.com/path", "", false},
		{"example.com:99999", "", false},
		{"localhost", "", false},
		{"service.local", "", false},
		{"host.internal", "", false},
		{"com", "", false},
		{"IP-CIDR,1.2.3.0/24", "", false},
		{"regexp:^foo\\.bar$", "", false},
		{"keyword:yandex", "", false},
	}

	for _, tc := range cases {
		got, ok := normalizeFeedHost(tc.raw)
		if ok != tc.ok || got != tc.want {
			t.Errorf("normalizeFeedHost(%q) = (%q, %v), want (%q, %v)", tc.raw, got, ok, tc.want, tc.ok)
		}
	}
}

func TestDiscoverFeedsDATAndDeduplication(t *testing.T) {
	dir := t.TempDir()
	p := func(name string) string { return filepath.Join(dir, name) }
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(p(name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}

	datBytes, err := proto.Marshal(&router.GeoSiteList{
		Entry: []*router.GeoSite{
			{
				CountryCode: "RU",
				Domain: []*router.Domain{
					{Type: router.Domain_RootDomain, Value: "covered.net"},
					{Type: router.Domain_Full, Value: "exact.org"},
				},
			},
			{
				CountryCode: "BLOCK",
				Domain: []*router.Domain{
					{Type: router.Domain_RootDomain, Value: "blocked.org"},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	write("geosite_RU.dat", datBytes)

	// Feed A: mix of 18 compact suffixes (ASCII + IDN), exclusions, covered, invalid, and candidates.
	feedA := strings.Join([]string{
		"# Feed A header",
		"",
		"zeta.example.org",
		"https://SHARED.NET:443/path # dup across feeds",
		"shared.net",      // intra-feed duplicate
		"sub.exact.org",   // NOT covered by full:exact.org
		"exact.org",       // covered by full:exact.org
		"sub.covered.net", // covered by domain:covered.net
		"sub.blocked.org", // covered by BLOCK
		"4pda.to",
		"forum.4pda.to",
		"habr.com",
		"sub.habr.com",
		"icq.com",
		"gosuslugi.app",
		"site.ru",
		"site.su",
		"site.by",
		"site.kz",
		"пример.рф",
		"тест.бел",
		"тест.москва",
		"тест.онлайн",
		"app.moscow",
		"app.tatar",
		"cloud.yandex",
		"id.sber",
		"*.wildcard.org",
		"192.0.2.1",
		"bad..host",
	}, "\n") + "\n"
	write("feed_a.lst", []byte(feedA))

	// Feed B: overlaps on shared.net, adds alpha.example.org and IDN non-RU candidate.
	feedB := strings.Join([]string{
		"alpha.example.org",
		"shared.net",
		"BÜCHER.de",
		"news.xn--80ao21a", // .қаз (one of 18 TLDs)
		"site.xn--p1acf",   // .рус
		"site.xn--d1acj3b", // .дети
		"site.xn--c1avg",   // .орг
		"site.xn--j1aef",   // .ком
		"site.xn--80aswg",  // .сайт
	}, "\n") + "\n"
	write("feed_b.lst", []byte(feedB))

	outJSONL := p("candidates.jsonl")
	reportMD := p("report.md")
	args := []string{
		"--feed", "feed_b=" + p("feed_b.lst"),
		"--feed", "feed_a=" + p("feed_a.lst"),
		"--current-geosite", p("geosite_RU.dat"),
		"--out-jsonl", outJSONL,
		"--report-md", reportMD,
	}
	if err := testDiscoverFeedsCommand(args); err != nil {
		t.Fatalf("discoverFeedsCommand failed: %v", err)
	}

	rawJSONL, err := os.ReadFile(outJSONL)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawJSONL)), "\n")
	var got []importedCandidate
	for _, line := range lines {
		var rec importedCandidate
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid JSONL line %q: %v", line, err)
		}
		got = append(got, rec)
	}

	want := []importedCandidate{
		{Domain: "alpha.example.org", Source: "feed_b", AppID: "", Evidence: "discover-feeds:feed_b"},
		{Domain: "shared.net", Source: "feed_a,feed_b", AppID: "", Evidence: "discover-feeds:feed_a,feed_b"},
		{Domain: "sub.exact.org", Source: "feed_a", AppID: "", Evidence: "discover-feeds:feed_a"},
		{Domain: "xn--bcher-kva.de", Source: "feed_b", AppID: "", Evidence: "discover-feeds:feed_b"},
		{Domain: "zeta.example.org", Source: "feed_a", AppID: "", Evidence: "discover-feeds:feed_a"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("candidates mismatch:\n got: %+v\nwant: %+v", got, want)
	}

	// Verify report markdown contains key metrics and per-source rows.
	reportBytes, err := os.ReadFile(reportMD)
	if err != nil {
		t.Fatal(err)
	}
	report := string(reportBytes)
	for _, snippet := range []string{
		"Filtered by 18 compact RU-family TLDs: **18**",
		"Filtered by project exclusions: **6**",
		"Already covered by current geosite: **3**",
		"Final unique new candidates: **5**",
		"| `feed_a` |",
		"| `feed_b` |",
	} {
		if !strings.Contains(report, snippet) {
			t.Errorf("report missing %q:\n%s", snippet, report)
		}
	}

	// Verify output JSONL is directly compatible with import-candidates.
	write("reviews.tsv", []byte(""))
	importArgs := []string{
		"-input", outJSONL,
		"-queue", p("queue.tsv"),
		"-dat", p("geosite_RU.dat"),
		"-reviews", p("reviews.tsv"),
	}
	if err := candidateIntakeCommand("import-candidates", importArgs); err != nil {
		t.Fatalf("import-candidates rejected discover-feeds JSONL: %v", err)
	}
	rows, err := readDiscoveryTSV(p("queue.tsv"))
	if err != nil || len(rows) != len(want) {
		t.Fatalf("imported queue mismatch: len=%d err=%v", len(rows), err)
	}

	// Verify DAT file was never modified.
	afterDAT, err := os.ReadFile(p("geosite_RU.dat"))
	if err != nil || !bytes.Equal(datBytes, afterDAT) {
		t.Fatal("geosite DAT was modified")
	}
}

func TestDiscoverFeedsTextCoverage(t *testing.T) {
	dir := t.TempDir()
	p := func(name string) string { return filepath.Join(dir, name) }
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(p(name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}

	write("ru.txt", strings.Join([]string{
		"# local ru coverage",
		"domain:covered-root.org",
		"full:exact-only.org",
		"DOMAIN-SUFFIX,suffix-rule.net",
		"DOMAIN-FULL,full-rule.net",
		"bare-root.io",
	}, "\n")+"\n")

	write("feed.txt", strings.Join([]string{
		"covered-root.org",
		"a.covered-root.org",
		"exact-only.org",
		"sub.exact-only.org", // should pass
		"a.suffix-rule.net",
		"full-rule.net",
		"sub.full-rule.net", // should pass
		"deep.bare-root.io",
		"fresh-domain.org", // should pass
	}, "\n")+"\n")

	outJSONL := p("out.jsonl")
	err := testDiscoverFeedsCommand([]string{
		"--feed", "local_feed=" + p("feed.txt"),
		"--current-geosite", p("ru.txt"),
		"--out-jsonl", outJSONL,
	})
	if err != nil {
		t.Fatalf("discoverFeedsCommand with text coverage failed: %v", err)
	}

	raw, err := os.ReadFile(outJSONL)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	var domains []string
	for _, line := range lines {
		var rec importedCandidate
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		domains = append(domains, rec.Domain)
	}
	want := []string{"fresh-domain.org", "sub.exact-only.org", "sub.full-rule.net"}
	if !reflect.DeepEqual(domains, want) {
		t.Fatalf("got domains %v, want %v", domains, want)
	}
}

func TestDiscoverFeedsDefaultsAndValidation(t *testing.T) {
	if len(defaultDiscoverFeeds) != 3 {
		t.Fatalf("expected 3 default feeds, got %d", len(defaultDiscoverFeeds))
	}
	wantDefaults := map[string]string{
		"itdog_outside":     "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Russia/outside-raw.lst",
		"hxehex_whitelist":  "https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/main/whitelist.txt",
		"golukon_ru_inside": "https://raw.githubusercontent.com/golukon/domains-only-russia/main/ru-available-only-inside",
	}
	for _, spec := range defaultDiscoverFeeds {
		if wantDefaults[spec.Name] != spec.Target {
			t.Errorf("default feed %s = %q, want %q", spec.Name, spec.Target, wantDefaults[spec.Name])
		}
	}

	dir := t.TempDir()
	ruPath := filepath.Join(dir, "ru.txt")
	if err := os.WriteFile(ruPath, []byte("domain:example.org\n"), 0600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "out.jsonl")

	// Missing feeds
	if err := testDiscoverFeedsCommand([]string{"--current-geosite", ruPath, "--out-jsonl", outPath}); err == nil {
		t.Error("expected error when no feeds supplied")
	}
	// Malformed --feed
	if err := testDiscoverFeedsCommand([]string{"--feed", "missing_equals", "--current-geosite", ruPath, "--out-jsonl", outPath}); err == nil {
		t.Error("expected error for malformed --feed")
	}
	// Duplicate feed names
	if err := testDiscoverFeedsCommand([]string{"--feed", "dup=" + ruPath, "--feed", "dup=" + ruPath, "--current-geosite", ruPath, "--out-jsonl", outPath}); err == nil {
		t.Error("expected error for duplicate feed name")
	}
	// Output aliasing input
	if err := testDiscoverFeedsCommand([]string{"--feed", "f=" + ruPath, "--current-geosite", ruPath, "--out-jsonl", ruPath}); err == nil {
		t.Error("expected error when --out-jsonl aliases input")
	}
}

func TestDiscoverFeedsSkipsFailedFeedAndContinues(t *testing.T) {
	dir := t.TempDir()
	coverage := filepath.Join(dir, "ru.txt")
	good := filepath.Join(dir, "good.txt")
	out := filepath.Join(dir, "out.jsonl")
	report := filepath.Join(dir, "report.md")
	if err := os.WriteFile(coverage, []byte("domain:existing.ru\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(good, []byte("candidate.org\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := testDiscoverFeedsCommand([]string{
		"--feed", "failed=" + filepath.Join(dir, "missing.txt"),
		"--feed", "good=" + good,
		"--current-geosite", coverage,
		"--out-jsonl", out,
		"--report-md", report,
	})
	if err != nil {
		t.Fatalf("failed feed should not abort discovery: %v", err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"domain":"candidate.org"`) || strings.Contains(string(raw), "failed") {
		t.Fatalf("unexpected candidates after feed failure: %s", raw)
	}
	md, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(md), "feed failed failed") {
		t.Fatalf("report did not include per-feed warning: %s", md)
	}
}

func TestDiscoverFeedsReturnsErrorWhenAllFeedsFail(t *testing.T) {
	dir := t.TempDir()
	coverage := filepath.Join(dir, "ru.txt")
	if err := os.WriteFile(coverage, []byte("domain:existing.ru\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := testDiscoverFeedsCommand([]string{
		"--feed", "missing_a=" + filepath.Join(dir, "missing-a.txt"),
		"--feed", "missing_b=" + filepath.Join(dir, "missing-b.txt"),
		"--current-geosite", coverage,
		"--out-jsonl", filepath.Join(dir, "out.jsonl"),
	})
	if err == nil || !strings.Contains(err.Error(), "all configured feeds failed") {
		t.Fatalf("expected explicit all-feeds-failed error, got %v", err)
	}
}
