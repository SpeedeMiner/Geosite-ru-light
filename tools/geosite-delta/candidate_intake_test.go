package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

func TestCandidateHostAndSignals(t *testing.T) {
	for raw, want := range map[string]string{
		"https://BÜCHER.de:443/path": "xn--bcher-kva.de",
		"EXAMPLE.COM.:8443":          "example.com",
		"https://user@example.com":   "", "127.0.0.1": "",
		"bad..com": "", "https://example.com:99999": "", "*.example.com": "",
	} {
		if got := candidateHost(raw); got != want {
			t.Errorf("%q: %q want %q", raw, got, want)
		}
	}
	table := endpointASNTable{{netip.MustParsePrefix("8.8.8.0/24"), endpointASNRow{ASN: 100, Country: "RU", Verified: true, Source: "fixture"}}}
	tags := candidateTags("example.com", []string{"a.yccdn.ru."}, []string{"ns.reg.ru."}, []string{"8.8.8.8"}, table, nil, nil)
	if strings.Join(tags, ",") != "non_ru_tld_in_ru_asn,ru_cdn_cname,ru_dns_ns" {
		t.Fatal(tags)
	}
	for _, host := range []string{"example.ru", "example.xn--p1ai", "example.su"} {
		if got := candidateTags(host, []string{"notqrator.net"}, []string{"reg.ru.evil.net"}, []string{"8.8.8.8"}, table, nil, nil); len(got) != 0 {
			t.Errorf("%s: %v", host, got)
		}
	}
	table[0].row.Verified = false
	if got := candidateTags("example.com", nil, nil, []string{"8.8.8.8"}, table, nil, nil); len(got) != 0 {
		t.Fatal(got)
	}
	policy := map[string][2]string{"AS123": {"CORE_CORPORATE", "group"}}
	prefixes := []asnPrefix{{Prefix: netip.MustParsePrefix("8.8.8.0/24"), Origins: []string{"AS123"}}}
	if got := candidateTags("example.com", nil, nil, []string{"8.8.8.8"}, nil, policy, prefixes); len(got) != 1 {
		t.Fatal(got)
	}
	prefixes[0].Origins = append(prefixes[0].Origins, "AS456")
	if got := candidateTags("example.com", nil, nil, []string{"8.8.8.8"}, nil, policy, prefixes); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestCandidateImportQueue(t *testing.T) {
	dir := t.TempDir()
	path := func(s string) string { return filepath.Join(dir, s) }
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path(name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	dat, err := proto.Marshal(&router.GeoSiteList{Entry: []*router.GeoSite{
		{CountryCode: "RU", Domain: []*router.Domain{{Type: router.Domain_RootDomain, Value: "covered.net"}}},
		{CountryCode: "BLOCK", Domain: []*router.Domain{{Type: router.Domain_Full, Value: "blocked.net"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	write("published.dat", dat)
	write("reviews.tsv", []byte("held.net\thold\tproof needed\nrejected.net\treject\tconfirmed unrelated\n"))
	write("denylist.txt", []byte("denied.net\n"))
	write("queue.tsv", []byte("domain\tsignals\tseeds\tevidence\tpublic_dns_ips\tmatched_core_asns\tmatched_core_groups\tdns_checked\n"+
		"covered.net\told\tseed\tcovered\t\t\t\tno\n"+
		"sub.covered.net\told\tseed\tcovered child\t\t\t\tno\n"+
		"held.net\told\tseed\tmanual hold\t\t\t\tno\n"+
		"rejected.net\told\tseed\tmanual reject\t\t\t\tno\n"+
		"sub.denied.net\told\tseed\tshared infra\t\t\t\tno\n"+
		"sub.expressvpn.com\told\tseed\tretired\t\t\t\tno\n"+
		"blocked.net\told\tseed\tBLOCK is not RU coverage\t\t\t\tno\n"))
	write("input.jsonl", []byte(
		`{"domain":"https://BÜCHER.de:443/x","source":"android_apk","app_id":"app","evidence":"manifest"}`+"\n"+
			`{"domain":"xn--bcher-kva.de","source":"sni","evidence":"capture"}`+"\n"+
			`{"domain":"sub.covered.net","source":"sni","evidence":"x"}`+"\n"+
			`{"domain":"held.net","source":"sni","evidence":"x"}`+"\n"+
			`{"domain":"blocked.net","source":"sni","evidence":"x"}`+"\n"+
			"{broken\n"+`{"domain":"bad..net","source":"sni","evidence":"x"}`+"\n"))
	args := []string{"-input", path("input.jsonl"), "-queue", path("queue.tsv"), "-dat", path("published.dat"), "-reviews", path("reviews.tsv"), "-denylist", path("denylist.txt")}
	if err := candidateIntakeCommand("import-candidates", args); err != nil {
		t.Fatal(err)
	}
	if err := candidateIntakeCommand("import-candidates", args); err != nil {
		t.Fatal(err)
	}
	rows, err := readDiscoveryTSV(path("queue.tsv"))
	if err != nil || len(rows) != 2 || rows[0].Domain != "xn--bcher-kva.de" || rows[1].Domain != "blocked.net" ||
		!strings.Contains(rows[0].Evidence, "android_apk") || !strings.Contains(rows[0].Evidence, "capture") {
		t.Fatalf("%+v %v", rows, err)
	}
	after, err := os.ReadFile(path("published.dat"))
	if err != nil || !bytes.Equal(dat, after) {
		t.Fatal("published DAT changed")
	}
}

func TestAppendCandidateEvidenceDeduplicatesSourceDomain(t *testing.T) {
	first, _ := json.Marshal(importedCandidate{Domain: "example.com", Source: "discover-apk", AppID: "old-app", Evidence: "old"})
	updated, _ := json.Marshal(importedCandidate{Domain: "example.com", Source: "discover-apk", AppID: "new-app", Evidence: "updated"})
	other, _ := json.Marshal(importedCandidate{Domain: "example.com", Source: "discover-ip-leaks", AppID: "leak-app", Evidence: "ip-leak"})

	evidence := appendCandidateEvidence(string(first), string(updated))
	if strings.Count(evidence, "\"source\"") != 1 || strings.Contains(evidence, "old-app") || !strings.Contains(evidence, "new-app") {
		t.Fatalf("same source/domain was not replaced: %q", evidence)
	}
	evidence = appendCandidateEvidence(evidence, string(other))
	if strings.Count(evidence, "\"source\"") != 2 || strings.Index(evidence, "discover-apk") > strings.Index(evidence, "discover-ip-leaks") {
		t.Fatalf("expected one deterministically ordered record per source: %q", evidence)
	}
	if got := appendCandidateEvidence("passive probe evidence", "passive probe evidence"); got != "passive probe evidence" {
		t.Fatalf("legacy text evidence changed: %q", got)
	}
	withText := appendCandidateEvidence(string(first), "passive probe evidence")
	withText = appendCandidateEvidence(withText, "passive probe evidence")
	if strings.Count(withText, "\"source\"") != 1 || strings.Count(withText, "passive probe evidence") != 1 {
		t.Fatalf("mixed JSON and legacy text evidence was not preserved: %q", withText)
	}
}

func TestCandidateImportMaxNewAndMultiInputDedup(t *testing.T) {
	dir := t.TempDir()
	path := func(s string) string { return filepath.Join(dir, s) }
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path(name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	dat, err := proto.Marshal(&router.GeoSiteList{Entry: []*router.GeoSite{
		{CountryCode: "RU", Domain: []*router.Domain{{Type: router.Domain_RootDomain, Value: "covered.net"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	write("published.dat", dat)
	write("reviews.tsv", []byte("# empty\n"))

	// Seed queue with one pre-existing domain to verify existing entries
	// do not consume --max-new budget.
	write("seed.jsonl", []byte(`{"domain":"existing.example.com","source":"seed","evidence":"initial"}`+"\n"))
	if err := candidateIntakeCommand("import-candidates", []string{
		"-input", path("seed.jsonl"),
		"-queue", path("queue.tsv"),
		"-dat", path("published.dat"),
		"-reviews", path("reviews.tsv"),
	}); err != nil {
		t.Fatal(err)
	}

	// Negative --max-new must fail.
	if err := candidateIntakeCommand("import-candidates", []string{
		"-input", path("seed.jsonl"),
		"-queue", path("queue.tsv"),
		"-dat", path("published.dat"),
		"-reviews", path("reviews.tsv"),
		"-max-new", "-1",
	}); err == nil {
		t.Fatal("expected error for negative --max-new")
	}

	// Two JSONL files with overlapping domains and arrival order:
	// existing.example.com (already queued -> merges evidence, 0 new)
	// z-first.example.com  (new #1)
	// m-second.example.com (new #2)
	// a-third.example.com  (new #3 -> skipped when max-new=2)
	// File 2 repeats z-first.example.com with different casing/URL (dedup + evidence merge)
	// and adds b-fourth.example.com (skipped when max-new=2).
	write("01_feeds.jsonl", []byte(
		`{"domain":"existing.example.com","source":"feed1","evidence":"ev-existing-1"}`+"\n"+
			`{"domain":"z-first.example.com","source":"feed1","evidence":"ev-first-1"}`+"\n"+
			`{"domain":"m-second.example.com","source":"feed1","evidence":"ev-second-1"}`+"\n"+
			`{"domain":"a-third.example.com","source":"feed1","evidence":"ev-third-1"}`+"\n"))
	write("02_other.jsonl", []byte(
		`{"domain":"https://Z-FIRST.EXAMPLE.COM:443/path","source":"feed2","evidence":"ev-first-2"}`+"\n"+
			`{"domain":"b-fourth.example.com","source":"feed2","evidence":"ev-fourth-2"}`+"\n"))

	if err := candidateIntakeCommand("import-candidates", []string{
		"-input", path("01_feeds.jsonl"),
		"-input", path("02_other.jsonl"),
		"-queue", path("queue.tsv"),
		"-dat", path("published.dat"),
		"-reviews", path("reviews.tsv"),
		"-max-new", "2",
	}); err != nil {
		t.Fatal(err)
	}

	rows, err := readDiscoveryTSV(path("queue.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	byDomain := make(map[string]discoveredDomainRow, len(rows))
	for _, r := range rows {
		byDomain[r.Domain] = r
	}
	if len(byDomain) != 3 {
		t.Fatalf("expected 3 rows (1 existing + 2 max-new), got %d: %+v", len(byDomain), rows)
	}
	if _, ok := byDomain["a-third.example.com"]; ok {
		t.Fatal("a-third.example.com should have been skipped by --max-new 2")
	}
	if _, ok := byDomain["b-fourth.example.com"]; ok {
		t.Fatal("b-fourth.example.com should have been skipped by --max-new 2")
	}
	existingRow, ok := byDomain["existing.example.com"]
	if !ok || !strings.Contains(existingRow.Evidence, "initial") || !strings.Contains(existingRow.Evidence, "ev-existing-1") {
		t.Fatalf("existing.example.com evidence not merged: %+v", existingRow)
	}
	firstRow, ok := byDomain["z-first.example.com"]
	if !ok {
		t.Fatal("z-first.example.com missing")
	}
	i1 := strings.Index(firstRow.Evidence, "ev-first-1")
	i2 := strings.Index(firstRow.Evidence, "ev-first-2")
	if i1 < 0 || i2 < 0 || i1 >= i2 {
		t.Fatalf("z-first.example.com evidence not deduplicated/ordered across inputs: %q", firstRow.Evidence)
	}
	if _, ok := byDomain["m-second.example.com"]; !ok {
		t.Fatal("m-second.example.com missing")
	}

	// Subsequent run with --max-new 0 (unlimited) should admit remaining domains from both files.
	if err := candidateIntakeCommand("import-candidates", []string{
		"-input", path("01_feeds.jsonl"),
		"-input", path("02_other.jsonl"),
		"-queue", path("queue.tsv"),
		"-dat", path("published.dat"),
		"-reviews", path("reviews.tsv"),
		"-max-new", "0",
	}); err != nil {
		t.Fatal(err)
	}
	rows, err = readDiscoveryTSV(path("queue.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 5 {
		t.Fatalf("expected 5 total rows after unlimited run, got %d: %+v", len(rows), rows)
	}
}

func TestCandidateHostFiltersTestAndTemporaryNames(t *testing.T) {
	for _, raw := range []string{
		"test.example.com", "www.test.example.com", "temp.example.com",
		"old.example.com", "www.old.example.com", "l1-test.example.com",
		"staging.example.com", "dev.example.com",
		"api.dev15.startru.tech", "api.dev30.startru.tech", "api.stage2.example.com",
		"https://www.google.com/search?q=l1-test.example.com",
	} {
		if got := candidateHost(raw); got != "" {
			t.Errorf("%q: got %q, want filtered", raw, got)
		}
	}
	for raw, want := range map[string]string{
		"example.com":                  "example.com",
		"https://www.example.com/path": "www.example.com",
		"contest.example.com":          "contest.example.com",
		"developer.example.com":        "developer.example.com",
		"konsol.pro":                   "konsol.pro",
		"\uFEFFkonsol.pro":             "konsol.pro",
	} {
		if got := candidateHost(raw); got != want {
			t.Errorf("%q: got %q, want %q", raw, got, want)
		}
	}
}

func TestCandidateIntakePrunesExistingAndIncomingQueueHosts(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(path(name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	dat, err := proto.Marshal(&router.GeoSiteList{})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path("published.dat"), dat, 0600); err != nil {
		t.Fatal(err)
	}
	write("reviews.tsv", "# empty\n")
	write("local-ru.txt", "full:exact.ru.example\ndomain:root.ru.example\n")
	write("local-block.txt", "domain:blocked.example\nfull:only-blocked.example\n")
	write("state.json", `{"domains":{
		"promoted.example":{"quarantine_status":"promoted"},
		"excluded.example":{"quarantine_status":"excluded"},
		"evicted.example":{"quarantine_status":"evicted"},
		"suspended.example":{"quarantine_status":"quarantined","vpn_suspended":true}
	}}`)

	var existing []discoveredDomainRow
	for _, host := range []string{
		"exact.ru.example", "child.exact.ru.example", "a.root.ru.example",
		"a.blocked.example", "only-blocked.example", "promoted.example",
		"excluded.example", "evicted.example", "suspended.example",
		"temp.stale.example", "old.stale.example", "keep.example",
	} {
		existing = append(existing, discoveredDomainRow{Domain: host, DNSChecked: "no"})
	}
	queue := path("queue.tsv")
	byHost := make(map[string]discoveredDomainRow, len(existing))
	for _, row := range existing {
		byHost[row.Domain] = row
	}
	if err := writeCandidateQueue(queue, byHost); err != nil {
		t.Fatal(err)
	}
	var incoming strings.Builder
	for _, host := range []string{
		"child.root.ru.example", "child.exact.ru.example", "b.blocked.example",
		"new.promoted.example", "new.suspended.example", "test.incoming.net", "incoming.net",
	} {
		fmt.Fprintf(&incoming, `{"domain":%q,"source":"test","evidence":"fixture"}`+"\n", host)
	}
	write("input.jsonl", incoming.String())
	if err := candidateIntakeCommand("import-candidates", []string{
		"-input", path("input.jsonl"), "-queue", queue,
		"-dat", path("published.dat"), "-reviews", path("reviews.tsv"),
		"-local-ru", path("local-ru.txt"), "-local-block", path("local-block.txt"),
		"-state", path("state.json"),
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := readDiscoveryTSV(queue)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]bool, len(rows))
	for _, row := range rows {
		got[row.Domain] = true
	}
	for _, host := range []string{
		"exact.ru.example", "a.root.ru.example", "a.blocked.example",
		"only-blocked.example", "promoted.example", "excluded.example", "evicted.example",
		"suspended.example", "temp.stale.example", "old.stale.example", "child.root.ru.example",
		"b.blocked.example", "new.promoted.example", "new.suspended.example", "test.incoming.net",
	} {
		if got[host] {
			t.Errorf("host %q should have been pruned", host)
		}
	}
	for _, host := range []string{"keep.example", "incoming.net", "child.exact.ru.example"} {
		if !got[host] {
			t.Errorf("host %q should remain", host)
		}
	}
}

func TestCandidateIntakePruneOnlyDeduplicatesAndGuardsRetired(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(path(name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	dat, err := proto.Marshal(&router.GeoSiteList{})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path("published.dat"), dat, 0600); err != nil {
		t.Fatal(err)
	}
	write("reviews.tsv", "# empty\n")
	ev1 := strings.Repeat("a", 64)
	op1, _ := journalLogicalDigest(map[string]any{"host": "retired-exact.example.net", "rule": "full:retired-exact.example.net", "excluded_on": "2026-12-01", "evidence_sha256": ev1})
	ev2 := strings.Repeat("c", 64)
	op2, _ := journalLogicalDigest(map[string]any{"host": "retired-root.example.net", "rule": "domain:retired-root.example.net", "excluded_on": "2026-12-01", "evidence_sha256": ev2})
	ev3 := strings.Repeat("e", 64)
	op3, _ := journalLogicalDigest(map[string]any{"host": "restored-ok.example.net", "rule": "full:restored-ok.example.net", "excluded_on": "2026-12-01", "evidence_sha256": ev3})
	recEv := strings.Repeat("2", 64)
	recID, _ := journalLogicalDigest(map[string]any{"operation_id": op3, "restored_on": "2026-12-20", "evidence_sha256": recEv})
	retiredDoc := map[string]any{
		"schema_version": 1,
		"domains": map[string]any{
			"retired-exact.example.net": map[string]any{
				"rule": "full:retired-exact.example.net", "reason": "confirmed_parked", "status": "retired",
				"excluded_on": "2026-12-01", "next_review_on": "2026-12-15",
				"evidence_sha256": ev1, "operation_id": op1, "original_sources": []string{"local/ru.txt"}, "history": []any{},
			},
			"retired-root.example.net": map[string]any{
				"rule": "domain:retired-root.example.net", "reason": "confirmed_parked", "status": "retired",
				"excluded_on": "2026-12-01", "next_review_on": "2026-12-15",
				"evidence_sha256": ev2, "operation_id": op2, "original_sources": []string{"local/ru.txt"}, "history": []any{},
			},
			"restored-ok.example.net": map[string]any{
				"rule": "full:restored-ok.example.net", "reason": "confirmed_parked", "status": "restored",
				"excluded_on": "2026-12-01", "next_review_on": "2026-12-15",
				"evidence_sha256": ev3, "operation_id": op3, "original_sources": []string{"local/ru.txt"},
				"history": []any{map[string]any{
					"operation_id": op3, "recovery_id": recID, "restored_on": "2026-12-20", "evidence_sha256": recEv,
				}},
			},
		},
	}
	retiredBytes, err := json.Marshal(retiredDoc)
	if err != nil {
		t.Fatal(err)
	}
	write("retired.json", string(retiredBytes))

	queue := path("queue.tsv")
	write("queue.tsv", strings.Join([]string{
		"domain\tsignals\tseeds\tevidence\tpublic_dns_ips\tmatched_core_asns\tmatched_core_groups\tdns_checked",
		"DUP.EXAMPLE.NET\texternal_import\tseed-a\t\"{\"\"domain\"\":\"\"dup.example.net\"\",\"\"source\"\":\"\"discover-crux\"\",\"\"evidence\"\":\"\"r1\"\"}\"\t1.1.1.1\t64500\tCORE\tno",
		"dup.example.net\tru_cdn_cname\tseed-b\t\"{\"\"domain\"\":\"\"dup.example.net\"\",\"\"source\"\":\"\"discover-san\"\",\"\"evidence\"\":\"\"r2\"\"}\"\t2.2.2.2\t64501\tCORE2\tyes",
		"retired-exact.example.net\texternal_import\t\tfixture\t\t\t\tno",
		"sub.retired-root.example.net\texternal_import\t\tfixture\t\t\t\tno",
		"restored-ok.example.net\texternal_import\t\tfixture\t\t\t\tno",
	}, "\n")+"\n")

	if err := candidateIntakeCommand("import-candidates", []string{
		"-prune-only", "-queue", queue,
		"-dat", path("published.dat"), "-reviews", path("reviews.tsv"),
		"-retired", path("retired.json"),
	}); err != nil {
		t.Fatal(err)
	}

	rows, err := readDiscoveryTSV(queue)
	if err != nil {
		t.Fatal(err)
	}
	byHost := map[string]discoveredDomainRow{}
	for _, r := range rows {
		byHost[r.Domain] = r
	}
	if _, ok := byHost["retired-exact.example.net"]; ok {
		t.Fatal("retired exact domain should be pruned")
	}
	if _, ok := byHost["sub.retired-root.example.net"]; ok {
		t.Fatal("subdomain of retired root should be pruned")
	}
	if _, ok := byHost["restored-ok.example.net"]; !ok {
		t.Fatal("restored domain should remain eligible")
	}
	dup, ok := byHost["dup.example.net"]
	if !ok {
		t.Fatal("deduplicated domain missing")
	}
	if dup.DNSChecked != "yes" || !strings.Contains(dup.Signals, "external_import") || !strings.Contains(dup.Signals, "ru_cdn_cname") {
		t.Fatalf("dedup lost metadata: %+v", dup)
	}
	if !strings.Contains(dup.Evidence, "discover-san") || !strings.Contains(dup.Evidence, "discover-crux") {
		t.Fatalf("dedup lost evidence: %+v", dup)
	}
	if strings.Index(dup.Evidence, "discover-san") > strings.Index(dup.Evidence, "discover-crux") {
		t.Fatalf("expected higher-priority source first after dedup: %s", dup.Evidence)
	}

	// Re-import attempt of retired domain must be ignored without blocking restored domain.
	write("reimport.jsonl", `{"domain":"retired-exact.example.net","source":"discover-crux","evidence":"again"}`+"\n"+
		`{"domain":"sub.retired-root.example.net","source":"discover-san","evidence":"again"}`+"\n"+
		`{"domain":"restored-ok.example.net","source":"discover-san","evidence":"restored"}`+"\n")
	if err := candidateIntakeCommand("import-candidates", []string{
		"-input", path("reimport.jsonl"), "-queue", queue,
		"-dat", path("published.dat"), "-reviews", path("reviews.tsv"),
		"-retired", path("retired.json"),
	}); err != nil {
		t.Fatal(err)
	}
	rows, err = readDiscoveryTSV(queue)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Domain == "retired-exact.example.net" || r.Domain == "sub.retired-root.example.net" {
			t.Fatalf("retired domain re-imported: %+v", r)
		}
	}
}

func TestDiscoverySourcePriorityOrder(t *testing.T) {
	ordered := []struct {
		source string
		tier   discoverySourceTier
	}{
		{"geoip-ru-server", discoveryTierGeoIPRU},
		{"official_endpoints", discoveryTierOfficialAPI},
		{"discover-san", discoveryTierCTTLSSAN},
		{"discover-deps", discoveryTierHTMLCSP},
		{"discover-apk", discoveryTierRuStore},
		{"discover-crux", discoveryTierExternal},
	}
	for i, tc := range ordered {
		if got := discoverySourcePriority(tc.source); got != tc.tier {
			t.Errorf("source %q: got tier %d, want %d", tc.source, got, tc.tier)
		}
		if i > 0 && discoverySourcePriority(ordered[i-1].source) >= discoverySourcePriority(tc.source) {
			t.Errorf("expected %q to outrank %q", ordered[i-1].source, tc.source)
		}
	}
	if got := discoverySourcePriority("discover-crux,discover-san"); got != discoveryTierCTTLSSAN {
		t.Fatalf("comma-separated source should pick highest priority, got %d", got)
	}

	// Duplicate domain merge must place higher-priority source first in evidence.
	cruxEv, _ := json.Marshal(importedCandidate{Domain: "shared.example.com", Source: "discover-crux", Evidence: "rank=10"})
	sanEv, _ := json.Marshal(importedCandidate{Domain: "shared.example.com", Source: "discover-san", Evidence: "san=true"})
	merged := appendCandidateEvidence(string(cruxEv), string(sanEv))
	if strings.Index(merged, "discover-san") > strings.Index(merged, "discover-crux") {
		t.Fatalf("expected discover-san before discover-crux in merged evidence: %s", merged)
	}

	// --max-new must admit higher-priority tiers ahead of lower-priority tiers
	// regardless of CLI --input order.
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	dat, err := proto.Marshal(&router.GeoSiteList{})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path("published.dat"), dat, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path("reviews.tsv"), []byte("# empty\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path("low.jsonl"), []byte(
		`{"domain":"tier6.example.com","source":"discover-crux","evidence":"rank=1"}`+"\n"+
			`{"domain":"tier5.example.com","source":"discover-apk","evidence":"dex"}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path("high.jsonl"), []byte(
		`{"domain":"tier3.example.com","source":"discover-san","evidence":"san"}`+"\n"+
			`{"domain":"tier1.example.com","source":"geoip-ru-server","evidence":"asn"}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := candidateIntakeCommand("import-candidates", []string{
		"-input", path("low.jsonl"),
		"-input", path("high.jsonl"),
		"-queue", path("queue.tsv"),
		"-dat", path("published.dat"),
		"-reviews", path("reviews.tsv"),
		"-max-new", "2",
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := readDiscoveryTSV(path("queue.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Domain != "tier1.example.com" || rows[1].Domain != "tier3.example.com" {
		t.Fatalf("expected tier1 then tier3 admitted under max-new=2, got %+v", rows)
	}
}

func TestReadCandidateStateSchemaV3Envelope(t *testing.T) {
	dir := t.TempDir()
	v3Path := filepath.Join(dir, "state-v3.json")
	v3 := `{"schema_version":3,"encoding":"core-snapshot-sha256-v1","logical_sha256":"abc","core_snapshots":{},"state":{"domains":{
		"promoted.example.com":{"quarantine_status":"promoted"},
		"active.example.com":{"quarantine_status":"active"},
		"suspended.example.com":{"quarantine_status":"quarantined","vpn_suspended":true}
	}}}`
	if err := os.WriteFile(v3Path, []byte(v3), 0600); err != nil {
		t.Fatal(err)
	}
	blocked, err := readCandidateState(v3Path)
	if err != nil {
		t.Fatal(err)
	}
	if !blocked["promoted.example.com"] || !blocked["suspended.example.com"] || blocked["active.example.com"] {
		t.Fatalf("unexpected v3 blocked set: %+v", blocked)
	}
}
