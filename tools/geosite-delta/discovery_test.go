package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	retirement "github.com/SpeedeMiner/Geosite-ru-light/data"
	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

func TestFilterDiscoveryNeverOverridesExistingPolicy(t *testing.T) {
	ru := rules{roots: map[string]bool{"example.ru": true}, full: map[string]bool{"only.example.net": true}, opaque: map[string]bool{}}
	block := rules{roots: map[string]bool{"track.example.org": true}, full: map[string]bool{}, opaque: map[string]bool{}}
	reviews := map[string]reviewDecision{
		"foreign.example.com":   {status: "reject", rationale: "foreign"},
		"uncertain.example.net": {status: "hold", rationale: "missing owner proof"},
	}
	names := []string{"img.example.ru", "only.example.net", "sub.track.example.org",
		"foreign.example.com", "uncertain.example.net", "media.4pda.to",
		"new.example.com", "new.example.org", "foreign-external.example.io"}
	var input []discoveredDomainRow
	for _, n := range names {
		r := discoveredDomainRow{Domain: n, Signals: "CSP", Seeds: "seed.ru"}
		if n == "new.example.com" {
			r.Signals = "TLS_SAN"
		}
		if n == "new.example.org" {
			r.Seeds = "seed.ru (Group A); partner.ru (Group B)"
		}
		input = append(input, r)
	}
	out, weak, counts := filterDiscoveryCandidates(input, ru, block, reviews)
	if len(out) != 1 || out[0].Domain != "new.example.com" {
		t.Fatalf("unexpected actionable domain list: %+v", out)
	}
	if len(weak) != 2 || weak[0].Domain != "foreign-external.example.io" || weak[1].Domain != "new.example.org" {
		t.Fatalf("third-party single CSP with no CORE should be weak evidence: %+v", weak)
	}
	for k, expected := range map[string]int{"observed": 9, "covered_RU": 2, "covered_BLOCK": 1,
		"review_reject": 1, "review_hold": 1, "4pda_excluded": 1, "new": 3,
		"priority_review": 1, "weak_external_dependencies": 2} {
		if counts[k] != expected {
			t.Errorf("%s: got %d expected %d", k, counts[k], expected)
		}
	}
}

func TestCompactDiscoveryRootsExcludedEvenWithoutDATCoverage(t *testing.T) {
	roots := strings.Fields("ru su by kz xn--90ais xn--80ao21a xn--p1ai moscow tatar xn--80adxhks xn--p1acf xn--d1acj3b xn--c1avg xn--j1aef xn--80aswg xn--80asehdb yandex sber")
	var input []discoveredDomainRow
	for _, root := range roots {
		input = append(input, discoveredDomainRow{Domain: "asset." + root, Signals: "TLS_SAN"})
	}
	input = append(input, discoveredDomainRow{Domain: "asset.ru.example.com", Signals: "TLS_SAN"})
	priority, weak, counts := filterDiscoveryCandidates(input, rules{}, rules{}, nil)
	if len(priority) != 1 || priority[0].Domain != "asset.ru.example.com" || len(weak) != 0 || counts["compact_excluded"] != 18 {
		t.Fatalf("unexpected discovery targets: %+v %+v %+v", priority, weak, counts)
	}
}

func TestRetiredDiscoveryTargetsRejected(t *testing.T) {
	input := []discoveredDomainRow{
		{Domain: "ads.icq.com", Signals: "EXTERNAL_INVENTORY", ASNs: "AS47764"},
		{Domain: "ciciq.net", Signals: "TLS_SAN"},
		{Domain: "sub.xn--d1abkf4ap.fun", Signals: "TLS_SAN"},
		{Domain: "sub.tinkoffdigital.com", Signals: "TLS_SAN"},
		{Domain: "noticq.com", Signals: "TLS_SAN"},
	}
	p, w, c := filterDiscoveryCandidates(input, rules{}, rules{}, nil)
	if len(p) != 1 || p[0].Domain != "noticq.com" || len(w) != 0 || c["reviewed_policy_excluded"] != 4 {
		t.Fatalf("retired discovery exclusions failed: %+v %+v %+v", p, w, c)
	}
}

func TestReadDiscoveryTSVValidatesHeaderAndDomains(t *testing.T) {
	path := filepath.Join(t.TempDir(), "raw.tsv")
	header := "domain\tsignals\tseeds\tevidence\tpublic_dns_ips\tmatched_core_asns\tmatched_core_groups\tdns_checked\n"
	row := "new.example.net\tTLS_SAN\tseed.example.ru\tTLS SAN of seed.example.ru\t8.8.8.8\tAS100\tTestGroup\tyes\n"
	if err := os.WriteFile(path, []byte(header+row), 0600); err != nil {
		t.Fatal(err)
	}
	parsed, err := readDiscoveryTSV(path)
	if err != nil || len(parsed) != 1 || parsed[0].Domain != "new.example.net" {
		t.Fatalf("expected one normalized domain: %v %+v", err, parsed)
	}
	if err := os.WriteFile(path, []byte(header+row+row), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readDiscoveryTSV(path); err == nil {
		t.Fatal("duplicate domain must fail")
	}
	if err := os.WriteFile(path, []byte(header+strings.Replace(row, "new.example.net", "../../etc/passwd", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readDiscoveryTSV(path); err == nil {
		t.Fatal("unsafe domain must fail")
	}
}

func TestCrossCategoryCoverageIsNotRUApproval(t *testing.T) {
	empty := func() rules {
		return rules{roots: map[string]bool{}, full: map[string]bool{}, opaque: map[string]bool{}}
	}
	yt := empty()
	yt.roots["youtube.com"] = true
	yt.roots["ytimg.com"] = true
	tg := empty()
	tg.roots["telegram.org"] = true
	one := empty()
	one.full["exact.example.net"] = true
	categories := map[string]rules{
		"RU": empty(), "BLOCK": empty(), "YOUTUBE": yt, "TELEGRAM": tg, "CUSTOM": one,
	}
	rows := []discoveredDomainRow{
		{Domain: "www.youtube.com", Signals: "CSP"},
		{Domain: "s.ytimg.com", Signals: "CSP"},
		{Domain: "telegram.org", Signals: "CSP"},
		{Domain: "exact.example.net", Signals: "CSP"},
		{Domain: "sub.exact.example.net", Signals: "CSP"},
		{Domain: "thirdparty.example.io", Signals: "CSP"},
	}
	matches, n := otherCompiledCategoryMatches(rows, categories)
	if n != 4 {
		t.Fatalf("expected 4 other-category matches, got %d", n)
	}
	for _, tc := range []struct{ domain, cat string }{
		{"www.youtube.com", "YOUTUBE"}, {"s.ytimg.com", "YOUTUBE"},
		{"telegram.org", "TELEGRAM"}, {"exact.example.net", "CUSTOM"},
	} {
		if len(matches[tc.domain]) != 1 || matches[tc.domain][0] != tc.cat {
			t.Fatalf("incorrect compiled DAT overlap for %s: %v", tc.domain, matches[tc.domain])
		}
	}
	for _, domain := range []string{"sub.exact.example.net", "thirdparty.example.io"} {
		if len(matches[domain]) != 0 {
			t.Fatalf("unexpected Full or absent coverage for %s: %v", domain, matches[domain])
		}
	}
	path := filepath.Join(t.TempDir(), "review_queue.tsv")
	if err := writeDiscoveryReviewQueue(path, nil, rows, matches); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	output := string(data)
	for _, frag := range []string{
		"domain\treview_priority\tother_dat_categories",
		"www.youtube.com\tWEAK_FOREIGN_DEPENDENCY\tYOUTUBE",
		"thirdparty.example.io\tWEAK_FOREIGN_DEPENDENCY",
		"UNREVIEWED\tNO",
	} {
		if !strings.Contains(output, frag) {
			t.Fatalf("review queue missing %q", frag)
		}
	}
	if strings.Contains(output, "AUTO_APPROVED") || strings.Contains(output, "domain:youtube.com") {
		t.Fatal("audit queue must not promote or widen rules")
	}
}

func TestRepeatedCSPAndInventoryDoNotRaisePriority(t *testing.T) {
	for _, row := range []discoveredDomainRow{
		{Signals: "CSP", Seeds: "a.example.com (Group A); b.example.com (Group A)"},
		{Signals: "CSP", Seeds: "a.example.com (Group A); b.example.com (Group B)"},
		{Signals: "EXTERNAL_INVENTORY"},
		{Signals: "NOT_TLS_SAN"},
	} {
		if strongerDiscoveryEvidence(row) {
			t.Errorf("weak row promoted to priority: %+v", row)
		}
	}
	if !strongerDiscoveryEvidence(discoveredDomainRow{Signals: "EXTERNAL_INVENTORY", ASNs: "AS100"}) {
		t.Fatal("CORE hosting evidence should be queued for human review")
	}
}

func TestInventoryPrefilterUsesActualDATAndReviewPolicy(t *testing.T) {
	dir := t.TempDir()
	p := func(name string) string { return filepath.Join(dir, name) }
	db := &router.GeoSiteList{Entry: []*router.GeoSite{
		{CountryCode: "RU", Domain: []*router.Domain{
			{Type: router.Domain_RootDomain, Value: "owned.example.net"},
			{Type: router.Domain_Full, Value: "only.example.com"},
		}},
		{CountryCode: "BLOCK", Domain: []*router.Domain{
			{Type: router.Domain_RootDomain, Value: "blocked.example.com"},
		}},
	}}
	bytes, err := proto.Marshal(db)
	if err != nil {
		t.Fatal(err)
	}
	fixtures := map[string][]byte{
		"candidate.dat":  bytes,
		"review.tsv":     []byte("hold.example.com\thold\tproof needed\nconfirmed.example.com\tconfirmed\tfirst-party\n"),
		"inventory.json": []byte(`{"domains":{"child.owned.example.net":{},"only.example.com":{},"sub.only.example.com":{},"child.blocked.example.com":{},"hold.example.com":{},"confirmed.example.com":{},"foo.4pda.to":{},"ads.icq.com":{},"ciciq.net":{},"sub.showmyip.biz":{},"foo.sber":{},"foo.tatar":{},"foo.xn--80asehdb":{},"192.0.2.1":{},"bad.-host.org":{},"NEW.EXAMPLE.NET.":{},"new.example.net":{}}}`),
	}
	for name, data := range fixtures {
		if err := os.WriteFile(p(name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := pendingDiscoveryInventory(p("inventory.json"), p("candidate.dat"), p("review.tsv"), p("out.txt")); err != nil {
		t.Fatal(err)
	}
	result, err := os.ReadFile(p("out.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(result) != "new.example.net\nsub.only.example.com\n" {
		t.Fatalf("unexpected candidates: %q", result)
	}
}

func TestSafeMarkdownUTF8(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
	}{
		{"escaping", "тест|\n\r`🙂", "тест/  '🙂"},
		{"exact limit", strings.Repeat("я", 120), strings.Repeat("я", 120)},
		{"ASCII", strings.Repeat("a", 241), strings.Repeat("a", 240) + "…"},
		{"Cyrillic boundary", strings.Repeat("a", 239) + "я", strings.Repeat("a", 239) + "…"},
		{"emoji boundary", strings.Repeat("я", 119) + "🙂", strings.Repeat("я", 119) + "…"},
		{"complete multibyte prefix", strings.Repeat("я", 121), strings.Repeat("я", 120) + "…"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := safeMarkdown(tc.input)
			if !utf8.ValidString(got) || got != tc.want {
				t.Fatalf("safeMarkdown returned %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDiscoveryExclusionCounts(t *testing.T) {
	var rows []discoveredDomainRow
	for _, domain := range []string{"habr.com", "sub.habr.com", "stream.kick.com", "sub.stream.kick.com", "4pda.to", "sub.4pda.to"} {
		rows = append(rows, discoveredDomainRow{Domain: domain})
	}
	_, _, counts := filterDiscoveryCandidates(rows, rules{}, rules{}, nil)
	if counts["reviewed_policy_excluded"] != 4 || counts["4pda_excluded"] != 2 {
		t.Fatalf("%+v", counts)
	}
}

func TestDiscoveryRetirementRegistryScopes(t *testing.T) {
	hash := func(value map[string]string) string {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", sha256.Sum256(raw))
	}
	domains := map[string]any{}
	for _, tc := range []struct{ host, scope, status string }{
		{"exact.example.net", "full", "retired"},
		{"tree.example.net", "domain", "retired"},
		{"back.example.net", "full", "restored"},
	} {
		rule := tc.scope + ":" + tc.host
		evidence := fmt.Sprintf("%064d", 1)
		id := hash(map[string]string{"host": tc.host, "rule": rule, "excluded_on": "2026-01-01", "evidence_sha256": evidence})
		history := []any{}
		if tc.status == "restored" {
			event := map[string]string{"operation_id": id, "restored_on": "2026-01-20", "evidence_sha256": evidence}
			event["recovery_id"] = hash(event)
			history = append(history, event)
		}
		domains[tc.host] = map[string]any{"rule": rule, "status": tc.status, "reason": "confirmed_parked",
			"excluded_on": "2026-01-01", "next_review_on": "2026-01-15", "evidence_sha256": evidence,
			"operation_id": id, "original_sources": []string{"fixture"}, "history": history}
	}
	raw, err := json.Marshal(map[string]any{"schema_version": 1, "domains": domains})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "retired-domains.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := retirement.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	matcher := retirement.NewMatcher(entries)
	for host, want := range map[string]bool{
		"exact.example.net": true, "child.exact.example.net": false,
		"tree.example.net": true, "child.tree.example.net": true,
		"back.example.net": false, "child.back.example.net": false,
	} {
		if got := excludedDiscoveryPolicyWithMatcher(host, matcher); got != want {
			t.Errorf("%s: excluded = %v, want %v", host, got, want)
		}
	}
}

func TestDiscoveryReviewQueueRanksASNAndShodanTier1(t *testing.T) {
	for _, tc := range []struct {
		row  discoveredDomainRow
		want discoverySourceTier
	}{
		{discoveredDomainRow{Domain: "a.example.net", Signals: "ASN_PTR_FORWARD"}, discoveryTierGeoIPRU},
		{discoveredDomainRow{Domain: "b.example.net", Signals: "SHODAN_IP_FORWARD"}, discoveryTierGeoIPRU},
		{discoveredDomainRow{Domain: "c.example.net", Signals: "ASN_PTR_FORWARD,ru_asn_ip", Evidence: "geoip_ru_server: PTR + matching forward DNS"}, discoveryTierGeoIPRU},
		{discoveredDomainRow{Domain: "d.example.net", Signals: "SHODAN_IP_FORWARD,ru_asn_ip", Evidence: "geoip_ru_server: Shodan InternetDB + matching forward DNS"}, discoveryTierGeoIPRU},
		{discoveredDomainRow{Domain: "e.example.net", Evidence: `{"domain":"e.example.net","source":"geoip_ru_server","evidence":"asn"}`}, discoveryTierGeoIPRU},
		{discoveredDomainRow{Domain: "f.example.net", Signals: "TLS_SAN"}, discoveryTierCTTLSSAN},
	} {
		if _, got := discoveryRowPrimarySource(tc.row); got != tc.want {
			t.Errorf("%s: tier=%d want=%d", tc.row.Domain, got, tc.want)
		}
	}

	rows := []discoveredDomainRow{
		{Domain: "alpha-san.example.net", Signals: "TLS_SAN", Seeds: "seed.ru (A)", DNSChecked: "yes"},
		{Domain: "zeta-shodan.example.net", Signals: "SHODAN_IP_FORWARD,ru_asn_ip", Evidence: "geoip_ru_server: Shodan InternetDB + matching forward DNS", ASNs: "AS200", DNSChecked: "yes"},
		{Domain: "mid-asn.example.net", Signals: "ASN_PTR_FORWARD,ru_asn_ip", Evidence: "geoip_ru_server: PTR + matching forward DNS", ASNs: "AS100", DNSChecked: "yes"},
		{Domain: "beta-ct.example.net", Signals: "CT_SAN", Seeds: "seed.ru (A)", DNSChecked: "yes"},
	}
	priority, weak, _ := filterDiscoveryCandidates(rows, rules{}, rules{}, nil)
	if len(weak) != 0 || len(priority) != 4 {
		t.Fatalf("unexpected filter split: priority=%d weak=%d", len(priority), len(weak))
	}
	if priority[0].Domain != "mid-asn.example.net" || priority[1].Domain != "zeta-shodan.example.net" {
		t.Fatalf("expected Tier 1 ASN/Shodan candidates first, got %+v", []string{priority[0].Domain, priority[1].Domain, priority[2].Domain, priority[3].Domain})
	}
}
