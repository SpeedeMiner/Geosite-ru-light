package main

import (
	"bytes"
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
	prefixes := []asnPrefix{{netip.MustParsePrefix("8.8.8.0/24"), []string{"AS123"}}}
	if got := candidateTags("example.com", nil, nil, []string{"8.8.8.8"}, nil, policy, prefixes); len(got) != 1 {
		t.Fatal(got)
	}
	prefixes[0].origins = append(prefixes[0].origins, "AS456")
	if got := candidateTags("example.com", nil, nil, []string{"8.8.8.8"}, nil, policy, prefixes); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestCandidateImportAndPassiveQueue(t *testing.T) {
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
	write("reviews.tsv", []byte("held.net\thold\tproof needed\n"))
	write("input.jsonl", []byte(
		`{"domain":"https://BÜCHER.de:443/x","source":"android_apk","app_id":"app","evidence":"manifest"}`+"\n"+
			`{"domain":"xn--bcher-kva.de","source":"sni","evidence":"capture"}`+"\n"+
			`{"domain":"sub.covered.net","source":"sni","evidence":"x"}`+"\n"+
			`{"domain":"held.net","source":"sni","evidence":"x"}`+"\n"+
			`{"domain":"blocked.net","source":"sni","evidence":"x"}`+"\n"+
			"{broken\n"+`{"domain":"bad..net","source":"sni","evidence":"x"}`+"\n"))
	args := []string{"-input", path("input.jsonl"), "-queue", path("queue.tsv"), "-dat", path("published.dat"), "-reviews", path("reviews.tsv")}
	if err := candidateIntakeCommand("import-candidates", args); err != nil {
		t.Fatal(err)
	}
	if err := candidateIntakeCommand("import-candidates", args); err != nil {
		t.Fatal(err)
	}
	rows, err := readDiscoveryTSV(path("queue.tsv"))
	if err != nil || len(rows) != 1 || rows[0].Domain != "xn--bcher-kva.de" ||
		!strings.Contains(rows[0].Evidence, "android_apk") || !strings.Contains(rows[0].Evidence, "capture") {
		t.Fatalf("%+v %v", rows, err)
	}
	var sans []string
	for i := range 51 {
		sans = append(sans, fmt.Sprintf("tenant%d.com", i))
	}
	if len(candidateSANs(sans)) != 0 {
		t.Fatal("oversized SAN accepted")
	}
	write("probe.jsonl", []byte(`{"host":"seed.example.com","discovered_sans":["*.fresh.net"],"discovered_cnames":["cdn.example.net"],"discovered_redirect_host":"redirect.example.net"}`+"\n"))
	args[1] = path("probe.jsonl")
	if err := candidateIntakeCommand("passive-probe", args); err != nil {
		t.Fatal(err)
	}
	rows, err = readDiscoveryTSV(path("queue.tsv"))
	if err != nil || len(rows) != 4 {
		t.Fatalf("%+v %v", rows, err)
	}
	for _, r := range rows {
		if r.Domain != "xn--bcher-kva.de" && !strings.Contains(r.Signals, "passive_probe") {
			t.Fatal(r)
		}
	}
	after, err := os.ReadFile(path("published.dat"))
	if err != nil || !bytes.Equal(dat, after) {
		t.Fatal("published DAT changed")
	}
}
