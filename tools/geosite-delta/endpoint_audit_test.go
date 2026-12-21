package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func endpointFixture(host string, status int) endpointObservation {
	yes := true
	return endpointObservation{Host: host, Hops: []endpointHop{{
		URL: "https://" + host + "/", TLSOK: &yes, SANMatch: &yes, Verified: true, HTTPStatus: status,
	}}}
}
func TestEndpointSpecialVerdict(t *testing.T) {
	for _, status := range []int{400, 401, 404, 405} {
		p := endpointPair{Host: "api.example.com", RU: endpointFixture("api.example.com", status)}
		p.Runner = endpointObservation{Host: p.Host, Hops: []endpointHop{{URL: "https://" + p.Host + "/", Error: "tcp_timeout"}}, Error: "tcp_timeout"}
		if v, _ := endpointVerdict(p); v != "RU_ONLY" {
			t.Fatalf("%d: %s", status, v)
		}
		p.Runner = endpointFixture(p.Host, 403)
		if v, _ := endpointVerdict(p); v != "UNKNOWN" {
			t.Fatalf("generic 403: %s", v)
		}
		p.Runner.Hops[0].WAF = "cloudflare_challenge"
		if v, _ := endpointVerdict(p); v != "RU_ONLY" {
			t.Fatalf("WAF: %s", v)
		}
		p.RU.Hops[0].SANMatch = new(bool)
		if v, _ := endpointVerdict(p); v != "UNKNOWN" {
			t.Fatalf("SAN: %s", v)
		}
	}
	p := endpointPair{Host: "api.example.com", RU: endpointFixture("api.example.com", 401), Runner: endpointFixture("api.example.com", 401)}
	if v, _ := endpointVerdict(p); v != "GLOBAL" {
		t.Fatal(v)
	}
}

func TestEndpointWAFCompatibility(t *testing.T) {
	h := map[string]any{"tls_verified": true, "tcp": true, "tls": true, "http": json.Number("200"),
		"waf_signature": "cloudflare_challenge", "body_sample": "challenge"}
	in := vpnClassificationInput{Evidence: map[string]any{"hops": []any{h}},
		Parking: []vpnParkingAnnotation{{}}}
	if v, _ := vpnClassifyVerdict(in); v != "GEO_OR_WAF_BLOCKED" {
		t.Fatal(v)
	}
	delete(h, "waf_signature")
	if v, _ := vpnClassifyVerdict(in); v != "ALIVE_RU" {
		t.Fatal(v)
	}
}
func TestEndpointSplitHorizon(t *testing.T) {
	p := endpointPair{Host: "api.example.com", RU: endpointFixture("api.example.com", 401), Runner: endpointFixture("api.example.com", 200)}
	p.RU.Hops[0].IPv4 = []string{"192.0.2.1"}
	p.Runner.Hops[0].IPv6 = []string{"2001:db8::1"}
	table := endpointASNTable{
		{netip.MustParsePrefix("192.0.2.0/24"), endpointASNRow{ASN: 1, Country: "RU", Verified: true, Source: "fixture"}},
		{netip.MustParsePrefix("2001:db8::/32"), endpointASNRow{ASN: 2, Country: "DE", Verified: true, Source: "fixture"}},
	}
	if !endpointSplitHorizon(p, table) {
		t.Fatal("expected split")
	}
	table[1].row.Verified = false
	if endpointSplitHorizon(p, table) {
		t.Fatal("unverified country")
	}
	p.Runner.Hops[0].IPv6 = nil
	p.Runner.Hops[0].Error = "dns_nxdomain"
	p.Runner.Hops[0].DNSReason = "dns_nxdomain_confirmed"
	if !endpointSplitHorizon(p, table) {
		t.Fatal("confirmed NXDOMAIN")
	}
	p.Runner.Hops[0].DNSReason = "dns_nodata"
	if endpointSplitHorizon(p, table) {
		t.Fatal("unconfirmed DNS")
	}
}
func TestEndpointCollapse(t *testing.T) {
	verdicts := map[string]string{}
	full := map[string]bool{}
	for _, apex := range []string{"example.ru", "yandexcloud.net", "amazonaws.com", "github.io"} {
		verdicts[apex] = "RU_ONLY"
		for _, label := range strings.Fields("a b c d e") {
			h := label + "." + apex
			verdicts[h], full[h] = "RU_ONLY", true
		}
	}
	got := endpointProposals(verdicts, full, nil)
	if len(got) != 1 || got[0].Rule != "domain:example.ru" {
		t.Fatalf("%+v", got)
	}
	delete(full, "a.example.ru")
	if len(endpointProposals(verdicts, full, nil)) != 0 {
		t.Fatal("threshold")
	}
	full["a.example.ru"] = true
	delete(verdicts, "example.ru")
	if len(endpointProposals(verdicts, full, nil)) != 0 {
		t.Fatal("unconfirmed apex")
	}
}

func TestEndpointProjectRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.txt")
	if err := os.WriteFile(path, []byte("domain:by\ndomain:xn--p1ai\nfull:api.example.ru\n"), 0600); err != nil {
		t.Fatal(err)
	}
	full, _, err := endpointReadRules(path)
	if err != nil || !full["api.example.ru"] {
		t.Fatalf("%v %v", full, err)
	}
}
