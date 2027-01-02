package corporate

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type fixtureASNResolver struct {
	ptr     map[string][]string
	forward map[string][]netip.Addr
	queries []string
}

func (f *fixtureASNResolver) LookupAddr(_ context.Context, ip string) ([]string, error) {
	f.queries = append(f.queries, ip)
	return f.ptr[ip], nil
}
func (f *fixtureASNResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	f.queries = append(f.queries, host)
	return f.forward[host], nil
}
func TestASNDiscoveryDynamicInventory(t *testing.T) {
	dir := t.TempDir()
	policyFile, prefixFile := filepath.Join(dir, "policy.tsv"), filepath.Join(dir, "prefixes.txt")
	policy := "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\nAS100\tCORE_CORPORATE\tA\tcore\nAS200\tSHARED_INFRA\tB\tshared\nAS300\tCORE_CORPORATE\tC\tcore\n"
	prefixes := "8.8.8.8/32 # AS100\n1.1.1.1/32 # AS200\n9.9.9.9/32 # AS300,AS200\n"
	run := func() asnResult {
		t.Helper()
		if err := os.WriteFile(policyFile, []byte(policy), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(prefixFile, []byte(prefixes), 0600); err != nil {
			t.Fatal(err)
		}
		p, ps, err := readASNInventory(policyFile, prefixFile)
		if err != nil {
			t.Fatal(err)
		}
		f := &fixtureASNResolver{ptr: map[string][]string{"8.8.4.4": {"API.corporate-fixture.net.", "api.corporate-fixture.net.", "wrong.corporate-fixture.net."}}, forward: map[string][]netip.Addr{"api.corporate-fixture.net.": {netip.MustParseAddr("8.8.4.4")}, "wrong.corporate-fixture.net.": {netip.MustParseAddr("1.1.1.1")}}}
		r := discoverASNs(context.Background(), asnInput{Observed: map[string][]string{"seed.ru": {"8.8.8.8"}, "shared.net": {"9.9.9.9"}}, Day: "2026-12-16"}, p, ps, f, func(string) bool { return true })
		for _, q := range f.queries {
			if q == "1.1.1.1" || q == "9.9.9.9" {
				t.Fatalf("sampled shared or multi-origin address: %s", q)
			}
		}
		return r
	}
	first := run()
	if len(first.Candidates) != 0 || !reflect.DeepEqual(first.NoUniqueCorePrefix, []string{"AS300"}) || !reflect.DeepEqual(first.Observed["AS200"], []string{"shared.net"}) {
		t.Fatalf("unexpected initial inventory: %+v", first)
	}
	policy += "AS400\tCORE_CORPORATE\tD\tcore\n"
	prefixes += "8.8.4.4/32 # AS400\n"
	second := run()
	if len(second.Candidates) != 1 || second.Sampled[0] != "AS400" || second.Candidates[0] != (asnObservation{"api.corporate-fixture.net", "AS400", "8.8.4.4", "D", "8.8.4.4/32"}) {
		t.Fatalf("new ASN not discovered: %+v", second)
	}
}
func TestASNDiscoveryBoundedRotationAndAmbiguity(t *testing.T) {
	policy := map[string][2]string{}
	var prefixes []asnPrefix
	f := &fixtureASNResolver{ptr: map[string][]string{}, forward: map[string][]netip.Addr{}}
	for i := range 30 {
		asn := fmt.Sprintf("AS%d", 100+i)
		ip := fmt.Sprintf("8.8.4.%d", i+1)
		policy[asn] = [2]string{"CORE_CORPORATE", "A"}
		prefixes = append(prefixes, asnPrefix{netip.MustParsePrefix(ip + "/32"), []string{asn}})
		host := fmt.Sprintf("h%d.corporate-fixture.net.", i)
		f.ptr[ip] = []string{host}
		f.forward[host] = []netip.Addr{netip.MustParseAddr(ip), netip.MustParseAddr("1.1.1.1")}
	}
	input := asnInput{Day: "2026-12-16"}
	seen := map[string]bool{}
	for range 2 {
		r := discoverASNs(context.Background(), input, policy, prefixes, f, func(string) bool { return true })
		if len(r.Sampled) != asnSampleLimit || r.DNS > asnSampleLimit*3 || len(r.Candidates) != 0 {
			t.Fatalf("bounds or ambiguous DNS: %+v", r)
		}
		for _, a := range r.Sampled {
			seen[a] = true
		}
		input.Cursor = r.Cursor
	}
	if len(seen) != 30 {
		t.Fatalf("rotation starved ASNs: %v", seen)
	}
}

func TestASNDiscoveryUncoveredMultiIPAndEarlyExit(t *testing.T) {
	policy := map[string][2]string{
		"AS100": {"CORE_CORPORATE", "EarlyExit"},
		"AS200": {"CORE_CORPORATE", "NoPTR"},
		"AS300": {"CORE_CORPORATE", "SinglePrefixNoPTR"},
		"AS400": {"SHARED_INFRA", "Shared"},
		"AS500": {"CORE_CORPORATE", "MultiOrigin"},
	}
	prefixes := []asnPrefix{
		{netip.MustParsePrefix("8.8.8.0/24"), []string{"AS100"}},
		{netip.MustParsePrefix("8.8.4.1/32"), []string{"AS200"}},
		{netip.MustParsePrefix("8.8.4.2/32"), []string{"AS200"}},
		{netip.MustParsePrefix("8.8.4.3/32"), []string{"AS200"}},
		{netip.MustParsePrefix("8.8.4.4/32"), []string{"AS200"}},
		{netip.MustParsePrefix("4.2.2.0/24"), []string{"AS300"}},
		{netip.MustParsePrefix("1.1.1.0/24"), []string{"AS400"}},
		{netip.MustParsePrefix("9.9.9.0/24"), []string{"AS500", "AS400"}},
	}

	// Deterministic selection returns up to 3 distinct public IPv4s.
	ips1 := selectASNProbeIPs("2026-12-16", "AS300", []asnPrefix{prefixes[5]}, prefixes, asnUncoveredIPsPerASN)
	ips2 := selectASNProbeIPs("2026-12-16", "AS300", []asnPrefix{prefixes[5]}, prefixes, asnUncoveredIPsPerASN)
	if len(ips1) != 3 || !reflect.DeepEqual(ips1, ips2) {
		t.Fatalf("expected 3 deterministic IPs for single /24 prefix, got %v / %v", ips1, ips2)
	}
	if ips1[0] == ips1[1] || ips1[1] == ips1[2] || ips1[0] == ips1[2] {
		t.Fatalf("expected distinct IPs, got %v", ips1)
	}

	as100IPs := selectASNProbeIPs("2026-12-16", "AS100", []asnPrefix{prefixes[0]}, prefixes, asnUncoveredIPsPerASN)
	if len(as100IPs) != 3 {
		t.Fatalf("expected 3 IPs for AS100, got %v", as100IPs)
	}
	as200Prefixes := prefixes[1:5]
	as200IPs := selectASNProbeIPs("2026-12-16", "AS200", as200Prefixes, prefixes, asnUncoveredIPsPerASN)
	if len(as200IPs) != 3 {
		t.Fatalf("expected 3 IPs for AS200, got %v", as200IPs)
	}

	f := &fixtureASNResolver{
		ptr: map[string][]string{
			as100IPs[0].String(): {"hit.corporate-fixture.net."},
			as100IPs[1].String(): {"should-not-query.corporate-fixture.net."},
		},
		forward: map[string][]netip.Addr{
			"hit.corporate-fixture.net.": {as100IPs[0]},
		},
	}
	r := discoverASNs(context.Background(), asnInput{Day: "2026-12-16"}, policy, prefixes, f, func(string) bool { return true })
	if len(r.Candidates) != 1 || r.Candidates[0].Domain != "hit.corporate-fixture.net" || r.Candidates[0].ASN != "AS100" {
		t.Fatalf("unexpected candidates: %+v", r.Candidates)
	}

	// Early exit: second/third IP for AS100 must not be queried.
	queriedSet := map[string]bool{}
	for _, q := range f.queries {
		queriedSet[q] = true
	}
	if queriedSet[as100IPs[1].String()] || queriedSet[as100IPs[2].String()] {
		t.Fatalf("expected early exit after first hit for AS100, queries=%v", f.queries)
	}
	// Shared and multi-origin must never be sampled.
	for _, q := range f.queries {
		if strings.HasPrefix(q, "1.1.1.") || strings.HasPrefix(q, "9.9.9.") {
			t.Fatalf("sampled shared or multi-origin address: %s", q)
		}
	}

	noPTRSet := map[string]bool{}
	for _, ip := range r.NoPTRIPs {
		noPTRSet[ip] = true
	}
	for _, ip := range as100IPs {
		if noPTRSet[ip.String()] {
			t.Fatalf("AS100 IP %s must not appear in NoPTRIPs after hit: %v", ip, r.NoPTRIPs)
		}
	}
	for _, ip := range append(as200IPs, ips1...) {
		if !noPTRSet[ip.String()] {
			t.Fatalf("expected uncovered no-PTR IP %s in NoPTRIPs: %v", ip, r.NoPTRIPs)
		}
	}
}
func TestASNDiscoveryLongestPrefixAndCanonicalHost(t *testing.T) {
	ps := []asnPrefix{{netip.MustParsePrefix("8.8.8.8/32"), []string{"AS2"}}, {netip.MustParsePrefix("8.8.8.0/24"), []string{"AS1"}}}
	if got := originFor(netip.MustParseAddr("8.8.8.8"), ps).Origins; !reflect.DeepEqual(got, []string{"AS2"}) {
		t.Fatal(got)
	}
	if asnHost("ПРИМЕР.NET.") != "xn--e1afmkfd.net" || asnHost("*.example.net") != "" || publicASNIP(netip.MustParseAddr("100.64.1.2")) {
		t.Fatal("invalid canonical/public target guard")
	}
}

func TestASNDenylistCanonicalHost(t *testing.T) {
	deny := asnDenylist(" EXAMPLE.COM. \n# comment\n")
	if !asnDenied(asnHost("api.example.com"), deny) || !asnDenied(asnHost("example.com"), deny) || asnDenied("notexample.com", deny) {
		t.Fatalf("unexpected denylist matching: %v", deny)
	}
}
