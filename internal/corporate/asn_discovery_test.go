package corporate

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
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
	for i := range 12 {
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
		if len(r.Sampled) != 8 || r.DNS > 24 || len(r.Candidates) != 0 {
			t.Fatalf("bounds or ambiguous DNS: %+v", r)
		}
		for _, a := range r.Sampled {
			seen[a] = true
		}
		input.Cursor = r.Cursor
	}
	if len(seen) != 12 {
		t.Fatalf("rotation starved ASNs: %v", seen)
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
