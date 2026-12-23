package main

// Bounded ASN-driven research. PTR is a hint, not ownership or routing proof.
import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

const asnSampleLimit = 8

type asnPrefix struct {
	prefix  netip.Prefix
	origins []string
}
type asnInput struct {
	Observed map[string][]string `json:"observed"`
	Cursor   string              `json:"cursor"`
	Day      string              `json:"day"`
}
type asnObservation struct {
	Domain string `json:"domain"`
	ASN    string `json:"asn"`
	IP     string `json:"ip"`
	Group  string `json:"group"`
	Prefix string `json:"prefix"`
}
type asnResult struct {
	Observed           map[string][]string `json:"observed_before_sampling"`
	Unobserved         []string            `json:"unobserved"`
	NoUniqueCorePrefix []string            `json:"no_unique_core_prefix"`
	Sampled            []string            `json:"selected_asns"`
	Candidates         []asnObservation    `json:"candidates"`
	Cursor             string              `json:"cursor"`
	DNS                int                 `json:"dns"`
	Errors             int                 `json:"errors"`
}
type asnDNS interface {
	LookupAddr(context.Context, string) ([]string, error)
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

func readASNInventory(policyFile, prefixFile string) (map[string][2]string, []asnPrefix, error) {
	policy := map[string][2]string{}
	b, err := os.ReadFile(policyFile)
	if err != nil {
		return nil, nil, err
	}
	header := false
	for _, line := range strings.Split(strings.TrimPrefix(string(b), "\ufeff"), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		f := strings.Split(strings.TrimSuffix(line, "\r"), "\t")
		if !header {
			if len(f) != 4 || strings.Join(f[:3], "\t") != "ASN\tEXCEPTION_CLASS\tCOMPANY_GROUP" {
				return nil, nil, fmt.Errorf("invalid ASN policy header")
			}
			header = true
			continue
		}
		if len(f) != 4 || f[0] == "" || policy[f[0]] != [2]string{} || (f[1] != "CORE_CORPORATE" && f[1] != "SHARED_INFRA") {
			return nil, nil, fmt.Errorf("invalid ASN policy row")
		}
		policy[f[0]] = [2]string{f[1], f[2]}
	}
	b, err = os.ReadFile(prefixFile)
	if err != nil {
		return nil, nil, err
	}
	var prefixes []asnPrefix
	seen := map[netip.Prefix]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		a, b, ok := strings.Cut(line, "#")
		p, e := netip.ParsePrefix(strings.TrimSpace(a))
		if !ok || e != nil || p.Bits() == 0 || p != p.Masked() || seen[p] {
			return nil, nil, fmt.Errorf("invalid corporate prefix")
		}
		seen[p] = true
		origins := strings.Split(strings.TrimSpace(b), ",")
		for _, asn := range origins {
			if policy[asn] == [2]string{} {
				return nil, nil, fmt.Errorf("unknown ASN %s", asn)
			}
		}
		prefixes = append(prefixes, asnPrefix{p, origins})
	}
	if len(policy) == 0 || len(prefixes) == 0 {
		return nil, nil, fmt.Errorf("empty ASN inventory")
	}
	sort.Slice(prefixes, func(i, j int) bool {
		if prefixes[i].prefix.Bits() != prefixes[j].prefix.Bits() {
			return prefixes[i].prefix.Bits() > prefixes[j].prefix.Bits()
		}
		return prefixes[i].prefix.String() < prefixes[j].prefix.String()
	})
	return policy, prefixes, nil
}

func originFor(ip netip.Addr, prefixes []asnPrefix) asnPrefix {
	for _, p := range prefixes {
		if p.prefix.Contains(ip.Unmap()) {
			return p
		}
	}
	return asnPrefix{}
}

var nonPublicASNPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2001::/32"), netip.MustParsePrefix("3fff::/20"),
}

func publicASNIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Is4In6() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.String() == "168.63.129.16" {
		return false
	}
	if ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return false
	}
	for _, p := range nonPublicASNPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func asnHost(raw string) string {
	host, err := idna.Lookup.ToASCII(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), ".")))
	if err != nil || !validDiscoveryDomain(host) {
		return ""
	}
	return host
}

func discoverASNs(ctx context.Context, input asnInput, policy map[string][2]string, prefixes []asnPrefix, dns asnDNS, eligible func(string) bool) asnResult {
	if dns == nil {
		dns = &net.Resolver{PreferGo: true, StrictErrors: true}
	}
	r := asnResult{Observed: map[string][]string{}, Unobserved: []string{}, NoUniqueCorePrefix: []string{}, Sampled: []string{}, Candidates: []asnObservation{}, Cursor: input.Cursor}
	// Classify the real DNS observations, including shared/multi-origin matches.
	for host, ips := range input.Observed {
		matched := map[string]bool{}
		for _, raw := range ips {
			ip, e := netip.ParseAddr(raw)
			if e != nil || !publicASNIP(ip) {
				continue
			}
			for _, asn := range originFor(ip, prefixes).origins {
				matched[asn] = true
			}
		}
		for asn := range matched {
			r.Observed[asn] = append(r.Observed[asn], host)
		}
	}
	for _, hosts := range r.Observed {
		sort.Strings(hosts)
	}
	byASN := map[string][]asnPrefix{}
	for _, p := range prefixes {
		if len(p.origins) == 1 && policy[p.origins[0]][0] == "CORE_CORPORATE" {
			byASN[p.origins[0]] = append(byASN[p.origins[0]], p)
		}
	}
	var uncovered, covered []string
	for asn, role := range policy {
		if len(r.Observed[asn]) == 0 {
			r.Unobserved = append(r.Unobserved, asn)
		}
		if role[0] != "CORE_CORPORATE" {
			continue
		}
		if len(byASN[asn]) == 0 {
			r.NoUniqueCorePrefix = append(r.NoUniqueCorePrefix, asn)
			continue
		}
		if len(r.Observed[asn]) == 0 {
			uncovered = append(uncovered, asn)
		} else {
			covered = append(covered, asn)
		}
	}
	sort.Strings(r.Unobserved)
	sort.Strings(r.NoUniqueCorePrefix)
	// Keyset rotation is stable under registry changes. Unobserved CORE first.
	rotate := func(names []string) []string {
		sort.Strings(names)
		i := sort.Search(len(names), func(i int) bool { return names[i] > input.Cursor })
		return append(append([]string{}, names[i:]...), names[:i]...)
	}
	order := append(rotate(uncovered), rotate(covered)...)
	seen := map[string]bool{}
	for name := range input.Observed {
		seen[name] = true
	}
	for _, asn := range order {
		if len(r.Sampled) >= asnSampleLimit || ctx.Err() != nil {
			break
		}
		r.Sampled = append(r.Sampled, asn)
		r.Cursor = asn
		// One address in one deterministically rotating prefix per ASN/day. No IP sweep.
		ps := byASN[asn]
		h := sha256.Sum256([]byte(input.Day + "/" + asn))
		p := ps[(int(h[0])*256+int(h[1]))%len(ps)].prefix
		ip := p.Addr()
		for range 1 + int(h[2]%8) {
			next := ip.Next()
			if !p.Contains(next) {
				break
			}
			ip = next
		}
		if !publicASNIP(ip) {
			continue
		}
		origin := originFor(ip, prefixes)
		if len(origin.origins) != 1 || origin.origins[0] != asn {
			continue
		}
		q, cancel := context.WithTimeout(ctx, 2*time.Second)
		r.DNS++
		names, err := dns.LookupAddr(q, ip.String())
		cancel()
		if err != nil {
			r.Errors++
			continue
		}
		sort.Strings(names)
		checked := 0
		queried := map[string]bool{}
		for _, raw := range names {
			host := asnHost(raw)
			if host == "" || seen[host] || queried[host] || !eligible(host) {
				continue
			}
			if checked >= 2 || len(r.Candidates) >= asnSampleLimit || ctx.Err() != nil {
				break
			}
			checked++
			queried[host] = true
			q, cancel := context.WithTimeout(ctx, 2*time.Second)
			r.DNS++
			ips, err := dns.LookupNetIP(q, "ip", host+".")
			cancel()
			if err != nil {
				r.Errors++
				continue
			}
			confirmed, unique := false, true
			for _, a := range ips {
				match := originFor(a, prefixes)
				if !publicASNIP(a) || len(match.origins) != 1 || match.origins[0] != asn {
					unique = false
					break
				}
				if a == ip {
					confirmed = true
				}
			}
			if !confirmed || !unique {
				continue
			}
			seen[host] = true
			r.Candidates = append(r.Candidates, asnObservation{host, asn, ip.String(), policy[asn][1], origin.prefix.String()})
		}
	}
	return r
}

func asnDiscoveryCommand(args []string) error {
	if len(args) != 5 {
		return fmt.Errorf("usage: geosite-delta asn-discovery POLICY PREFIXES DAT REVIEWS DENYLIST")
	}
	policy, prefixes, err := readASNInventory(args[0], args[1])
	if err != nil {
		return err
	}
	cats, err := decode(args[2])
	if err != nil {
		return err
	}
	reviews, err := loadReviewDecisions(args[3])
	if err != nil {
		return err
	}
	b, err := os.ReadFile(args[4])
	if err != nil {
		return err
	}
	deny := asnDenylist(string(b))

	var input asnInput
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		return err
	}
	if input.Cursor != "" {
		n, e := strconv.ParseUint(strings.TrimPrefix(input.Cursor, "AS"), 10, 32)
		if e != nil || n == 0 || input.Cursor != fmt.Sprintf("AS%d", n) {
			return fmt.Errorf("invalid ASN cursor")
		}
	}
	if _, err := time.Parse("2006-01-02", input.Day); err != nil {
		return err
	}
	eligible := func(host string) bool {
		if compactDiscoveryTarget(host) || excludedDiscoveryPolicy(host) {
			return false
		}
		if _, ok := reviews[host]; ok {
			return false
		}
		for _, r := range cats {
			if covered(r, host, false) {
				return false
			}
		}
		if asnDenied(host, deny) {
			return false
		}

		last := host[strings.LastIndex(host, ".")+1:]
		if _, err := strconv.ParseUint(last, 10, 64); err == nil {
			return false
		}
		switch last {
		case "local", "localhost", "internal", "invalid", "test", "example", "onion", "arpa":
			return false
		}
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	return json.NewEncoder(os.Stdout).Encode(discoverASNs(ctx, input, policy, prefixes, &net.Resolver{PreferGo: true, StrictErrors: true}, eligible))
}

func asnDenylist(raw string) []string {
	var deny []string
	for _, line := range strings.Split(raw, "\n") {
		s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(line), "."))
		if s != "" && !strings.HasPrefix(s, "#") {
			deny = append(deny, s)
		}
	}
	return deny
}

func asnDenied(host string, deny []string) bool {
	for _, d := range deny {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}
