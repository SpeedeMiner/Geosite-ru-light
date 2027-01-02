package corporate

// Bounded ASN-driven research. PTR is a hint, not ownership or routing proof.
import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
	"golang.org/x/net/idna"
)

const (
	asnSampleLimit        = 24
	asnUncoveredIPsPerASN = 3
)

type ASNPrefix struct {
	Prefix  netip.Prefix
	Origins []string
}
type asnPrefix = ASNPrefix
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
	NoPTRIPs           []string            `json:"no_ptr_ips"`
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
		if prefixes[i].Prefix.Bits() != prefixes[j].Prefix.Bits() {
			return prefixes[i].Prefix.Bits() > prefixes[j].Prefix.Bits()
		}
		return prefixes[i].Prefix.String() < prefixes[j].Prefix.String()
	})
	return policy, prefixes, nil
}

func originFor(ip netip.Addr, prefixes []asnPrefix) asnPrefix {
	for _, p := range prefixes {
		if p.Prefix.Contains(ip.Unmap()) {
			return p
		}
	}
	return asnPrefix{}
}

func publicASNIP(ip netip.Addr) bool {
	return common.PublicASNIP(ip)
}

func asnHost(raw string) string {
	host, err := idna.Lookup.ToASCII(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), ".")))
	if err != nil || !validDomain(host) {
		return ""
	}
	return host
}

func selectASNProbeIPs(day, asn string, ps []asnPrefix, allPrefixes []asnPrefix, maxIPs int) []netip.Addr {
	if maxIPs <= 0 {
		return nil
	}
	v4 := make([]asnPrefix, 0, len(ps))
	for _, p := range ps {
		if p.Prefix.Addr().Is4() {
			v4 = append(v4, p)
		}
	}
	if len(v4) == 0 {
		return nil
	}
	h := sha256.Sum256([]byte(day + "/" + asn))
	startIdx := (int(h[0])*256 + int(h[1])) % len(v4)
	picked := map[netip.Addr]bool{}
	out := make([]netip.Addr, 0, maxIPs)
	for slot := 0; slot < maxIPs; slot++ {
		p := v4[(startIdx+slot)%len(v4)].Prefix
		bits := p.Bits()
		a4 := p.Addr().As4()
		base := binary.BigEndian.Uint32(a4[:])
		size := uint64(1) << (32 - bits)
		var step uint64
		if slot == 0 {
			step = uint64(1 + int(h[2]%8))
			if step >= size {
				step = size - 1
			}
		} else if bits == 32 {
			step = 0
		} else if bits == 31 {
			step = uint64(h[2+slot]) % size
		} else {
			span := size - 2
			step = 1 + (uint64(h[2+slot])+uint64(slot*8))%span
		}
		attempts := size
		if attempts > 16 {
			attempts = 16
		}
		for k := uint64(0); k < attempts; k++ {
			var cand uint32
			if bits == 32 {
				cand = base
			} else if bits == 31 || slot == 0 && k == 0 {
				cand = base + uint32((step+k)%size)
			} else {
				span := size - 2
				cand = base + uint32(1+((step+k)%span))
			}
			ip := netip.AddrFrom4([4]byte{byte(cand >> 24), byte(cand >> 16), byte(cand >> 8), byte(cand)})
			if !p.Contains(ip) || !ip.Is4() || !publicASNIP(ip) || picked[ip] {
				continue
			}
			origin := originFor(ip, allPrefixes)
			if len(origin.Origins) != 1 || origin.Origins[0] != asn {
				continue
			}
			picked[ip] = true
			out = append(out, ip)
			break
		}
	}
	return out
}

func discoverASNs(ctx context.Context, input asnInput, policy map[string][2]string, prefixes []asnPrefix, dns asnDNS, eligible func(string) bool) asnResult {
	r := asnResult{Observed: map[string][]string{}, Unobserved: []string{}, NoUniqueCorePrefix: []string{}, Sampled: []string{}, Candidates: []asnObservation{}, NoPTRIPs: []string{}, Cursor: input.Cursor}
	// Classify the real DNS observations, including shared/multi-origin matches.
	for host, ips := range input.Observed {
		matched := map[string]bool{}
		for _, raw := range ips {
			ip, e := netip.ParseAddr(raw)
			if e != nil || !publicASNIP(ip) {
				continue
			}
			for _, asn := range originFor(ip, prefixes).Origins {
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
		if len(p.Origins) == 1 && policy[p.Origins[0]][0] == "CORE_CORPORATE" {
			byASN[p.Origins[0]] = append(byASN[p.Origins[0]], p)
		}
	}
	var uncovered, covered []string
	uncoveredSet := map[string]bool{}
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
			uncoveredSet[asn] = true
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
		isUncovered := uncoveredSet[asn]
		maxIPs := 1
		if isUncovered {
			maxIPs = asnUncoveredIPsPerASN
		}
		// Deterministically sample up to 3 public IPv4s per uncovered ASN (1 for covered). No IP sweep.
		probeIPs := selectASNProbeIPs(input.Day, asn, byASN[asn], prefixes, maxIPs)
		asnFound := 0
		var asnNoPTR []string
		for _, ip := range probeIPs {
			if ctx.Err() != nil || len(r.Candidates) >= asnSampleLimit {
				break
			}
			origin := originFor(ip, prefixes)
			if len(origin.Origins) != 1 || origin.Origins[0] != asn {
				continue
			}
			q, cancel := context.WithTimeout(ctx, 2*time.Second)
			r.DNS++
			names, err := dns.LookupAddr(q, ip.String())
			cancel()
			if err != nil {
				r.Errors++
				if isUncovered {
					asnNoPTR = append(asnNoPTR, ip.String())
				}
				continue
			}
			sort.Strings(names)
			checked := 0
			ipFound := 0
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
					if !publicASNIP(a) || len(match.Origins) != 1 || match.Origins[0] != asn {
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
				r.Candidates = append(r.Candidates, asnObservation{host, asn, ip.String(), policy[asn][1], origin.Prefix.String()})
				ipFound++
			}
			if ipFound > 0 {
				asnFound += ipFound
				break
			}
			if isUncovered {
				asnNoPTR = append(asnNoPTR, ip.String())
			}
		}
		if isUncovered && asnFound == 0 && len(asnNoPTR) > 0 {
			r.NoPTRIPs = append(r.NoPTRIPs, asnNoPTR...)
		}
	}
	return r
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
