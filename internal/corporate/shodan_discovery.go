package corporate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	shodanMaxBodyBytes    = 1 << 20
	shodanMaxIPs          = 24
	shodanMaxCandidates   = 16
	shodanMaxChecksPerIP  = 4
	shodanParallelism     = 2
	shodanRequestTimeout  = 5 * time.Second
	shodanScheduleBudget  = 15 * time.Second
	shodanScheduleReserve = 4 * time.Second
)

type shodanHTTPError struct {
	StatusCode int
}

func (e *shodanHTTPError) Error() string {
	return fmt.Sprintf("HTTP %d", e.StatusCode)
}

func shodanImmediateBlock(err error) bool {
	if err == nil {
		return false
	}
	var he *shodanHTTPError
	if errors.As(err, &he) {
		return he.StatusCode == http.StatusTooManyRequests ||
			he.StatusCode == http.StatusForbidden ||
			he.StatusCode >= 500
	}
	return true
}

type shodanRunBreaker struct {
	mu       sync.Mutex
	disabled bool
}

func (b *shodanRunBreaker) Allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.disabled
}

func (b *shodanRunBreaker) Block() {
	b.mu.Lock()
	b.disabled = true
	b.mu.Unlock()
}

type shodanScheduleInput struct {
	Observed      map[string][]string `json:"observed"`
	FallbackIPs   []string            `json:"fallback_ips,omitempty"`
	Cursor        string              `json:"cursor"`
	Limit         int                 `json:"limit"`
	BudgetSeconds float64             `json:"budget_seconds"`
}

type shodanObservation struct {
	Domain string `json:"domain"`
	ASN    string `json:"asn"`
	IP     string `json:"ip"`
	Group  string `json:"group"`
	Prefix string `json:"prefix"`
}

type shodanWarning struct {
	Seed  string `json:"seed"`
	Error string `json:"error"`
}

type shodanScheduleResult struct {
	Candidates []shodanObservation `json:"candidates"`
	Warnings   []shodanWarning     `json:"warnings"`
	Attempted  []string            `json:"attempted"`
	Cursor     string              `json:"cursor"`
	DNS        int                 `json:"dns"`
	Errors     int                 `json:"errors"`
}

func shodanClient() *http.Client {
	transport := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		TLSHandshakeTimeout: 3 * time.Second,
		MaxIdleConnsPerHost: 4,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   shodanRequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func fetchShodanInternetDB(ctx context.Context, client *http.Client, breaker *shodanRunBreaker, ip string) ([]string, error) {
	return fetchShodanInternetDBFromBase(ctx, client, breaker, "https://internetdb.shodan.io", ip)
}

func fetchShodanInternetDBFromBase(ctx context.Context, client *http.Client, breaker *shodanRunBreaker, baseURL, ip string) ([]string, error) {
	parsed, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || !parsed.Is4() || !publicASNIP(parsed) {
		return nil, fmt.Errorf("invalid public IPv4")
	}
	if breaker != nil && !breaker.Allow() {
		return nil, fmt.Errorf("circuit open")
	}

	reqCtx, cancel := context.WithTimeout(ctx, shodanRequestTimeout)
	defer cancel()

	endpoint := strings.TrimRight(baseURL, "/") + "/" + url.PathEscape(parsed.String())
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("Shodan request build failed")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", corporateUserAgent)

	resp, err := client.Do(req)
	if err != nil {
		if breaker != nil && shodanImmediateBlock(err) {
			breaker.Block()
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return nil, fmt.Errorf("Shodan request timeout")
		}
		return nil, fmt.Errorf("Shodan network failure")
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return []string{}, nil
	}
	if resp.StatusCode != http.StatusOK {
		err := &shodanHTTPError{StatusCode: resp.StatusCode}
		if breaker != nil && shodanImmediateBlock(err) {
			breaker.Block()
		}
		return nil, err
	}

	var payload struct {
		Hostnames []string `json:"hostnames"`
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, shodanMaxBodyBytes+1))
	if readErr != nil || len(body) > shodanMaxBodyBytes || ctDecode(bytes.NewReader(body), &payload) != nil {
		if breaker != nil {
			breaker.Block()
		}
		return nil, fmt.Errorf("invalid Shodan response")
	}

	set := map[string]bool{}
	for _, raw := range payload.Hostnames {
		if h := asnHost(raw); h != "" {
			set[h] = true
		}
	}
	return ctSorted(set), nil
}

type shodanIPTarget struct {
	ip           netip.Addr
	asn          string
	group        string
	prefix       string
	fromFallback bool
}

func selectShodanTargets(observed map[string][]string, fallbackIPs []string, policy map[string][2]string, prefixes []asnPrefix, cursor string, limit int) []shodanIPTarget {
	if limit <= 0 {
		return []shodanIPTarget{}
	}
	seen := map[string]bool{}
	var asnOrder []string
	byASN := map[string][]shodanIPTarget{}
	for _, raw := range fallbackIPs {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || !addr.Is4() || !publicASNIP(addr) {
			continue
		}
		key := addr.String()
		if seen[key] {
			continue
		}
		origin := originFor(addr, prefixes)
		if len(origin.Origins) != 1 {
			continue
		}
		asn := origin.Origins[0]
		role := policy[asn]
		if role[0] != "CORE_CORPORATE" {
			continue
		}
		seen[key] = true
		if _, exists := byASN[asn]; !exists {
			asnOrder = append(asnOrder, asn)
		}
		byASN[asn] = append(byASN[asn], shodanIPTarget{
			ip:           addr,
			asn:          asn,
			group:        role[1],
			prefix:       origin.Prefix.String(),
			fromFallback: true,
		})
	}

	out := make([]shodanIPTarget, 0, limit)
	for round := 0; len(out) < limit; round++ {
		added := false
		for _, asn := range asnOrder {
			list := byASN[asn]
			if round < len(list) {
				out = append(out, list[round])
				added = true
				if len(out) >= limit {
					break
				}
			}
		}
		if !added {
			break
		}
	}

	if len(out) < limit {
		for _, t := range selectShodanCoreIPs(observed, policy, prefixes, cursor, limit) {
			if seen[t.ip.String()] {
				continue
			}
			seen[t.ip.String()] = true
			out = append(out, t)
			if len(out) >= limit {
				break
			}
		}
	}
	return out
}

func selectShodanCoreIPs(observed map[string][]string, policy map[string][2]string, prefixes []asnPrefix, cursor string, limit int) []shodanIPTarget {
	unique := map[string]shodanIPTarget{}
	for _, ips := range observed {
		for _, raw := range ips {
			addr, err := netip.ParseAddr(strings.TrimSpace(raw))
			if err != nil || !addr.Is4() || !publicASNIP(addr) {
				continue
			}
			origin := originFor(addr, prefixes)
			if len(origin.Origins) != 1 {
				continue
			}
			asn := origin.Origins[0]
			role := policy[asn]
			if role[0] != "CORE_CORPORATE" {
				continue
			}
			key := addr.String()
			unique[key] = shodanIPTarget{
				ip:     addr,
				asn:    asn,
				group:  role[1],
				prefix: origin.Prefix.String(),
			}
		}
	}
	keys := make([]string, 0, len(unique))
	for k := range unique {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 || limit <= 0 {
		return []shodanIPTarget{}
	}
	start := sort.Search(len(keys), func(i int) bool { return keys[i] > cursor }) % len(keys)
	count := min(limit, len(keys))
	out := make([]shodanIPTarget, 0, count)
	for i := 0; i < count; i++ {
		out = append(out, unique[keys[(start+i)%len(keys)]])
	}
	return out
}

func runShodanDiscovery(
	ctx context.Context,
	in shodanScheduleInput,
	policy map[string][2]string,
	prefixes []asnPrefix,
	budget time.Duration,
	now func() time.Time,
	queryShodan func(ip string) ([]string, error),
	dns asnDNS,
	eligible func(string) bool,
) (shodanScheduleResult, error) {
	result := shodanScheduleResult{
		Candidates: []shodanObservation{},
		Warnings:   []shodanWarning{},
		Attempted:  []string{},
		Cursor:     in.Cursor,
	}
	if in.Limit < 0 || in.Limit > shodanMaxIPs || budget < 0 {
		return result, fmt.Errorf("invalid Shodan scheduling bounds")
	}
	if in.Limit == 0 {
		return result, nil
	}

	targets := selectShodanTargets(in.Observed, in.FallbackIPs, policy, prefixes, in.Cursor, in.Limit)
	if len(targets) == 0 {
		return result, nil
	}

	seen := map[string]bool{}
	for name := range in.Observed {
		seen[name] = true
	}

	deadline := now().Add(budget)
	breakerTripped := false
	for offset := 0; offset < len(targets); {
		if len(result.Candidates) >= shodanMaxCandidates || ctx.Err() != nil {
			break
		}
		if breakerTripped {
			for _, t := range targets[offset:] {
				result.Warnings = append(result.Warnings, shodanWarning{
					Seed:  t.ip.String(),
					Error: "Shodan: circuit open; skipping remaining IPs",
				})
			}
			break
		}
		if budget > 0 && deadline.Sub(now()) < shodanScheduleReserve {
			result.Warnings = append(result.Warnings, shodanWarning{
				Seed:  "shodan-internetdb",
				Error: "Shodan: budget exhausted",
			})
			break
		}

		batchSize := min(shodanParallelism, len(targets)-offset)
		wave := targets[offset : offset+batchSize]
		for _, t := range wave {
			if !t.fromFallback {
				result.Cursor = t.ip.String()
			}
			result.Attempted = append(result.Attempted, t.ip.String())
		}

		type response struct {
			names []string
			err   error
		}
		responses := make([]response, batchSize)
		var wg sync.WaitGroup
		wg.Add(batchSize)
		for i, t := range wave {
			go func(i int, ip string) {
				defer wg.Done()
				responses[i].names, responses[i].err = queryShodan(ip)
			}(i, t.ip.String())
		}
		wg.Wait()

		for i, t := range wave {
			if responses[i].err != nil {
				result.Errors++
				result.Warnings = append(result.Warnings, shodanWarning{
					Seed:  t.ip.String(),
					Error: "Shodan: " + responses[i].err.Error(),
				})
				if shodanImmediateBlock(responses[i].err) {
					breakerTripped = true
				}
				continue
			}

			checked := 0
			queried := map[string]bool{}
			for _, raw := range responses[i].names {
				host := asnHost(raw)
				if host == "" || seen[host] || queried[host] || !eligible(host) {
					continue
				}
				if checked >= shodanMaxChecksPerIP || len(result.Candidates) >= shodanMaxCandidates || ctx.Err() != nil {
					break
				}
				checked++
				queried[host] = true

				q, cancel := context.WithTimeout(ctx, 2*time.Second)
				result.DNS++
				ips, err := dns.LookupNetIP(q, "ip", host+".")
				cancel()
				if err != nil {
					result.Errors++
					continue
				}
				confirmed, unique := false, true
				for _, a := range ips {
					match := originFor(a, prefixes)
					if !publicASNIP(a) || len(match.Origins) != 1 || match.Origins[0] != t.asn {
						unique = false
						break
					}
					if a == t.ip {
						confirmed = true
					}
				}
				if !confirmed || !unique {
					continue
				}
				seen[host] = true
				result.Candidates = append(result.Candidates, shodanObservation{
					Domain: host,
					ASN:    t.asn,
					IP:     t.ip.String(),
					Group:  t.group,
					Prefix: t.prefix,
				})
			}
		}
		offset += batchSize
	}
	return result, nil
}

type shodanReplayResolver struct {
	forward map[string][]netip.Addr
}

func (r *shodanReplayResolver) LookupAddr(context.Context, string) ([]string, error) {
	return nil, nil
}

func (r *shodanReplayResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	ips, ok := r.forward[strings.TrimSuffix(host, ".")]
	if !ok {
		return nil, fmt.Errorf("no fixture forward DNS")
	}
	return ips, nil
}
