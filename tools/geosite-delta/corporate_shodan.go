package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	shodanMaxBodyBytes    = 1 << 20
	shodanMaxIPs          = 12
	shodanMaxCandidates   = 8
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
	parsed, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || !parsed.Is4() || !publicASNIP(parsed) {
		return nil, fmt.Errorf("invalid public IPv4")
	}
	if breaker != nil && !breaker.Allow() {
		return nil, fmt.Errorf("circuit open")
	}

	reqCtx, cancel := context.WithTimeout(ctx, shodanRequestTimeout)
	defer cancel()

	endpoint := "https://internetdb.shodan.io/" + url.PathEscape(parsed.String())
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
	ip     netip.Addr
	asn    string
	group  string
	prefix string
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
			if len(origin.origins) != 1 {
				continue
			}
			asn := origin.origins[0]
			role := policy[asn]
			if role[0] != "CORE_CORPORATE" {
				continue
			}
			key := addr.String()
			unique[key] = shodanIPTarget{
				ip:     addr,
				asn:    asn,
				group:  role[1],
				prefix: origin.prefix.String(),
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
	if dns == nil {
		dns = &net.Resolver{PreferGo: true, StrictErrors: true}
	}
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

	targets := selectShodanCoreIPs(in.Observed, policy, prefixes, in.Cursor, in.Limit)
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
			result.Cursor = t.ip.String()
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
					if !publicASNIP(a) || len(match.origins) != 1 || match.origins[0] != t.asn {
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

func corporateShodanCommand(args []string) error {
	if len(args) != 6 || (args[0] != "schedule" && args[0] != "schedule-replay") {
		return fmt.Errorf("usage: geosite-delta corporate-shodan schedule|schedule-replay POLICY PREFIXES DAT REVIEWS DENYLIST")
	}
	policy, prefixes, err := readASNInventory(args[1], args[2])
	if err != nil {
		return err
	}
	cats, err := decode(args[3])
	if err != nil {
		return err
	}
	reviews, err := loadReviewDecisions(args[4])
	if err != nil {
		return err
	}
	b, err := os.ReadFile(args[5])
	if err != nil {
		return err
	}
	deny := asnDenylist(string(b))

	var input struct {
		shodanScheduleInput
		Fixtures map[string]struct {
			Hostnames  []string `json:"hostnames"`
			Error      string   `json:"error"`
			StatusCode int      `json:"status_code"`
		} `json:"fixtures"`
		ForwardDNS map[string][]string `json:"forward_dns"`
	}
	if err := ctDecode(io.LimitReader(os.Stdin, 4*1024*1024+1), &input); err != nil {
		return fmt.Errorf("invalid Shodan request")
	}
	if input.Cursor != "" {
		addr, err := netip.ParseAddr(input.Cursor)
		if err != nil || !addr.Is4() || addr.String() != input.Cursor {
			return fmt.Errorf("invalid Shodan IP cursor")
		}
	}
	if input.BudgetSeconds < 0 || input.BudgetSeconds > 120 {
		return fmt.Errorf("invalid Shodan schedule budget")
	}
	budget := time.Duration(input.BudgetSeconds * float64(time.Second))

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

	ctx := context.Background()
	cancel := func() {}
	if budget > 0 {
		ctx, cancel = context.WithTimeout(ctx, budget)
	}
	defer cancel()
	var now func() time.Time
	var queryShodan func(string) ([]string, error)
	var resolver asnDNS
	switch args[0] {
	case "schedule":
		if input.Fixtures != nil || input.ForwardDNS != nil || budget > shodanScheduleBudget {
			return fmt.Errorf("invalid live Shodan schedule")
		}
		client := shodanClient()
		defer client.CloseIdleConnections()
		breaker := &shodanRunBreaker{}
		now = time.Now
		queryShodan = func(ip string) ([]string, error) {
			return fetchShodanInternetDB(ctx, client, breaker, ip)
		}
		resolver = &net.Resolver{PreferGo: true, StrictErrors: true}
	case "schedule-replay":
		if input.Fixtures == nil {
			return fmt.Errorf("missing offline Shodan fixtures")
		}
		now = func() time.Time { return time.Unix(0, 0) }
		queryShodan = func(ip string) ([]string, error) {
			row, ok := input.Fixtures[ip]
			if !ok {
				return nil, fmt.Errorf("missing offline Shodan fixture")
			}
			if row.StatusCode == http.StatusNotFound {
				return []string{}, nil
			}
			if row.StatusCode >= 400 {
				return nil, &shodanHTTPError{StatusCode: row.StatusCode}
			}
			if row.Error != "" {
				return nil, fmt.Errorf("%s", row.Error)
			}
			return row.Hostnames, nil
		}
		fwd := map[string][]netip.Addr{}
		for host, rawIPs := range input.ForwardDNS {
			for _, raw := range rawIPs {
				if addr, err := netip.ParseAddr(raw); err == nil {
					fwd[host] = append(fwd[host], addr)
				}
			}
		}
		resolver = &shodanReplayResolver{forward: fwd}
	}

	out, err := runShodanDiscovery(ctx, input.shodanScheduleInput, policy, prefixes, budget, now, queryShodan, resolver, eligible)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
