package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// The caller resolves roots with the production-pinned ICANN-only PSL. This
// command is evidence-only; State and scope validators remain independent.
type registrationTarget struct {
	Host string `json:"host"`
	Root string `json:"root"`
}
type registrationRequest struct {
	Targets         []registrationTarget `json:"targets"`
	Budget          float64              `json:"budget"`
	DomainTimeout   float64              `json:"domain_timeout"`
	RequireRegistry bool                 `json:"require_registry"`
}
type registrationRegistry struct {
	counts       registrationCounts
	next         map[string]time.Time
	services     map[string][]string
	loaded       bool
	whoisServers map[string]string
	https        func(context.Context, string, int64, registrationCounts) (any, error)
	whois        func(context.Context, string, string, registrationCounts) (any, error)
	parent       func(context.Context, string, registrationCounts) registrationRow
	now          func() time.Time
	sleep        func(context.Context, time.Duration) error
}

func registrationWait(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
func newRegistrationRegistry() *registrationRegistry {
	return &registrationRegistry{counts: registrationCounts{}, next: map[string]time.Time{}, whoisServers: map[string]string{}, https: registrationHTTPS, whois: registrationWHOIS, now: time.Now, sleep: registrationWait, parent: func(ctx context.Context, root string, c registrationCounts) registrationRow {
		return registrationParent(ctx, root, false, registrationDNS{net.DefaultResolver.LookupNS, net.DefaultResolver.LookupIP, func(ctx context.Context, addr, root string) (dnsmessage.Message, error) {
			return registrationDNSExchange(ctx, addr, root, dnsmessage.TypeNS, false, 3*time.Second, c)
		}}, c)
	}}
}
func (r *registrationRegistry) rate(ctx context.Context, tld, server string) error {
	keys := []string{"tld:" + tld, "server:" + strings.TrimSuffix(strings.ToLower(server), ".")}
	now := r.now()
	var delay time.Duration
	for _, k := range keys {
		if d := r.next[k].Sub(now); d > delay {
			delay = d
		}
	}
	if delay > 0 {
		if err := r.sleep(ctx, delay); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	now = r.now()
	for _, k := range keys {
		r.next[k] = now.Add(time.Second)
	}
	return nil
}
func (r *registrationRegistry) read(ctx context.Context, raw string) (int, any, error) {
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	value, err := r.https(ctx, raw, 1048576, r.counts)
	if err != nil {
		return 0, nil, err
	}
	parts, ok := value.([]any)
	if !ok || len(parts) != 2 {
		return 0, nil, fmt.Errorf("invalid registry response")
	}
	code, ok := parts[0].(int)
	if !ok {
		return 0, nil, fmt.Errorf("invalid registry status")
	}
	var data any
	b, ok := parts[1].(json.RawMessage)
	if !ok || json.Unmarshal(b, &data) != nil {
		return 0, nil, fmt.Errorf("invalid registry JSON")
	}
	return code, data, nil
}
func (r *registrationRegistry) bootstrap(ctx context.Context) (map[string][]string, error) {
	r.counts["cache_lookups"]++
	if r.loaded {
		r.counts["cache_hits"]++
		return r.services, nil
	}
	code, raw, err := r.read(ctx, "https://data.iana.org/rdap/dns.json")
	if err != nil {
		return nil, err
	}
	obj, ok := raw.(map[string]any)
	if !ok || code != 200 {
		return nil, fmt.Errorf("IANA bootstrap unavailable")
	}
	rows, ok := obj["services"].([]any)
	if !ok {
		return nil, fmt.Errorf("IANA bootstrap unavailable")
	}
	out := map[string][]string{}
	for _, raw := range rows {
		row, ok := raw.([]any)
		if !ok || len(row) != 2 {
			return nil, fmt.Errorf("invalid IANA service")
		}
		suffixes, ok := row[0].([]any)
		if !ok {
			return nil, fmt.Errorf("invalid IANA suffixes")
		}
		urls, ok := row[1].([]any)
		if !ok {
			return nil, fmt.Errorf("invalid IANA URLs")
		}
		safe := []string{}
		for _, v := range urls {
			u, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("invalid IANA URL")
			}
			if strings.HasPrefix(u, "https://") {
				safe = append(safe, u)
			}
		}
		for _, v := range suffixes {
			s, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("invalid IANA suffix")
			}
			out[strings.ToLower(s)] = safe
		}
	}
	r.services = out
	r.loaded = true
	return out, nil
}
func registrationStatus(status string) registrationRow { return registrationRow{"status": status} }
func registrationTLD(root string) string               { return root[strings.LastIndexByte(root, '.')+1:] }
func (r *registrationRegistry) rdap(ctx context.Context, root string, services map[string][]string) registrationRow {
	tld := registrationTLD(root)
	urls, ok := services[tld]
	if !ok {
		return registrationStatus("no_bootstrap")
	}
	if len(urls) == 0 {
		return registrationRow{"status": "inconclusive", "reason": "no_https_registry"}
	}
	for i, base := range urls {
		if i >= 3 || ctx.Err() != nil {
			break
		}
		raw := strings.TrimRight(base, "/") + "/domain/" + root
		u, e := url.Parse(raw)
		if e != nil || u.Hostname() == "" {
			continue
		}
		if r.rate(ctx, tld, u.Hostname()) != nil {
			break
		}
		code, data, e := r.read(ctx, raw)
		if e != nil {
			continue
		}
		obj, ok := data.(map[string]any)
		if !ok {
			continue
		}
		name, _ := obj["ldhName"].(string)
		if code == 200 && obj["objectClassName"] == "domain" && registrationLDHName.MatchString(name) && strings.ToLower(strings.TrimRight(name, ".")) == root {
			return registrationRow{"status": "registered", "url": raw, "http": code}
		}
		if code == 404 && obj["errorCode"] == float64(404) {
			return registrationRow{"status": "absent", "url": raw, "http": code}
		}
	}
	return registrationStatus("inconclusive")
}

// Python's previous regular expressions used Unicode whitespace. In particular
// a registered identity must still veto a contradictory negative reply even
// when the registry uses non-ASCII spaces.
const registrationWhitespace = `[\t\n\v\f\r\x1c-\x1f\x{85}\p{Z}]`

var registrationLDHName = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)
var registrationWHOISReferral = regexp.MustCompile(`(?im)^whois:` + registrationWhitespace + `*([a-z0-9.-]+)` + registrationWhitespace + `*$`)
var registrationWHOISFailure = regexp.MustCompile(`(?i)rate limit|too many|quota|try again|temporarily|access denied|blocked`)

func (r *registrationRegistry) queryWHOIS(ctx context.Context, server, name string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	value, e := r.whois(ctx, server, name, r.counts)
	if e != nil {
		return "", e
	}
	s, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("invalid WHOIS reply")
	}
	return s, nil
}
func (r *registrationRegistry) whoisServer(ctx context.Context, tld string) (string, error) {
	r.counts["cache_lookups"]++
	if s, ok := r.whoisServers[tld]; ok {
		r.counts["cache_hits"]++
		return s, nil
	}
	if e := r.rate(ctx, tld, "whois.iana.org"); e != nil {
		return "", e
	}
	reply, e := r.queryWHOIS(ctx, "whois.iana.org", tld)
	if e != nil {
		return "", e
	}
	s := ""
	if m := registrationWHOISReferral.FindStringSubmatch(reply); m != nil {
		s = strings.ToLower(m[1])
	}
	r.whoisServers[tld] = s
	return s, nil
}
func registrationWHOISVerdict(root, server, reply string) registrationRow {
	out := registrationRow{"status": "inconclusive", "server": server}
	reply = strings.NewReplacer("İ", "i", "ı", "i").Replace(reply)
	if registrationWHOISFailure.MatchString(reply) {
		return out
	}
	escaped := regexp.QuoteMeta(root)
	if regexp.MustCompile(`(?im)^Domain Name:` + registrationWhitespace + `*` + escaped + registrationWhitespace + `*$`).MatchString(reply) {
		out["status"] = "registered"
		return out
	}
	negatives := map[string]string{"whois.verisign-grs.com": `^No match for "` + escaped + `"\.?$`, "whois.nic.uk": `^\s*No match for "` + escaped + `"\.?\s*$`, "whois.denic.de": `^Status:\s*free\s*$`, "whois.nic.fr": `^%%\s*NOT FOUND\s*$`}
	if p, ok := negatives[server]; ok && regexp.MustCompile(`(?im)`+strings.ReplaceAll(p, `\s`, registrationWhitespace)).MatchString(reply) {
		out["status"] = "absent"
	}
	return out
}
func (r *registrationRegistry) whoisCheck(ctx context.Context, root string) registrationRow {
	tld := registrationTLD(root)
	server, e := r.whoisServer(ctx, tld)
	if e != nil {
		return registrationStatus("inconclusive")
	}
	if server == "" {
		return registrationRow{"status": "inconclusive", "reason": "no_iana_whois"}
	}
	if r.rate(ctx, tld, server) != nil {
		return registrationStatus("inconclusive")
	}
	reply, e := r.queryWHOIS(ctx, server, root)
	if e != nil {
		return registrationStatus("inconclusive")
	}
	return registrationWHOISVerdict(root, server, reply)
}
func (r *registrationRegistry) check(ctx context.Context, root string, require bool, services func(context.Context) (map[string][]string, error)) registrationRow {
	out := registrationRow{"registrable_domain": root, "status": "inconclusive"}
	dns := r.parent(ctx, root, r.counts)
	out["dns"] = dns
	status := dns["status"]
	if status == "delegated" && !require {
		out["status"] = "registered"
		return out
	}
	if status != "delegated" && status != "absent" {
		return out
	}
	s, e := services(ctx)
	if e != nil {
		out["error"] = "ValueError"
		return out
	}
	rd := r.rdap(ctx, root, s)
	out["rdap"] = rd
	registry := rd
	if status == "absent" && rd["status"] == "no_bootstrap" {
		registry = r.whoisCheck(ctx, root)
		out["whois"] = registry
	}
	if registry["status"] == "registered" {
		out["status"] = "registered"
	} else if status == "absent" && registry["status"] == "absent" {
		out["status"] = "unregistered"
	}
	return out
}
func (r *registrationRegistry) independent(ctx context.Context, root string) (registrationRow, []registrationRow) {
	attempts := []registrationRow{}
	for _, delay := range []time.Duration{0, 2 * time.Second, 5 * time.Second} {
		if delay > 0 && r.sleep(ctx, delay) != nil {
			break
		}
		if ctx.Err() != nil {
			break
		}
		s, e := r.bootstrap(ctx)
		row := registrationRow{"status": "inconclusive", "error": "ValueError"}
		if e == nil {
			row = r.rdap(ctx, root, s)
		}
		attempts = append(attempts, row)
		if row["status"] != "inconclusive" {
			break
		}
	}
	if len(attempts) == 0 {
		return registrationStatus("inconclusive"), attempts
	}
	return attempts[len(attempts)-1], attempts
}
func registrationSafeRoot(t registrationTarget) bool {
	return strings.Contains(t.Host, ".") && strings.Contains(t.Root, ".") && vpnValidHost(t.Host) && vpnValidHost(t.Root) && !compactDiscoveryTarget(t.Host) && !compactDiscoveryTarget(t.Root) && (t.Host == t.Root || strings.HasSuffix(t.Host, "."+t.Root))
}
func registrationDeadline(root string) registrationRow {
	return registrationRow{"status": "inconclusive", "registrable_domain": root, "reason": "registration_domain_deadline"}
}
func (r *registrationRegistry) run(ctx context.Context, mode string, req registrationRequest) map[string]registrationRow {
	result := map[string]registrationRow{}
	groups := map[string][]string{}
	order := []string{}
	for _, t := range req.Targets {
		if !registrationSafeRoot(t) {
			result[t.Host] = registrationRow{"status": "inconclusive", "reason": "no_safe_registrable_domain"}
			continue
		}
		if len(groups[t.Root]) == 0 {
			order = append(order, t.Root)
		}
		groups[t.Root] = append(groups[t.Root], t.Host)
	}
	services := r.bootstrap
	if mode == "batch" && len(req.Targets) > 0 {
		s, e := r.bootstrap(ctx)
		if e == nil {
			services = func(context.Context) (map[string][]string, error) { return s, nil }
		}
	}
	duration := time.Duration(req.DomainTimeout * float64(time.Second))
	for _, root := range order {
		if ctx.Err() != nil {
			break
		}
		if mode == "batch" {
			d, _ := ctx.Deadline()
			if time.Until(d) < duration {
				break
			}
		}
		rootCtx, cancel := context.WithTimeout(ctx, duration)
		row := r.check(rootCtx, root, req.RequireRegistry, services)
		if rootCtx.Err() != nil {
			row = registrationDeadline(root)
			if mode == "check" {
				delete(row, "registrable_domain")
			}
		}
		cancel()
		if mode == "review" {
			reviewCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
			v, attempts := r.independent(reviewCtx, root)
			cancel()
			row = registrationRow{"registration": row, "independent_rdap": v, "independent_rdap_attempts": attempts}
		}
		if mode == "batch" {
			r.counts["cache_lookups"] += len(groups[root])
			r.counts["cache_hits"] += len(groups[root]) - 1
		}
		for _, host := range groups[root] {
			result[host] = row
		}
	}
	for _, t := range req.Targets {
		if _, ok := result[t.Host]; !ok {
			result[t.Host] = registrationRow{"status": "inconclusive", "reason": "batch_budget_exhausted"}
		}
	}
	return result
}
func registrationRegistryCommand(mode string) error {
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 65537))
	if e != nil || len(raw) > 65536 {
		return fmt.Errorf("registration request too large")
	}
	var req registrationRequest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if e = decoder.Decode(&req); e != nil || decoder.Decode(new(any)) != io.EOF || req.Targets == nil {
		return fmt.Errorf("invalid registration request")
	}
	maxBudget := 360.0
	maxTargets := 40
	if mode == "review" {
		maxBudget = 1215
		maxTargets = 9
	}
	if len(req.Targets) > maxTargets || req.Budget <= 0 || req.Budget > maxBudget || req.DomainTimeout <= 0 || req.DomainTimeout > 45 || math.IsNaN(req.Budget) || math.IsNaN(req.DomainTimeout) || (mode == "check" && len(req.Targets) != 1) {
		return fmt.Errorf("invalid registration limits")
	}
	seen := map[string]bool{}
	for _, t := range req.Targets {
		if seen[t.Host] {
			return fmt.Errorf("duplicate registration host")
		}
		seen[t.Host] = true
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(req.Budget*float64(time.Second)))
	defer cancel()
	r := newRegistrationRegistry()
	value := r.run(ctx, mode, req)
	return json.NewEncoder(os.Stdout).Encode(registrationRow{"value": value, "counts": r.counts})
}
