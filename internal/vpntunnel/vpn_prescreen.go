package vpntunnel

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
)

// Cheap prescreens are scheduling hints only. No redirects, body, proxy,
// credentials, Russian CA fallback or non-public dial target is permitted.
const vpnPrescreenHostLimit = 5 * time.Second
const vpnPrescreenStageLimit = 2 * time.Second

// PublishedAuditShards defines the number of consecutive successful daily
// cycles required to audit every eligible published RU domain rule.
const PublishedAuditShards = 7
const vpnPrescreenConcurrency = 24

var vpnPrescreenFields = []string{"dns", "tcp", "tls", "http", "ct", "shodan", "rdap", "whois", "canary", "cache_hits", "cache_lookups"}

// PrescreenFields returns the operation counters included in prescreen results.
func PrescreenFields() []string { return append([]string(nil), vpnPrescreenFields...) }

type vpnPrescreenRequest struct {
	Suspended         []string `json:"suspended"`
	Published         []string `json:"published"`
	Priority          []string `json:"priority,omitempty"`
	Roots             []string `json:"roots,omitempty"`
	Day               string   `json:"day"`
	LastSuccessfulDay string   `json:"last_successful_day,omitempty"`
}
type vpnPrescreenHealth struct {
	DNS  bool `json:"dns"`
	TLS  bool `json:"tls"`
	HTTP *int `json:"http"`
}
type vpnPrescreenObservation struct {
	Host   string              `json:"host"`
	Health *vpnPrescreenHealth `json:"health"`
	Counts map[string]int      `json:"operation_counts"`
}

func vpnPrescreenRotate(names []string, day time.Time, limit int) []string {
	set := vpnAdmissionSet(names)
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	sort.Strings(out)
	if len(out) <= limit {
		return out
	}
	// Python date.toordinal(): 0001-01-01 is day 1. Unix days avoid
	// time.Duration overflow for dates more than 290 years apart.
	ordinal := day.Unix()/86400 + 719163
	start := int(ordinal * int64(limit) % int64(len(out)))
	return append(append([]string{}, out[start:min(start+limit, len(out))]...), out[:max(0, start+limit-len(out))]...)
}

func vpnPrescreenAddress(ips []netip.Addr) (netip.Addr, bool) {
	list := []netip.Addr{}
	for _, ip := range ips {
		ip = ip.Unmap().WithZone("")
		if common.PublicASNIP(ip) || ip.String() == "192.0.0.9" || ip.String() == "192.0.0.10" {
			list = append(list, ip)
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Is4() != list[j].Is4() {
			return list[i].Is4()
		}
		return list[i].String() < list[j].String()
	})
	if len(list) == 0 {
		return netip.Addr{}, false
	}
	return list[0], true
}

// A whole-host deadline expiring means no observation, not DNS/TLS failure.
// Otherwise retain the completed stages, including negative/failed attempts.
func vpnPrescreenProbe(parent context.Context, host string, lookup func(context.Context, string, string) ([]netip.Addr, error), dial func(context.Context, string, string) (net.Conn, error), config *tls.Config, runtime ...RuntimeDeps) (out vpnPrescreenObservation) {
	out.Host = host
	compact := false
	valid := vpnValidHost(host)
	if len(runtime) > 0 {
		if runtime[0].CompactTarget != nil {
			compact = runtime[0].CompactTarget(host)
		}
		if runtime[0].ValidHost != nil {
			valid = runtime[0].ValidHost(host)
		}
	}
	if !valid || compact {
		return out
	}
	ctx, cancel := context.WithTimeout(parent, vpnPrescreenHostLimit)
	defer cancel()
	defer func() {
		if ctx.Err() != nil {
			out.Health = nil
			out.Counts = nil
		}
	}()
	out.Health = &vpnPrescreenHealth{}
	out.Counts = map[string]int{}
	for _, k := range vpnPrescreenFields {
		out.Counts[k] = 0
	}
	out.Counts["dns"]++
	ips, err := lookup(ctx, "ip", host)
	if err != nil {
		return out
	}
	ip, ok := vpnPrescreenAddress(ips)
	if !ok {
		return out
	}
	out.Health.DNS = true
	out.Counts["tcp"]++
	stage, done := context.WithTimeout(ctx, vpnPrescreenStageLimit)
	conn, err := dial(stage, "tcp", net.JoinHostPort(ip.String(), "443"))
	done()
	if err != nil {
		return out
	}
	defer conn.Close()
	cfg := config.Clone()
	cfg.ServerName = host
	secure := tls.Client(conn, cfg)
	out.Counts["tls"]++
	stage, done = context.WithTimeout(ctx, vpnPrescreenStageLimit)
	err = secure.HandshakeContext(stage)
	done()
	if err != nil {
		return out
	}
	out.Health.TLS = true
	out.Counts["http"]++
	deadline := time.Now().Add(vpnPrescreenStageLimit)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	if err = secure.SetDeadline(deadline); err != nil {
		return out
	}
	if _, err = io.WriteString(secure, "HEAD / HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n"); err != nil {
		return out
	}
	reader := bufio.NewReader(io.LimitReader(secure, 128<<10))
	// Match http.client's handling of a 100 Continue, with an explicit
	// bound on all interim headers. Never follow an HTTP redirect.
	for i := 0; i < 8; i++ {
		resp, e := http.ReadResponse(reader, &http.Request{Method: http.MethodHead})
		if e != nil {
			return out
		}
		if resp.StatusCode == http.StatusContinue {
			continue
		}
		out.Health.HTTP = &resp.StatusCode
		return out
	}
	return out
}

func vpnPrescreenRootCovered(host string, roots map[string]bool) bool {
	if len(roots) == 0 {
		return false
	}
	if roots[host] {
		return true
	}
	for i := strings.IndexByte(host, '.'); i >= 0; {
		if roots[host[i+1:]] {
			return true
		}
		next := strings.IndexByte(host[i+1:], '.')
		if next < 0 {
			break
		}
		i += next + 1
	}
	return false
}

func vpnPrescreenEligible(host string, roots map[string]bool, deps RuntimeDeps) bool {
	valid := vpnValidHost(host)
	if deps.ValidHost != nil {
		valid = deps.ValidHost(host)
	}
	if !valid {
		return false
	}
	if deps.CompactTarget != nil && deps.CompactTarget(host) {
		return false
	}
	return !vpnPrescreenRootCovered(host, roots)
}

func vpnPrescreenShard(sorted []string, day time.Time, shards int) []string {
	if len(sorted) == 0 || shards <= 0 {
		return nil
	}
	// Python date.toordinal(): 0001-01-01 is day 1. Unix days avoid
	// time.Duration overflow for dates more than 290 years apart.
	ordinal := day.Unix()/86400 + 719163
	idx := int(((ordinal % int64(shards)) + int64(shards)) % int64(shards))
	out := make([]string, 0, (len(sorted)+shards-1)/shards)
	for i, h := range sorted {
		if i%shards == idx {
			out = append(out, h)
		}
	}
	return out
}

func vpnPrescreenCatchUpDays(day time.Time, lastSuccess string, shards int) ([]time.Time, error) {
	if lastSuccess == "" {
		return []time.Time{day}, nil
	}
	last, err := time.Parse(time.DateOnly, lastSuccess)
	if err != nil {
		return nil, fmt.Errorf("invalid last successful audit date: %w", err)
	}
	if !last.Before(day) {
		return []time.Time{day}, nil
	}
	missed := int(day.Sub(last)/(24*time.Hour)) - 1
	if missed < 0 {
		missed = 0
	}
	if missed > shards-1 {
		missed = shards - 1
	}
	days := make([]time.Time, 0, missed+1)
	for d := missed; d >= 0; d-- {
		days = append(days, day.AddDate(0, 0, -d))
	}
	return days, nil
}

// PrescreenPlan returns the deterministic ordered list of hosts to prescreen
// for the given cycle: suspended rotation, priority (new/changed) hosts, and
// the 1/7 published shard (plus any catch-up shards for missed daily cycles),
// deduplicated against compact roots and already-selected hosts.
func PrescreenPlan(r PrescreenRequest, deps RuntimeDeps) ([]string, error) {
	day, err := time.Parse(time.DateOnly, r.Day)
	if err != nil {
		return nil, fmt.Errorf("invalid VPN prescreen date: %w", err)
	}
	roots := make(map[string]bool, len(r.Roots))
	for _, root := range r.Roots {
		norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(root), "."))
		if norm != "" {
			roots[norm] = true
		}
	}
	seen := map[string]bool{}
	out := []string{}
	add := func(h string) {
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	for _, h := range vpnPrescreenRotate(r.Suspended, day, 12) {
		add(h)
	}
	prioritySet := map[string]bool{}
	for _, h := range r.Priority {
		if vpnPrescreenEligible(h, roots, deps) {
			prioritySet[h] = true
		}
	}
	priorityList := make([]string, 0, len(prioritySet))
	for h := range prioritySet {
		priorityList = append(priorityList, h)
	}
	sort.Strings(priorityList)
	for _, h := range priorityList {
		add(h)
	}
	poolSet := map[string]bool{}
	for _, h := range r.Published {
		if vpnPrescreenEligible(h, roots, deps) {
			poolSet[h] = true
		}
	}
	pool := make([]string, 0, len(poolSet))
	for h := range poolSet {
		pool = append(pool, h)
	}
	sort.Strings(pool)
	days, err := vpnPrescreenCatchUpDays(day, r.LastSuccessfulDay, PublishedAuditShards)
	if err != nil {
		return nil, err
	}
	for _, d := range days {
		for _, h := range vpnPrescreenShard(pool, d, PublishedAuditShards) {
			add(h)
		}
	}
	return out, nil
}

func vpnPrescreen(r vpnPrescreenRequest, deps RuntimeDeps) ([]vpnPrescreenObservation, error) {
	names, err := PrescreenPlan(r, deps)
	if err != nil {
		return nil, err
	}
	out := make([]vpnPrescreenObservation, len(names))
	jobs := make(chan int)
	var wg sync.WaitGroup
	dialer := &net.Dialer{}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	for i := 0; i < min(vpnPrescreenConcurrency, len(names)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				out[j] = vpnPrescreenProbe(context.Background(), names[j], net.DefaultResolver.LookupNetIP, dialer.DialContext, cfg, deps)
			}
		}()
	}
	for i := range names {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return out, nil
}

// Prescreen probes the selected public hosts with the CLI's compact-target rule.
func Prescreen(r PrescreenRequest, deps RuntimeDeps) ([]PrescreenObservation, error) {
	return vpnPrescreen(r, deps)
}
