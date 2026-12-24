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
	"sync"
	"time"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
)

// Cheap prescreens are scheduling hints only. No redirects, body, proxy,
// credentials, Russian CA fallback or non-public dial target is permitted.
const vpnPrescreenHostLimit = 5 * time.Second
const vpnPrescreenStageLimit = 2 * time.Second

var vpnPrescreenFields = []string{"dns", "tcp", "tls", "http", "ct", "shodan", "rdap", "whois", "canary", "cache_hits", "cache_lookups"}

// PrescreenFields returns the operation counters included in prescreen results.
func PrescreenFields() []string { return append([]string(nil), vpnPrescreenFields...) }

type vpnPrescreenRequest struct {
	Suspended []string `json:"suspended"`
	Published []string `json:"published"`
	Day       string   `json:"day"`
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

func vpnPrescreen(r vpnPrescreenRequest, deps RuntimeDeps) ([]vpnPrescreenObservation, error) {
	day, err := time.Parse(time.DateOnly, r.Day)
	if err != nil {
		return nil, fmt.Errorf("invalid VPN prescreen date: %w", err)
	}
	names := append(vpnPrescreenRotate(r.Suspended, day, 12), vpnPrescreenRotate(r.Published, day, 10)...)
	out := make([]vpnPrescreenObservation, len(names))
	jobs := make(chan int)
	var wg sync.WaitGroup
	dialer := &net.Dialer{}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	for i := 0; i < min(4, len(names)); i++ {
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
