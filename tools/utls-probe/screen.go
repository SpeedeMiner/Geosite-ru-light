package main

import (
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type screenResult struct {
	Host   string `json:"host"`
	Reason string `json:"dns_reason,omitempty"`
}

func screenHost(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	for _, suffix := range []string{".local", ".localhost", ".internal", ".arpa"} {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	parts := strings.Split(host, ".")
	for _, part := range parts {
		if !label.MatchString(part) {
			return false
		}
	}
	return strings.Trim(parts[len(parts)-1], "0123456789") != ""
}

// A failed or incomplete check always keeps the candidate in the VPN plan.
func screenDNS(ctx context.Context, r *dohResolver, host string) string {
	if r == nil || len(r.endpoints) < 2 {
		return ""
	}
	negative := true
	bogon := true
	for _, ep := range r.endpoints[:2] {
		addressCount := 0
		for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
			m, err := r.query(ctx, ep, host, kind)
			if err != nil {
				return ""
			}
			if m.RCode != dnsmessage.RCodeNameError || len(m.Answers) != 0 {
				negative = false
			}
			if m.RCode != dnsmessage.RCodeSuccess {
				bogon = false
				continue
			}
			for _, rr := range m.Answers {
				// Ambiguous aliases or unrelated answers cannot justify exclusion.
				if rr.Header.Class != dnsmessage.ClassINET || !strings.EqualFold(rr.Header.Name.String(), host+".") || rr.Header.Type != kind {
					return ""
				}
				var ip netip.Addr
				switch b := rr.Body.(type) {
				case *dnsmessage.AResource:
					ip = netip.AddrFrom4(b.A)
				case *dnsmessage.AAAAResource:
					ip = netip.AddrFrom16(b.AAAA)
				default:
					return ""
				}
				if public(ip) {
					return ""
				}
				addressCount++
			}
		}
		if addressCount == 0 {
			bogon = false
		}
	}
	if negative {
		for _, ep := range r.endpoints[:2] {
			for _, kind := range []dnsmessage.Type{dnsmessage.TypeNS, dnsmessage.TypeSOA} {
				m, err := r.query(ctx, ep, host, kind)
				// An SOA in the authority section is normal for NXDOMAIN.
				if err != nil || m.RCode != dnsmessage.RCodeNameError || len(m.Answers) != 0 {
					return ""
				}
			}
		}
		return "dns_nxdomain_confirmed"
	}
	if bogon {
		return "dns_bogon_ip"
	}
	return ""
}

func runDNSPrefilter(names []string, r *dohResolver, workers int, out io.Writer) error {
	results := make([]screenResult, len(names))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				results[i] = screenResult{names[i], screenDNS(ctx, r, names[i])}
				cancel()
			}
		}()
	}
	for i := range names {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return json.NewEncoder(out).Encode(results)
}

type healthReport struct {
	Healthy bool `json:"healthy"`
	RU      bool `json:"ru_https"`
	Global  bool `json:"global_https"`
	DoH     bool `json:"doh"`
}

var (
	healthRUHosts     = []string{"ya.ru", "www.cbr.ru"}
	healthGlobalHosts = []string{"stat.ripe.net", "www.iana.org", "example.com"}
)

func canaryProbeOK(res Result) bool {
	if res.Error != "" || len(res.Hops) == 0 {
		return false
	}
	h := res.Hops[len(res.Hops)-1]
	return h.Verified && h.Status >= 200 && h.Status < 400
}

func canaryProbeAny(ctx context.Context, probe func(context.Context, string) Result, hosts []string) bool {
	groupCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var ok atomic.Bool
	var wg sync.WaitGroup
	for _, host := range hosts {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			if canaryProbeOK(probe(groupCtx, h)) {
				ok.Store(true)
				cancel()
			}
		}(host)
	}
	wg.Wait()
	return ok.Load()
}

func canaryHealth(ctx context.Context, probe func(context.Context, string) Result, r *dohResolver) healthReport {
	var report healthReport
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		report.RU = canaryProbeAny(ctx, probe, healthRUHosts)
	}()
	go func() {
		defer wg.Done()
		report.Global = canaryProbeAny(ctx, probe, healthGlobalHosts)
	}()
	if r != nil && len(r.endpoints) > 0 {
		m, err := r.query(ctx, r.endpoints[0], "stat.ripe.net", dnsmessage.TypeA)
		report.DoH = err == nil && m.RCode == dnsmessage.RCodeSuccess && len(addressRecords(m)) > 0
	}
	wg.Wait()
	report.Healthy = report.RU && report.Global && report.DoH
	return report
}
