package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type dohEndpoint struct {
	name, url, serverName string
	bootstrap             []string
}

var yandex = dohEndpoint{"yandex", "https://common.dot.dns.yandex.net/dns-query", "common.dot.dns.yandex.net", []string{"77.88.8.8", "77.88.8.1"}}
var quad9 = dohEndpoint{"quad9_unfiltered", "https://dns10.quad9.net/dns-query", "dns10.quad9.net", []string{"9.9.9.10", "149.112.112.10"}}
var adguard = dohEndpoint{"adguard_unfiltered", "https://unfiltered.adguard-dns.com/dns-query", "unfiltered.adguard-dns.com", []string{"94.140.14.140", "94.140.14.141"}}
var google = dohEndpoint{"google", "https://dns.google/dns-query", "dns.google", []string{"8.8.8.8", "8.8.4.4"}}
var cloudflare = dohEndpoint{"cloudflare", "https://cloudflare-dns.com/dns-query", "cloudflare-dns.com", []string{"1.1.1.1", "1.0.0.1"}}

func dohProfile(profile string) ([]dohEndpoint, error) {
	switch profile {
	case "ru":
		return []dohEndpoint{yandex, quad9, adguard, google, cloudflare}, nil
	case "global":
		return []dohEndpoint{cloudflare, google, quad9}, nil
	default:
		return nil, fmt.Errorf("invalid DNS profile %q", profile)
	}
}

type dohResolver struct {
	endpoints []dohEndpoint
	client    *http.Client
	transport *http.Transport
	ru        bool
	system    *net.Resolver
}

func newDoH(ctx context.Context, endpoints []dohEndpoint, ru bool, dialer *net.Dialer, system *net.Resolver) *dohResolver {
	// The URL hostname remains the TLS identity. Only the socket destination is pinned.
	pins := make(map[string]dohEndpoint)
	for _, ep := range endpoints {
		pins[ep.serverName] = ep
	}
	tr := &http.Transport{
		ForceAttemptHTTP2: true, MaxIdleConns: 32, MaxIdleConnsPerHost: 24,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil || port != "443" {
				return nil, errors.New("invalid DoH destination")
			}
			ep, ok := pins[host]
			if !ok {
				return nil, errors.New("unknown DoH destination")
			}
			var last error
			for _, ip := range ep.bootstrap {
				if net.ParseIP(ip) == nil {
					continue
				}
				dialCtx, cancel := context.WithTimeout(ctx, time.Second)
				conn, err := dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(ip, port))
				cancel()
				if err == nil {
					return conn, nil
				}
				last = err
			}
			if last == nil {
				last = errors.New("no bootstrap IP")
			}
			return nil, last
		},
	}
	r := &dohResolver{transport: tr, ru: ru, system: system}
	r.client = &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r.preflight(ctx, endpoints)
	return r
}

func (r *dohResolver) preflight(ctx context.Context, endpoints []dohEndpoint) {
	r.endpoints = nil
	// Optional last resorts are enabled only after successful pre-flight.
	type result struct {
		index int
		ok    bool
	}
	ch := make(chan result, len(endpoints))
	for i, ep := range endpoints {
		go func(i int, ep dohEndpoint) {
			qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			ok := true
			for _, name := range []string{"example.com", "ya.ru"} {
				msg, err := r.query(qctx, ep, name, dnsmessage.TypeA)
				if err != nil || msg.RCode != dnsmessage.RCodeSuccess || len(msg.Answers) == 0 {
					ok = false
					break
				}
			}
			ch <- result{i, ok}
		}(i, ep)
	}
	healthy := make([]bool, len(endpoints))
	for range endpoints {
		v := <-ch
		healthy[v.index] = v.ok
	}
	for i, ep := range endpoints {
		if healthy[i] {
			r.endpoints = append(r.endpoints, ep)
		}
	}
}

func (r *dohResolver) query(ctx context.Context, ep dohEndpoint, host string, kind dnsmessage.Type) (dnsmessage.Message, error) {
	return r.queryCD(ctx, ep, host, kind, false)
}

func (r *dohResolver) queryCD(ctx context.Context, ep dohEndpoint, host string, kind dnsmessage.Type, cd bool) (dnsmessage.Message, error) {
	var out dnsmessage.Message
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return out, err
	}
	q := dnsmessage.Message{Header: dnsmessage.Header{RecursionDesired: true, CheckingDisabled: cd}, Questions: []dnsmessage.Question{{Name: name, Type: kind, Class: dnsmessage.ClassINET}}}
	wire, err := q.Pack()
	if err != nil {
		return out, err
	}
	u, err := url.Parse(ep.url)
	if err != nil || u.Scheme != "https" || u.Hostname() != ep.serverName {
		return out, errors.New("invalid DoH URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.url, bytes.NewReader(wire))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := r.client.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
		return out, fmt.Errorf("DoH HTTP %d (%s)", resp.StatusCode, resp.Proto)
	}
	ct, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || ct != "application/dns-message" {
		return out, errors.New("invalid DoH content type")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil || len(data) > 65535 {
		return out, errors.New("invalid DoH body")
	}
	if err = out.Unpack(data); err != nil {
		return out, err
	}
	if !out.Response || out.ID != q.ID || out.Truncated || len(out.Questions) != 1 || out.Questions[0] != q.Questions[0] {
		return out, errors.New("DNS response mismatch")
	}
	return out, nil
}

type dnsAnswer struct {
	msg              dnsmessage.Message
	upstream, reason string
	err              error
	diagnosticIPs    []string
}

func addressRecords(msg dnsmessage.Message) []string {
	var ips []string
	for _, rr := range msg.Answers {
		switch b := rr.Body.(type) {
		case *dnsmessage.AResource:
			ips = append(ips, netip.AddrFrom4(b.A).String())
		case *dnsmessage.AAAAResource:
			ips = append(ips, netip.AddrFrom16(b.AAAA).String())
		}
	}
	return ips
}

func (r *dohResolver) lookup(ctx context.Context, host string, kind dnsmessage.Type) dnsAnswer {
	if len(r.endpoints) == 0 {
		return dnsAnswer{upstream: "system_fallback", reason: "dns_transport_error", err: errors.New("no healthy DoH upstream")}
	}
	// At most one request per healthy endpoint, with a staggered start.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch := make(chan dnsAnswer, len(r.endpoints))
	start := func(ep dohEndpoint) {
		go func() {
			m, e := r.query(ctx, ep, host, kind)
			a := dnsAnswer{msg: m, upstream: ep.name, err: e}
			if e != nil {
				a.reason = "dns_transport_error"
			} else if m.RCode == dnsmessage.RCodeServerFailure {
				a.reason = "dns_servfail"
				a.err = errors.New("DNS SERVFAIL")
			} else if m.RCode != dnsmessage.RCodeSuccess && m.RCode != dnsmessage.RCodeNameError {
				a.reason = "dns_transport_error"
				a.err = fmt.Errorf("DNS rcode %d", m.RCode)
			}
			ch <- a
		}()
	}
	start(r.endpoints[0])
	next, pending := 1, 1
	timer := time.NewTimer(1500 * time.Millisecond)
	defer timer.Stop()
	var last dnsAnswer
	var servfail *dnsAnswer
	for pending > 0 {
		select {
		case <-ctx.Done():
			return dnsAnswer{reason: "dns_transport_error", err: ctx.Err()}
		case <-timer.C:
			if next < len(r.endpoints) {
				start(r.endpoints[next])
				next++
				pending++
				timer.Reset(1500 * time.Millisecond)
			}
		case a := <-ch:
			pending--
			last = a
			if a.reason == "dns_servfail" && servfail == nil {
				copy := a
				servfail = &copy
			}
			if a.err == nil {
				if a.msg.RCode == dnsmessage.RCodeNameError {
					if r.ru && a.upstream == "yandex" {
						for _, ep := range r.endpoints {
							if ep.name != "quad9_unfiltered" && ep.name != "adguard_unfiltered" {
								continue
							}
							m, e := r.query(ctx, ep, host, kind)
							if e == nil && m.RCode == dnsmessage.RCodeSuccess && len(m.Answers) > 0 {
								return dnsAnswer{msg: m, upstream: ep.name, reason: "dns_nxdomain_ru_only"}
							}
							if e == nil && m.RCode == dnsmessage.RCodeNameError {
								a.reason = "dns_nxdomain_confirmed"
								return a
							}
						}
						a.reason = "dns_transport_error"
						a.err = errors.New("NXDOMAIN cross-check unavailable")
						return a
					}
					// Confirm negatives with another healthy upstream when possible.
					for _, ep := range r.endpoints {
						if ep.name == a.upstream {
							continue
						}
						m, e := r.query(ctx, ep, host, kind)
						if e == nil && m.RCode == dnsmessage.RCodeSuccess && len(m.Answers) > 0 {
							return dnsAnswer{msg: m, upstream: ep.name}
						}
						if e == nil && m.RCode == dnsmessage.RCodeNameError {
							a.reason = "dns_nxdomain_confirmed"
							return a
						}
					}
					a.reason = "dns_transport_error"
					a.err = errors.New("NXDOMAIN cross-check unavailable")
					return a
				}
				if len(a.msg.Answers) == 0 {
					a.reason = "dns_nodata"
				}
				return a
			}
			if next < len(r.endpoints) {
				start(r.endpoints[next])
				next++
				pending++
				timer.Reset(1500 * time.Millisecond)
			}
		}
	}
	if servfail != nil {
		last = *servfail
		// Diagnose the final SERVFAIL once, on the same upstream. CD data is
		// diagnostic only and must never authorize a connection.
		for _, ep := range r.endpoints {
			if ep.name != last.upstream {
				continue
			}
			m, err := r.queryCD(ctx, ep, host, kind, true)
			if err == nil && m.RCode == dnsmessage.RCodeServerFailure {
				last.reason = "dns_servfail_confirmed"
			}
			if err == nil && m.RCode == dnsmessage.RCodeSuccess {
				if ips := addressRecords(m); len(ips) > 0 {
					last.reason = "dns_dnssec_broken"
					last.diagnosticIPs = ips
				}
			}
			break
		}
	}
	return last
}

func (r *dohResolver) addresses(ctx context.Context, host string) ([]netip.Addr, string, string, error) {
	ips, upstream, reason, _, err := r.addressesDetailed(ctx, host)
	return ips, upstream, reason, err
}

func (r *dohResolver) addressesDetailed(ctx context.Context, host string) ([]netip.Addr, string, string, []string, error) {
	if len(r.endpoints) == 0 {
		ips, err := r.system.LookupNetIP(ctx, "ip", host+".")
		return ips, "system_fallback", "dns_transport_error", nil, err
	}
	type indexed struct {
		index  int
		answer dnsAnswer
	}
	ch := make(chan indexed, 2)
	for i, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		go func(i int, k dnsmessage.Type) { ch <- indexed{i, r.lookup(ctx, host, k)} }(i, kind)
	}
	var answers [2]dnsAnswer
	for range 2 {
		v := <-ch
		answers[v.index] = v.answer
	}
	rememberPassiveDNS(ctx, host, answers[0].msg, answers[1].msg)
	var ips []netip.Addr
	var reason, up string
	var diagnostic []string
	var failure error
	for _, a := range answers {
		diagnostic = append(diagnostic, a.diagnosticIPs...)
		if a.upstream != "" {
			up = a.upstream
		}
		if a.reason != "" && (reason == "" || a.reason == "dns_nxdomain_ru_only") {
			reason = a.reason
		}
		if a.err != nil {
			failure = a.err
			continue
		}
		if a.reason == "dns_nxdomain_confirmed" {
			failure = errNXDOMAIN
		}
		owners := map[string]bool{strings.ToLower(strings.TrimSuffix(host, ".")) + ".": true}
		// Follow only CNAMEs rooted at the question, with a bounded chain.
		for range 16 {
			changed := false
			for _, rr := range a.msg.Answers {
				if c, ok := rr.Body.(*dnsmessage.CNAMEResource); ok && rr.Header.Class == dnsmessage.ClassINET && owners[strings.ToLower(rr.Header.Name.String())] {
					target := strings.ToLower(c.CNAME.String())
					if !owners[target] {
						owners[target] = true
						changed = true
					}
				}
			}
			if !changed {
				break
			}
		}
		for _, rr := range a.msg.Answers {
			if rr.Header.Class != dnsmessage.ClassINET || !owners[strings.ToLower(rr.Header.Name.String())] {
				continue
			}
			switch b := rr.Body.(type) {
			case *dnsmessage.AResource:
				ips = append(ips, netip.AddrFrom4(b.A))
			case *dnsmessage.AAAAResource:
				ips = append(ips, netip.AddrFrom16(b.AAAA))
			}
		}
	}
	if len(ips) > 0 {
		if reason == "dns_nodata" || reason == "dns_transport_error" || reason == "dns_servfail" || reason == "dns_nxdomain_confirmed" {
			reason = ""
		}
		return ips, up, reason, diagnostic, nil
	}
	if failure != nil {
		return nil, up, reason, diagnostic, failure
	}
	if reason == "" {
		reason = "dns_nodata"
	}
	return nil, up, reason, diagnostic, errors.New("DNS no address")
}

func (r *dohResolver) records(ctx context.Context, host string) ([]string, []string) {
	if len(r.endpoints) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	ch := make(chan dnsAnswer, 1)
	go func() { ch <- r.lookup(ctx, host, dnsmessage.TypeCNAME) }()
	n := r.lookup(ctx, host, dnsmessage.TypeNS)
	c := <-ch
	rememberPassiveDNS(ctx, host, c.msg)
	return exactDNSRecords(c.msg, host, dnsmessage.TypeCNAME), exactDNSRecords(n.msg, host, dnsmessage.TypeNS)
}
