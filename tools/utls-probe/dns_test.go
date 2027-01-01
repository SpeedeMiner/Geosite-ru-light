package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Local HTTP/2 servers exercise the actual wire format and TLS verification.
func testDoH(t *testing.T, handlers ...func(dnsmessage.Message) dnsmessage.Message) (*dohResolver, []dohEndpoint) {
	t.Helper()
	r := &dohResolver{ru: true}
	var endpoints []dohEndpoint
	for i, handler := range handlers {
		handler := handler
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.Method != "POST" || req.ProtoMajor != 2 || req.Header.Get("Content-Type") != "application/dns-message" || req.Header.Get("Accept") != "application/dns-message" {
				t.Error("invalid DoH request")
				w.WriteHeader(400)
				return
			}
			data, err := io.ReadAll(req.Body)
			if err != nil {
				t.Error(err)
				return
			}
			var q dnsmessage.Message
			if err = q.Unpack(data); err != nil {
				t.Error(err)
				return
			}
			m := handler(q)
			data, err = m.Pack()
			if err != nil {
				t.Error(err)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			w.Write(data)
		}))
		srv.EnableHTTP2 = true
		srv.StartTLS()
		t.Cleanup(srv.Close)
		// Each test endpoint uses its own client trust roots through a transport
		// configured with the httptest certificate below.
		if i == 0 {
			r.client = srv.Client()
		} else {
			// httptest servers share the same built-in test certificate.
		}
		u, _ := url.Parse(srv.URL)
		name := []string{"yandex", "quad9_unfiltered", "adguard_unfiltered"}[i]
		endpoints = append(endpoints, dohEndpoint{name: name, url: srv.URL, serverName: u.Hostname()})
	}
	return r, endpoints
}

func testReply(q dnsmessage.Message, code dnsmessage.RCode, answer bool) dnsmessage.Message {
	q.Response = true
	q.RCode = code
	if !answer {
		return q
	}
	question := q.Questions[0]
	h := dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: dnsmessage.ClassINET, TTL: 30}
	var body dnsmessage.ResourceBody
	switch question.Type {
	case dnsmessage.TypeA:
		body = &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}
	case dnsmessage.TypeAAAA:
		body = &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 1, 0xd, 0xb8}}
	case dnsmessage.TypeCNAME:
		body = &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("target.example.")}
	case dnsmessage.TypeNS:
		body = &dnsmessage.NSResource{NS: dnsmessage.MustNewName("ns.example.")}
	}
	q.Answers = []dnsmessage.Resource{{Header: h, Body: body}}
	return q
}

func TestDoHWireAndPreflight(t *testing.T) {
	good := func(q dnsmessage.Message) dnsmessage.Message { return testReply(q, dnsmessage.RCodeSuccess, true) }
	bad := func(q dnsmessage.Message) dnsmessage.Message {
		return testReply(q, dnsmessage.RCodeServerFailure, false)
	}
	r, eps := testDoH(t, good, bad)
	broken := dohEndpoint{name: "broken", url: "https://127.0.0.1:1/dns-query", serverName: "127.0.0.1"}
	r.preflight(context.Background(), append(eps, broken))
	if len(r.endpoints) != 1 || r.endpoints[0].name != "yandex" {
		t.Fatalf("healthy: %+v", r.endpoints)
	}
	for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeCNAME, dnsmessage.TypeNS} {
		m, err := r.query(context.Background(), eps[0], "example.com", kind)
		if err != nil || len(m.Answers) != 1 || m.Answers[0].Header.Type != kind {
			t.Fatalf("%v: %+v %v", kind, m, err)
		}
	}
}

func TestDoHHedge(t *testing.T) {
	var started atomic.Bool
	slow := func(q dnsmessage.Message) dnsmessage.Message {
		started.Store(true)
		time.Sleep(1900 * time.Millisecond)
		return testReply(q, dnsmessage.RCodeSuccess, true)
	}
	fast := func(q dnsmessage.Message) dnsmessage.Message { return testReply(q, dnsmessage.RCodeSuccess, true) }
	r, eps := testDoH(t, slow, fast)
	r.endpoints = eps
	a := r.lookup(context.Background(), "example.com", dnsmessage.TypeA)
	if !started.Load() || a.err != nil || a.upstream != "quad9_unfiltered" {
		t.Fatalf("%+v", a)
	}
}

func TestDoHReasons(t *testing.T) {
	for _, tc := range []struct {
		name               string
		primary, secondary dnsmessage.RCode
		answer             bool
		reason             string
	}{
		{"ru-only", dnsmessage.RCodeNameError, dnsmessage.RCodeSuccess, true, "dns_nxdomain_ru_only"},
		{"confirmed", dnsmessage.RCodeNameError, dnsmessage.RCodeNameError, false, "dns_nxdomain_confirmed"},
		{"nodata", dnsmessage.RCodeSuccess, dnsmessage.RCodeSuccess, false, "dns_nodata"},
		{"servfail", dnsmessage.RCodeServerFailure, dnsmessage.RCodeServerFailure, false, "dns_servfail_confirmed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, eps := testDoH(t, func(q dnsmessage.Message) dnsmessage.Message { return testReply(q, tc.primary, false) }, func(q dnsmessage.Message) dnsmessage.Message { return testReply(q, tc.secondary, tc.answer) })
			r.endpoints = eps
			a := r.lookup(context.Background(), "example.com", dnsmessage.TypeA)
			if a.reason != tc.reason {
				t.Fatalf("%+v", a)
			}
		})
	}
	r, eps := testDoH(t, func(q dnsmessage.Message) dnsmessage.Message { return testReply(q, dnsmessage.RCodeSuccess, true) })
	r.endpoints = eps
	r.client.CloseIdleConnections()
	eps[0].url = "https://invalid.invalid/dns-query"
	eps[0].serverName = "invalid.invalid"
	r.endpoints = eps
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if a := r.lookup(ctx, "example.com", dnsmessage.TypeA); a.reason != "dns_transport_error" {
		t.Fatalf("%+v", a)
	}
}

func TestDoHSystemFallback(t *testing.T) {
	// A local UDP DNS server supplies the system resolver without internet access.
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil {
				continue
			}
			q = testReply(q, dnsmessage.RCodeSuccess, q.Questions[0].Type == dnsmessage.TypeA)
			wire, err := q.Pack()
			if err == nil {
				conn.WriteTo(wire, addr)
			}
		}
	}()
	r := dohResolver{system: &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", conn.LocalAddr().String())
	}}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	ips, up, reason, err := r.addresses(ctx, "example.com")
	if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("192.0.2.1") || up != "system_fallback" || reason != "dns_transport_error" {
		t.Fatalf("%v %s %s %v", ips, up, reason, err)
	}
}
func TestNegativeRCODE(t *testing.T) {
	for _, code := range []dnsmessage.RCode{dnsmessage.RCodeNameError, dnsmessage.RCodeSuccess} {
		s, e := net.ListenPacket("udp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		go func() {
			defer s.Close()
			buf := make([]byte, 4096)
			n, addr, e := s.ReadFrom(buf)
			if e != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil {
				return
			}
			q.Response = true
			q.RCode = code
			wire, e := q.Pack()
			if e == nil {
				s.WriteTo(wire, addr)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		got, e := negativeQuery(ctx, &net.Dialer{}, s.LocalAddr().String(), "example.com", dnsmessage.TypeA)
		cancel()
		s.Close()
		if e != nil || got != code {
			t.Fatalf("want %v, got %v: %v", code, got, e)
		}
	}
	if classifyError("dns", &net.DNSError{IsNotFound: true}) != "dns_no_answer" {
		t.Fatal("NODATA incorrectly called NXDOMAIN")
	}
	if classifyError("dns", errNXDOMAIN) != "dns_nxdomain" {
		t.Fatal("confirmed NXDOMAIN lost")
	}
}

func TestExactOwnerDNSRecords(t *testing.T) {
	name := dnsmessage.MustNewName("api.example.com.")
	apex := dnsmessage.MustNewName("example.com.")
	target := dnsmessage.MustNewName("parkingcrew.net.")
	res := dnsmessage.Message{Answers: []dnsmessage.Resource{
		{Header: dnsmessage.ResourceHeader{Name: apex, Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET}, Body: &dnsmessage.NSResource{NS: target}},
		{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: target}},
	}}
	if got := exactDNSRecords(res, "api.example.com", dnsmessage.TypeNS); len(got) != 0 {
		t.Fatalf("inherited NS: %v", got)
	}
	if got := exactDNSRecords(res, "api.example.com", dnsmessage.TypeCNAME); len(got) != 1 || got[0] != "parkingcrew.net" {
		t.Fatalf("CNAME: %v", got)
	}
}

func TestSERVFAILCDDiagnostic(t *testing.T) {
	for _, broken := range []bool{true, false} {
		t.Run(map[bool]string{true: "dnssec", false: "confirmed"}[broken], func(t *testing.T) {
			var normal, diagnostic atomic.Int32
			r, eps := testDoH(t, func(q dnsmessage.Message) dnsmessage.Message {
				if q.CheckingDisabled {
					diagnostic.Add(1)
					if broken {
						return testReply(q, dnsmessage.RCodeSuccess, true)
					}
				} else {
					normal.Add(1)
				}
				return testReply(q, dnsmessage.RCodeServerFailure, false)
			})
			r.endpoints = eps
			a := r.lookup(context.Background(), "example.com", dnsmessage.TypeA)
			want := "dns_servfail_confirmed"
			if broken {
				want = "dns_dnssec_broken"
			}
			if a.reason != want || a.err == nil || normal.Load() != 1 || diagnostic.Load() != 1 ||
				(len(a.diagnosticIPs) > 0) != broken {
				t.Fatalf("%+v", a)
			}
			ips, _, _, diag, err := r.addressesDetailed(context.Background(), "example.com")
			if len(ips) != 0 || err == nil || (len(diag) > 0) != broken {
				t.Fatalf("%v %v %v", ips, diag, err)
			}
		})
	}
}

func TestBogonStopsBeforeDial(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "0.1.2.3", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.1.1", "::1", "fc00::1", "fe80::1"} {
		e := engine{resolve: func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr(ip)}, nil },
			dial: func(context.Context, string) (net.Conn, error) { t.Error("unexpected dial"); return nil, io.EOF },
			dnsRecords: func(context.Context, string) ([]string, []string) {
				t.Error("unexpected auxiliary query")
				return nil, nil
			}}
		h := e.hop(context.Background(), mustProbeURL(t))
		if h.DNSReason != "dns_bogon_ip" || h.TCP {
			t.Fatalf("%s: %+v", ip, h)
		}
	}
}

func mustProbeURL(t *testing.T) *url.URL {
	t.Helper()
	u, err := url.Parse("https://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestRunnerScreenAndCanaryHealth(t *testing.T) {
	for _, tc := range []struct {
		name  string
		code  dnsmessage.RCode
		bogon bool
		want  string
	}{
		{"negative", dnsmessage.RCodeNameError, false, "dns_nxdomain_confirmed"},
		{"bogon", dnsmessage.RCodeSuccess, true, "dns_bogon_ip"},
		{"public", dnsmessage.RCodeSuccess, false, ""},
		{"failure", dnsmessage.RCodeServerFailure, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := func(q dnsmessage.Message) dnsmessage.Message {
				kind := q.Questions[0].Type
				m := testReply(q, tc.code, tc.code == dnsmessage.RCodeSuccess && kind == dnsmessage.TypeA)
				if tc.bogon && len(m.Answers) > 0 {
					m.Answers[0].Body = &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}
				}
				if !tc.bogon && len(m.Answers) > 0 {
					m.Answers[0].Body = &dnsmessage.AResource{A: [4]byte{8, 8, 8, 8}}
				}
				return m
			}
			r, eps := testDoH(t, handler, handler)
			r.endpoints = eps
			if got := screenDNS(context.Background(), r, "example.com"); got != tc.want {
				t.Fatalf("got %q", got)
			}
			probed := make(chan string, 5)
			probe := func(_ context.Context, host string) Result {
				probed <- host
				return Result{Hops: []Hop{{Verified: true, Status: 200}}}
			}
			report := canaryHealth(context.Background(), probe, r)
			if report.Healthy != (tc.code == dnsmessage.RCodeSuccess) {
				t.Fatalf("%+v", report)
			}
			close(probed)
			hosts := map[string]bool{}
			for h := range probed {
				hosts[h] = true
			}
			for _, want := range []string{"ya.ru", "www.cbr.ru", "stat.ripe.net", "www.iana.org", "example.com"} {
				if !hosts[want] {
					t.Fatalf("canary missed expected host %s: %v", want, hosts)
				}
			}
		})
	}
	report := canaryHealth(context.Background(), func(context.Context, string) Result { return Result{Error: "failed"} }, nil)
	if report.Healthy {
		t.Fatal("failed canary accepted")
	}
}

func TestScreenRequiresNegativeNSAndSOA(t *testing.T) {
	for _, host := range []string{"example.ru", "api.example.com"} {
		if !screenHost(host) {
			t.Fatalf("rejected %s", host)
		}
	}
	for _, host := range []string{"127.0.0.1", "a.local", "bad..ru"} {
		if screenHost(host) {
			t.Fatalf("accepted %s", host)
		}
	}
	handler := func(q dnsmessage.Message) dnsmessage.Message {
		code := dnsmessage.RCodeNameError
		if q.Questions[0].Type == dnsmessage.TypeSOA {
			code = dnsmessage.RCodeSuccess
		}
		return testReply(q, code, false)
	}
	r, eps := testDoH(t, handler, handler)
	r.endpoints = eps
	if got := screenDNS(context.Background(), r, "example.ru"); got != "" {
		t.Fatalf("unexpected exclusion %s", got)
	}
}
