package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func registrationTestMessage(t *testing.T, root, kind string) dnsmessage.Message {
	t.Helper()
	name := dnsmessage.MustNewName(root + ".")
	parent := dnsmessage.MustNewName(strings.SplitN(root, ".", 2)[1] + ".")
	ns := func(owner dnsmessage.Name, target string) dnsmessage.Resource {
		return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: owner, Class: dnsmessage.ClassINET}, Body: &dnsmessage.NSResource{NS: dnsmessage.MustNewName(target)}}
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 12, Response: true}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET}}}
	switch kind {
	case "absent", "wrong_soa", "wrong_class", "absent_answer":
		m.Authoritative = true
		m.RCode = dnsmessage.RCodeNameError
		if kind == "wrong_soa" {
			parent = name
		}
		rr := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: parent, Class: dnsmessage.ClassINET}, Body: &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.example.net."), MBox: dnsmessage.MustNewName("admin.example.net.")}}
		if kind == "wrong_class" {
			rr.Header.Class = dnsmessage.ClassCHAOS
		}
		m.Authorities = []dnsmessage.Resource{rr}
		if kind == "absent_answer" {
			m.Answers = []dnsmessage.Resource{ns(name, "ns.example.net.")}
		}
	case "delegated":
		m.Authorities = []dnsmessage.Resource{ns(name, "ns.example.net.")}
	case "authoritative":
		m.Authoritative = true
		m.Answers = []dnsmessage.Resource{ns(name, "ns.example.net.")}
	case "wrong_referral":
		m.Authorities = []dnsmessage.Resource{ns(dnsmessage.MustNewName("other.com."), "ns.example.net.")}
	case "expired", "expired_aa", "expired_answer":
		m.Authorities = []dnsmessage.Resource{ns(name, "ns2.expired.reg.ru."), ns(name, "ns1.expired.reg.ru.")}
		if kind == "expired_aa" {
			m.Authoritative = true
		}
		if kind == "expired_answer" {
			m.Answers = []dnsmessage.Resource{ns(name, "ns.example.net.")}
		}
	case "truncated":
		m.Truncated = true
	case "servfail":
		m.RCode = dnsmessage.RCodeServerFailure
	}
	raw, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := registrationDNSMessage(raw, m.ID, m.Questions[0])
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestRegistrationParentEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		kinds  []string
		ips    []string
		expiry bool
		want   string
		calls  int
	}{
		{"absence", []string{"absent", "absent"}, nil, false, "absent", 2},
		{"delegation", []string{"delegated", "absent"}, nil, false, "delegated", 1},
		{"authoritative", []string{"authoritative"}, nil, false, "delegated", 1},
		{"wrong SOA", []string{"wrong_soa", "absent", "absent"}, nil, false, "inconclusive", 3},
		{"wrong class", []string{"wrong_class", "absent", "absent"}, nil, false, "inconclusive", 3},
		{"answer on NXDOMAIN", []string{"absent_answer", "absent", "absent"}, nil, false, "inconclusive", 3},
		{"wrong referral", []string{"wrong_referral", "absent", "absent"}, nil, false, "inconclusive", 3},
		{"duplicate IP", []string{"absent", "absent"}, []string{"1.1.1.1", "1.1.1.1"}, false, "inconclusive", 1},
		{"private IP", []string{"absent", "absent"}, []string{"127.0.0.1", "10.0.0.1"}, false, "inconclusive", 0},
		{"truncated", []string{"truncated", "absent"}, nil, false, "inconclusive", 2},
		{"servfail", []string{"servfail", "absent"}, nil, false, "inconclusive", 2},
		{"expiry", []string{"expired", "expired", "servfail"}, nil, true, "expired_delegation", 3},
		{"expiry conflict after two", []string{"expired", "expired", "delegated"}, nil, true, "conflict", 3},
		{"expiry NXDOMAIN", []string{"expired", "absent"}, nil, true, "conflict", 2},
		{"expiry authoritative", []string{"expired_aa", "expired"}, nil, true, "conflict", 1},
		{"expiry answer", []string{"expired_answer", "expired"}, nil, true, "conflict", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := "example.com"
			if tc.expiry {
				root = "xn--h1ao.site"
			}
			calls, lookups := 0, 0
			d := registrationDNS{
				ns: func(_ context.Context, host string) ([]*net.NS, error) {
					if host != strings.SplitN(root, ".", 2)[1]+"." {
						t.Fatalf("wrong parent: %s", host)
					}
					var out []*net.NS
					for i := len(tc.kinds) - 1; i >= 0; i-- {
						out = append(out, &net.NS{Host: fmt.Sprintf("ns%d.example.net.", i)})
					}
					return out, nil
				},
				ip: func(_ context.Context, network, host string) ([]net.IP, error) {
					if network != "ip4" || !strings.HasSuffix(host, ".") {
						t.Fatal("not exact IPv4 lookup")
					}
					ip := fmt.Sprintf("8.8.8.%d", lookups+1)
					if tc.ips != nil {
						ip = tc.ips[lookups]
					}
					lookups++
					return []net.IP{net.ParseIP(ip)}, nil
				},
				exchange: func(_ context.Context, addr, name string) (dnsmessage.Message, error) {
					if name != root {
						t.Fatal("wrong root")
					}
					kind := tc.kinds[calls]
					calls++
					return registrationTestMessage(t, root, kind), nil
				},
			}
			result := registrationParent(context.Background(), root, tc.expiry, d, registrationCounts{})
			if result["status"] != tc.want || calls != tc.calls {
				t.Fatalf("got %v calls=%d", result, calls)
			}
		})
	}
}
func TestRegistrationDNSBinding(t *testing.T) {
	m := registrationTestMessage(t, "example.com", "delegated")
	q := m.Questions[0]
	for _, kind := range []string{"id", "question", "type", "class", "qr", "opcode", "truncated"} {
		t.Run(kind, func(t *testing.T) {
			altered := m
			altered.Questions = append([]dnsmessage.Question(nil), m.Questions...)
			switch kind {
			case "id":
				altered.ID++
			case "question":
				altered.Questions[0].Name = dnsmessage.MustNewName("other.com.")
			case "type":
				altered.Questions[0].Type = dnsmessage.TypeA
			case "class":
				altered.Questions[0].Class = dnsmessage.ClassCHAOS
			case "qr":
				altered.Response = false
			case "opcode":
				altered.OpCode = 1
			case "truncated":
				altered.Truncated = true
			}
			raw, err := altered.Pack()
			if err != nil {
				t.Fatal(err)
			}
			result, err := registrationDNSMessage(raw, m.ID, q)
			if kind == "truncated" {
				if err != nil || !result.Truncated || len(result.Authorities) != 0 {
					t.Fatalf("truncated reply used as proof: %v %v", result, err)
				}
			} else if err == nil {
				t.Fatal("unmatched response accepted")
			}
		})
	}
}
func TestRegistrationHTTPSAndWHOIS(t *testing.T) {
	calls := 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Accept") != "application/rdap+json, application/json" {
			t.Error("missing RDAP accept")
		}
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/registered", 302)
		case "/registered":
			fmt.Fprint(w, `{"objectClassName":"domain","ldhName":"example.com"}`)
		case "/missing":
			w.WriteHeader(404)
			fmt.Fprint(w, `{"errorCode":404}`)
		case "/invalid":
			fmt.Fprint(w, `not JSON`)
		case "/large":
			fmt.Fprint(w, strings.Repeat("x", 80))
		default:
			w.WriteHeader(429)
			fmt.Fprint(w, "try again")
		}
	}))
	defer s.Close()
	// Test-only transport maps the fixed external hostname to the local TLS fixture;
	// production transport refuses loopback, verifies the real hostname and never proxies.
	transport := s.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.ServerName = "example.com"
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, s.Listener.Addr().String())
	}
	// httptest's certificate includes example.com; use the pinned fixture trust pool.
	for _, tc := range []struct {
		path string
		code int
		fail bool
	}{{"/registered", 200, false}, {"/missing", 404, false}, {"/redirect", 302, false}, {"/invalid", 0, true}, {"/large", 0, true}, {"/quota", 429, false}} {
		counts := registrationCounts{}
		before := calls
		out, err := registrationHTTPSWith(context.Background(), "https://example.com"+tc.path, 64, counts, transport)
		if (err != nil) != tc.fail || (!tc.fail && out.([]any)[0] != tc.code) || counts["rdap"] != 1 || calls != before+1 {
			t.Fatalf("%s: %v %v calls=%d", tc.path, out, err, calls-before)
		}
	}
	for _, u := range []string{"http://example.com", "https://user@example.com", "https://example.com:444", "https://example.com/#x"} {
		if _, err := registrationHTTPS(context.Background(), u, 64, registrationCounts{}); err == nil {
			t.Fatalf("unsafe URL %s", u)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := registrationDial(ctx, "tcp", "127.0.0.1:43", registrationCounts{}, true); err == nil {
		t.Fatal("private registry accepted")
	}
	for _, body := range []string{"Domain Name: example.com\r\n", strings.Repeat("x", 65537)} {
		client, server := net.Pipe()
		done := make(chan error, 1)
		go func() {
			defer server.Close()
			b := make([]byte, len("example.com\r\n"))
			_, err := io.ReadFull(server, b)
			if err == nil && string(b) != "example.com\r\n" {
				err = fmt.Errorf("bad query")
			}
			if err == nil {
				_, err = io.WriteString(server, body)
			}
			done <- err
		}()
		client.SetDeadline(time.Now().Add(time.Second))
		out, err := registrationWHOISRead(client, "example.com")
		client.Close()
		if e := <-done; e != nil {
			t.Fatal(e)
		}
		if len(body) > 65536 {
			if err == nil {
				t.Fatal("oversized WHOIS accepted")
			}
		} else if err != nil || out != body {
			t.Fatalf("WHOIS %v %v", out, err)
		}
	}
}

func TestRegistrationChildren(t *testing.T) {
	for _, tc := range []struct{ kind, want string }{{"absent", "nxdomain_soa"}, {"wrong_soa", "nxdomain_soa"}, {"wrong_class", "inconclusive"}, {"absent_answer", "inconclusive"}, {"delegated", "inconclusive"}, {"truncated", "inconclusive"}, {"servfail", "inconclusive"}} {
		m := registrationTestMessage(t, "api.example.com", tc.kind)
		if got := registrationChildStatus("api.example.com", m); got != tc.want {
			t.Errorf("%s: got %s", tc.kind, got)
		}
	}
	m := registrationTestMessage(t, "api.example.com", "absent")
	m.Authorities[0].Header.Name = dnsmessage.MustNewName("unrelated.net.")
	if registrationChildStatus("api.example.com", m) != "inconclusive" {
		t.Fatal("unrelated SOA accepted")
	}
	calls := 0
	rows := registrationChildren(context.Background(), "example.com", func(_ context.Context, server, child string) (dnsmessage.Message, error) {
		calls++
		if server != "1.1.1.1" && server != "8.8.8.8" {
			t.Fatal("unexpected resolver")
		}
		return registrationTestMessage(t, child, "absent"), nil
	})
	if calls != 12 || len(rows) != 12 {
		t.Fatal("wrong fixed child inventory")
	}
	for _, row := range rows {
		if row["status"] != "nxdomain_soa" {
			t.Fatal(row)
		}
	}
}

func TestRegistrationDNSWire(t *testing.T) {
	// Local wire fixtures use ephemeral ports; no real resolver or registry.
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: false}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET}}}
	raw, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	reply := q
	reply.Response = true
	reply.Truncated = true
	answer, err := reply.Pack()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	done := make(chan error, 1)
	go func() {
		b := make([]byte, 512)
		n, addr, e := udp.ReadFrom(b)
		if e == nil && string(b[:n]) != string(raw) {
			e = fmt.Errorf("wrong UDP query")
		}
		if e == nil {
			_, e = udp.WriteTo(answer, addr)
		}
		done <- e
	}()
	got, err := registrationWire(ctx, "udp", udp.LocalAddr().String(), raw)
	if err != nil || string(got) != string(answer) {
		t.Fatalf("UDP %v %v", got, err)
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	go func() {
		conn, e := tcp.Accept()
		if e != nil {
			done <- e
			return
		}
		defer conn.Close()
		buf := make([]byte, 2+len(raw))
		_, e = io.ReadFull(conn, buf)
		if e == nil && (int(buf[0])*256+int(buf[1]) != len(raw) || string(buf[2:]) != string(raw)) {
			e = fmt.Errorf("wrong TCP query")
		}
		if e == nil {
			_, e = conn.Write(append([]byte{byte(len(answer) >> 8), byte(len(answer))}, answer...))
		}
		done <- e
	}()
	got, err = registrationWire(ctx, "tcp", tcp.Addr().String(), raw)
	if err != nil || string(got) != string(answer) {
		t.Fatalf("TCP %v %v", got, err)
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
}
