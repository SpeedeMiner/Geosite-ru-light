package corporate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCorporateSourceRedirects(t *testing.T) {
	for _, tc := range []struct {
		name           string
		locations      []string
		failure        bool
		deny, excluded []string
		want           string
		calls          int
		redirect       string
	}{
		{"downgrade", []string{"http://seed.ru/"}, false, nil, nil, "unsafe HTTPS redirect", 1, ""},
		{"loop", []string{"/again", "/again", "/again"}, false, nil, nil, "HTTPS redirect limit exceeded", 3, "seed.ru,seed.ru"},
		{"verified", []string{"https://canonical.example.net/", ""}, false, nil, nil, "", 2, "canonical.example.net"},
		{"later failure", []string{"https://canonical.example.net/", ""}, true, nil, nil, "redirect hop 1: OSError", 2, ""},
		{"compact", []string{"https://other.ru/"}, false, nil, nil, "redirect target excluded from traversal", 1, ""},
		{"shared", []string{"https://a.shared.net/"}, false, []string{"shared.net"}, nil, "redirect target excluded from traversal", 1, ""},
		{"shared origin", []string{"https://other.net/"}, false, []string{"seed.ru"}, nil, "redirect target excluded from traversal", 1, ""},
		{"retired", []string{"https://ads.icq.com/"}, false, nil, nil, "redirect target excluded from traversal", 1, ""},
		{"alias", []string{"https://a.excluded.net/"}, false, nil, []string{"excluded.net"}, "redirect target excluded from traversal", 1, ""},
		{"credentials", []string{"https://user@host.net/"}, false, nil, nil, "unsafe HTTPS redirect", 1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			fetch := func(_ context.Context, _ string, doc bool, tag string) (corporateHop, error) {
				if doc || tag != "" || calls >= len(tc.locations) {
					t.Fatal("unexpected request")
				}
				calls++
				if tc.failure && calls > 1 {
					return corporateHop{}, errors.New("TLS failure")
				}
				sans := []string{"seed.ru", "san.example.net"}
				if calls > 1 {
					sans = []string{"must-not-leak.example.net"}
				}
				return corporateHop{SAN: sans, Headers: map[string]string{"x-geosite-connected-ip": "8.8.8.8"}, Body: []byte("content"), Location: tc.locations[calls-1]}, nil
			}
			got, err := corporateProbeSeed(context.Background(), "seed.ru", tc.deny, tc.excluded, fetch)
			if err != nil || calls != tc.calls || !reflect.DeepEqual(got.SAN, []string{"seed.ru", "san.example.net"}) || got.Headers["x-geosite-seed-ip"] != "8.8.8.8" || got.Headers["x-geosite-probe-warning"] != tc.want || got.Headers["x-geosite-verified-redirect"] != tc.redirect {
				t.Fatalf("%+v %v calls=%d", got, err, calls)
			}
			if tc.want != "" && len(got.Body) != 0 {
				t.Fatal("unverified page leaked")
			}
		})
	}
	for _, raw := range []string{"http://seed.ru/", "https://127.0.0.1/", "https://169.254.169.254/", "https://user@seed.ru/", "https://seed.ru:8443/", "https://seed.ru\\@evil.net/", "https://seed.ru/\r\n"} {
		if _, err := corporateURL(raw); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
}
func TestCorporateSourceDocuments(t *testing.T) {
	names, err := corporateDocumentHosts([]byte(`[{"target":{"namespace":"web","site":"https://api.example.net"}},{"target":{"namespace":"web","site":"https://127.0.0.1/"}},{"target":{"namespace":"web","site":"https://user@host.example.net/"}},{"target":{"namespace":"android_app","site":"https://not.example.net"}}]`), "ASSETLINKS", "https://seed.ru/")
	if err != nil || !reflect.DeepEqual(names, []string{"api.example.net"}) {
		t.Fatalf("%v %v", names, err)
	}
	names, err = corporateDocumentHosts([]byte(`{"id":"/home","scope":"https://app.example.net/","icons":[{"src":"//cdn.example.net/x"}],"other":"https://not.example.net/"}`), "MANIFEST", "https://seed.ru/manifest.json")
	if err != nil || !reflect.DeepEqual(names, []string{"app.example.net", "cdn.example.net", "seed.ru"}) {
		t.Fatalf("%v %v", names, err)
	}
	if corporateETag.MatchString("\"bad\r\nInjected: value\"") {
		t.Fatal("unsafe ETag")
	}
	cache := map[string]any{"seed.ru/.well-known/assetlinks.json": map[string]any{"etag": `"v1"`, "hosts": []any{"api.example.net"}}}
	calls := 0
	result := corporateDocuments(context.Background(), "seed.ru", time.Second, cache, func(_ context.Context, raw string, doc bool, tag string) (corporateHop, error) {
		calls++
		if !doc {
			t.Fatal("not a document request")
		}
		if calls == 1 {
			if raw != "https://seed.ru/.well-known/assetlinks.json" || tag != `"v1"` {
				t.Fatalf("%s %s", raw, tag)
			}
			return corporateHop{Headers: map[string]string{"status": "304"}}, nil
		}
		if raw != "https://seed.ru/manifest.json" || tag != "" {
			t.Fatal("unexpected manifest request")
		}
		return corporateHop{Headers: map[string]string{"status": "404"}}, nil
	})
	if calls != 2 || len(result.Warnings) != 0 || !reflect.DeepEqual(result.Items, [][3]string{{"api.example.net", "ASSETLINKS", "ASSETLINKS document of seed.ru"}}) {
		t.Fatalf("%+v", result)
	}
	if v, ok := result.Updates["seed.ru/manifest.json"]; !ok || v != nil {
		t.Fatal("404 did not remove exact cache entry")
	}
	cache["seed.ru/.well-known/assetlinks.json"].(map[string]any)["hosts"] = []any{"127.0.0.1"}
	result = corporateDocuments(context.Background(), "seed.ru", time.Second, cache, func(_ context.Context, _ string, _ bool, _ string) (corporateHop, error) {
		return corporateHop{Headers: map[string]string{"status": "304"}}, nil
	})
	if len(result.Items) != 0 || !reflect.DeepEqual(result.Warnings, []string{"ASSETLINKS unavailable"}) {
		t.Fatalf("%+v", result)
	}
	result = corporateDocuments(context.Background(), "seed.ru", time.Second, nil, func(_ context.Context, raw string, _ bool, _ string) (corporateHop, error) {
		if strings.HasSuffix(raw, "manifest.json") {
			return corporateHop{Headers: map[string]string{"status": "200", "etag": `"v2"`}, Body: []byte(`{"start_url":"https://api.example.net/"}`)}, nil
		}
		return corporateHop{Location: "https://evil.net/"}, nil
	})
	if len(result.Items) != 1 || result.Items[0][0] != "api.example.net" || len(result.Updates) != 1 || len(result.Warnings) != 0 {
		t.Fatalf("%+v", result)
	}
}

type corporateTestCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func corporateMakeCert(t *testing.T, serial int64, host string, ca bool, parent *corporateTestCert, before, after time.Time, usage x509.ExtKeyUsage) corporateTestCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: before, NotAfter: after, IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
	tmpl.Subject.CommonName = host
	if ca {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	} else {
		tmpl.DNSNames = []string{host}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{usage}
	}
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent.cert, parent.key
	}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return corporateTestCert{cert, key}
}

type corporateTestConn struct {
	net.Conn
	peer *net.TCPAddr
}

func (c corporateTestConn) RemoteAddr() net.Addr { return c.peer }
func TestCorporateSourceTLSAndPinnedTransport(t *testing.T) {
	dir := filepath.Join("..", "..", "tools", "utls-probe", "certs")
	if _, _, err := corporateTrust(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := corporatePinnedCertificate(filepath.Join(dir, "russian_trusted_root_ca.pem"), strings.Repeat("0", 64)); err == nil {
		t.Fatal("wrong pin accepted")
	}
	now := time.Now()
	before, after := now.Add(-time.Hour), now.Add(time.Hour)
	root := corporateMakeCert(t, 1, "root", true, nil, before, after, 0)
	sub := corporateMakeCert(t, 2, "sub", true, &root, before, after, 0)
	leaf := corporateMakeCert(t, 3, "seed.ru", false, &sub, before, after, x509.ExtKeyUsageServerAuth)
	roots := x509.NewCertPool()
	roots.AddCert(root.cert)
	empty := x509.NewCertPool()
	if err := corporateVerifyFallback([]*x509.Certificate{leaf.cert}, "seed.ru", roots, sub.cert, now); err != nil {
		t.Fatal(err)
	}
	for _, caseHost := range []string{"wrong.ru", ""} {
		if corporateVerifyFallback([]*x509.Certificate{leaf.cert}, caseHost, roots, sub.cert, now) == nil {
			t.Fatal("wrong host accepted")
		}
	}
	if corporateVerifyFallback([]*x509.Certificate{leaf.cert}, "seed.ru", empty, sub.cert, now) == nil {
		t.Fatal("intermediate became root")
	}
	if corporateVerifyFallback([]*x509.Certificate{leaf.cert}, "seed.ru", roots, sub.cert, after.Add(time.Second)) == nil {
		t.Fatal("expired leaf accepted")
	}
	wrongUsage := corporateMakeCert(t, 4, "seed.ru", false, &sub, before, after, x509.ExtKeyUsageClientAuth)
	if corporateVerifyFallback([]*x509.Certificate{wrongUsage.cert}, "seed.ru", roots, sub.cert, now) == nil {
		t.Fatal("wrong EKU accepted")
	}
	var requests atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Host != "seed.ru" || r.Method != "GET" || r.Header.Get("If-None-Match") != `"v1"` {
			t.Error("wrong request identity")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"v2"`)
		io.WriteString(w, `{"start_url":"/"}`)
	}))
	// Deliberately omit the intermediate from the presented chain.
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.cert.Raw}, PrivateKey: leaf.key}}}
	server.StartTLS()
	defer server.Close()
	lookup := func(_ context.Context, network, host string) ([]netip.Addr, error) {
		if network != "ip" || host != "seed.ru." {
			t.Fatalf("unexpected lookup %s %s", network, host)
		}
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "8.8.8.8:443" {
			t.Fatalf("unpinned dial %s", address)
		}
		c, err := (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
		if err != nil {
			return nil, err
		}
		return corporateTestConn{c, &net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 443}}, nil
	}
	fallbackCalls := 0
	fallback := func() (*x509.CertPool, *x509.Certificate, error) { fallbackCalls++; return roots, sub.cert, nil }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	counts := newCorporateCounts()
	hop, err := corporateFetchWith(ctx, "https://seed.ru/manifest.json", true, `"v1"`, lookup, dial, empty, fallback, counts)
	if err != nil || requests.Load() != 1 || fallbackCalls != 1 || hop.Headers["etag"] != `"v2"` || string(hop.Body) != `{"start_url":"/"}` || !reflect.DeepEqual(counts.snapshot(), map[string]int{"dns": 1, "tcp": 2, "tls": 2, "http": 1}) {
		t.Fatalf("hop=%+v err=%v requests=%d fallback=%d counts=%v", hop, err, requests.Load(), fallbackCalls, counts.snapshot())
	}
	for _, address := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "168.63.129.16", "::1", "::ffff:127.0.0.1"} {
		mixed := func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr(address)}, nil
		}
		if _, err := corporateFetchWith(ctx, "https://seed.ru/", false, "", mixed, func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("private DNS dialed")
			return nil, nil
		}, empty, fallback, newCorporateCounts()); err == nil {
			t.Fatalf("accepted %s", address)
		}
	}
	// A different peer must be rejected before TLS, even if the supplied
	// resolver returned a public IP.
	if _, err := corporateFetchWith(ctx, "https://seed.ru/", false, "", lookup, func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}, empty, fallback, newCorporateCounts()); err == nil {
		t.Fatal("different peer accepted")
	}
}

func TestCorporateSourceResponseBounds(t *testing.T) {
	cert := &x509.Certificate{DNSNames: []string{"seed.ru"}}
	response := func(body string, ctype string) *http.Response {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{ctype}}, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}}
	}
	ip := netip.MustParseAddr("8.8.8.8")
	if _, err := corporateReadResponse(response(strings.Repeat("x", corporateDocumentLimit+1), "application/json"), ip, true); err == nil {
		t.Fatal("oversized document accepted")
	}
	r := response("{}", "application/json")
	r.ContentLength = 4
	if _, err := corporateReadResponse(r, ip, true); err == nil {
		t.Fatal("truncated document accepted")
	}
	r = response("{}", "application/json")
	r.Header.Set("Content-Encoding", "gzip")
	if _, err := corporateReadResponse(r, ip, true); err == nil {
		t.Fatal("encoded document accepted")
	}
	r = response(strings.Repeat("x", corporatePageLimit+1), "text/html")
	r.Header.Add("Content-Security-Policy", "script-src a.net")
	r.Header.Add("Content-Security-Policy", "img-src b.net")
	hop, err := corporateReadResponse(r, ip, false)
	if err != nil || len(hop.Body) != corporatePageLimit || hop.Headers["content-security-policy"] != "\nscript-src a.net\nimg-src b.net" {
		t.Fatalf("unexpected page result %v", err)
	}
}
