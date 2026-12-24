package vpntunnel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

func TestVPNPrescreenRotation(t *testing.T) {
	day, _ := time.Parse(time.DateOnly, "2026-12-17")
	names := []string{}
	for i := 0; i < 25; i++ {
		names = append(names, fmt.Sprintf("h%02d.vendor.net", i))
	}
	names = append(names, names[2])
	got := vpnPrescreenRotate(names, day, 12)
	// Independent Python date.toordinal() reference: 739967*12 % 25 = 4.
	want := []string{}
	for i := 0; i < 12; i++ {
		want = append(want, fmt.Sprintf("h%02d.vendor.net", (4+i)%25))
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestVPNPrescreenPinnedHEAD(t *testing.T) {
	requests := make(chan string, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Method + " " + r.Host + " " + r.URL.Path
		w.Header().Set("Location", "https://different.vendor.net/")
		w.WriteHeader(302)
	}))
	defer server.Close()
	cert := server.Certificate()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	host := cert.DNSNames[0]
	lookup := func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		if name != host {
			t.Fatalf("unexpected lookup %s", name)
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("1.1.1.1")}, nil
	}
	dialCount := 0
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		dialCount++
		if address != "1.1.1.1:443" {
			t.Fatalf("non-pinned dial: %s", address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	got := vpnPrescreenProbe(context.Background(), host, lookup, dial, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12})
	if got.Health == nil || !got.Health.DNS || !got.Health.TLS || got.Health.HTTP == nil || *got.Health.HTTP != 302 || dialCount != 1 {
		t.Fatalf("%+v %+v", got.Health, got.Counts)
	}
	if req := <-requests; req != "HEAD "+host+" /" {
		t.Fatal(req)
	}
	for _, field := range []string{"dns", "tcp", "tls", "http"} {
		if got.Counts[field] != 1 {
			t.Fatal(got.Counts)
		}
	}
	// An untrusted chain never produces HTTP evidence.
	got = vpnPrescreenProbe(context.Background(), host, lookup, dial, &tls.Config{RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS12})
	if got.Health == nil || !got.Health.DNS || got.Health.TLS || got.Health.HTTP != nil || got.Counts["http"] != 0 {
		t.Fatalf("%+v %+v", got.Health, got.Counts)
	}
}

func TestVPNPrescreenIncompleteAndPrivate(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "168.63.129.16", "100.64.0.1", "192.0.2.1", "::1", "::ffff:127.0.0.1", "2002::1", "2001::1"} {
		if _, ok := vpnPrescreenAddress([]netip.Addr{netip.MustParseAddr(s)}); ok {
			t.Fatalf("unsafe address %s", s)
		}
	}
	noDial := func(context.Context, string, string) (net.Conn, error) { t.Fatal("unexpected dial"); return nil, nil }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	lookup := func(ctx context.Context, _, _ string) ([]netip.Addr, error) { return nil, ctx.Err() }
	got := vpnPrescreenProbe(ctx, "vendor.net", lookup, noDial, &tls.Config{})
	if got.Health != nil || got.Counts != nil {
		t.Fatalf("cancellation credited as negative: %+v", got)
	}
	got = vpnPrescreenProbe(context.Background(), "vendor.net", func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil
	}, noDial, &tls.Config{})
	if got.Health == nil || got.Health.DNS || got.Counts["dns"] != 1 || got.Counts["tcp"] != 0 {
		t.Fatalf("%+v", got)
	}
}
