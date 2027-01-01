package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func testHealthyDoH(t *testing.T) *dohResolver {
	t.Helper()
	handler := func(q dnsmessage.Message) dnsmessage.Message {
		m := testReply(q, dnsmessage.RCodeSuccess, true)
		if len(m.Answers) > 0 {
			m.Answers[0].Body = &dnsmessage.AResource{A: [4]byte{8, 8, 8, 8}}
		}
		return m
	}
	r, eps := testDoH(t, handler)
	r.endpoints = eps
	return r
}

func TestCanaryHealthMultiHostFallback(t *testing.T) {
	okRes := Result{Hops: []Hop{{Verified: true, Status: 200}}}
	failRes := Result{Error: "tls_timeout"}

	t.Run("stat.ripe.net hangs while www.iana.org succeeds in parallel", func(t *testing.T) {
		r := testHealthyDoH(t)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		start := time.Now()
		report := canaryHealth(ctx, func(pctx context.Context, host string) Result {
			switch host {
			case "ya.ru":
				return okRes
			case "www.cbr.ru":
				return failRes
			case "stat.ripe.net":
				// Block until group cancellation or parent timeout.
				<-pctx.Done()
				return Result{Error: "http_timeout"}
			case "www.iana.org":
				return okRes
			case "example.com":
				return failRes
			default:
				return failRes
			}
		}, r)
		elapsed := time.Since(start)

		if !report.RU || !report.Global || !report.DoH || !report.Healthy {
			t.Fatalf("expected healthy report, got %+v", report)
		}
		if elapsed > time.Second {
			t.Fatalf("expected parallel fallback without waiting for hung stat.ripe.net, took %v", elapsed)
		}
	})

	t.Run("stat.ripe.net and www.iana.org fail while example.com succeeds", func(t *testing.T) {
		r := testHealthyDoH(t)
		report := canaryHealth(context.Background(), func(_ context.Context, host string) Result {
			if host == "ya.ru" || host == "example.com" {
				return okRes
			}
			return failRes
		}, r)

		if !report.RU || !report.Global || !report.DoH || !report.Healthy {
			t.Fatalf("expected healthy report via example.com fallback, got %+v", report)
		}
	})

	t.Run("all global hosts fail", func(t *testing.T) {
		r := testHealthyDoH(t)
		report := canaryHealth(context.Background(), func(_ context.Context, host string) Result {
			if host == "ya.ru" || host == "www.cbr.ru" {
				return okRes
			}
			return failRes
		}, r)

		if !report.RU || report.Global || !report.DoH || report.Healthy {
			t.Fatalf("expected global_https=false healthy=false, got %+v", report)
		}
	})

	t.Run("ya.ru fails while www.cbr.ru succeeds", func(t *testing.T) {
		r := testHealthyDoH(t)
		report := canaryHealth(context.Background(), func(_ context.Context, host string) Result {
			if host == "www.cbr.ru" || host == "stat.ripe.net" {
				return okRes
			}
			return failRes
		}, r)

		if !report.RU || !report.Global || !report.DoH || !report.Healthy {
			t.Fatalf("expected healthy report via www.cbr.ru fallback, got %+v", report)
		}
	})
}

func TestHealthModeRedirectBoundaries(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "health-test"},
		DNSNames: []string{
			"ya.ru", "www.ya.ru", "sub.ya.ru",
			"www.cbr.ru", "cbr.ru",
			"stat.ripe.net",
			"www.iana.org", "iana.org",
			"example.com", "www.example.com",
			"evil.net",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	newHealthEngine := func(handler http.HandlerFunc) engine {
		s := httptest.NewUnstartedServer(handler)
		s.EnableHTTP2 = true
		s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}}
		s.StartTLS()
		t.Cleanup(s.Close)
		roots := x509.NewCertPool()
		roots.AddCert(root)
		return engine{
			health: true,
			roots:  roots,
			resolve: func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
			},
			dial: func(ctx context.Context, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
			},
		}
	}

	for _, tc := range []struct {
		name     string
		start    string
		location string
		wantErr  string
	}{
		{"allowed same-site ya.ru to www.ya.ru", "ya.ru", "https://www.ya.ru/ok", ""},
		{"allowed same-site www.cbr.ru to cbr.ru", "www.cbr.ru", "https://cbr.ru/ok", ""},
		{"allowed same-site www.iana.org to iana.org", "www.iana.org", "https://iana.org/ok", ""},
		{"allowed same-site example.com to www.example.com", "example.com", "https://www.example.com/ok", ""},
		{"rejected cross-site ya.ru to example.com", "ya.ru", "https://example.com/", "redirect_unverified"},
		{"rejected cross-site example.com to evil.net", "example.com", "https://evil.net/", "redirect_unverified"},
		{"rejected unapproved same-site subdomain", "ya.ru", "https://sub.ya.ru/", "redirect_unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newHealthEngine(func(w http.ResponseWriter, r *http.Request) {
				if r.Host == tc.start && r.URL.Path == "/" {
					http.Redirect(w, r, tc.location, http.StatusFound)
					return
				}
				w.WriteHeader(http.StatusOK)
			})
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			res := e.probeHTTPS(ctx, tc.start)
			if res.Error != tc.wantErr {
				t.Fatalf("got error %q, want %q (%+v)", res.Error, tc.wantErr, res)
			}
			if tc.wantErr == "" && !canaryProbeOK(res) {
				t.Fatalf("expected verified 200 result, got %+v", res)
			}
		})
	}
}
