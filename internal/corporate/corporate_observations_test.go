package corporate

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCorporateObservationsExactScope(t *testing.T) {
	headers := map[string]string{
		"content-security-policy":             "default-src ignored.example.net; script-src 'self' https://static.example.com https://*.wild.example.net data:; connect-src wss://events.example.net https://foreign.example.org:443; img-src https://pic.example.com/photo.png",
		"content-security-policy-report-only": "font-src https://fonts.example.net",
		"x-geosite-final-url":                 "https://redirect.example.net/path/page",
	}
	body := []byte(`<link rel="preconnect" href="https://cdn.example.net" /><link rel="stylesheet preconnect" href="https://*.foreign.example.com" /><link rel="canonical" href="../index"/><link rel="canonical" href="https://canonical.example.org/"/><link rel="canonical" href="http://downgrade.example.org/"/><link rel="canonical" href="https://user@credentials.example.org/"/><script>"<link rel='preconnect' href='https://script.example.org'>"</script><!-- <link rel="preconnect" href="https://comment.example.org"> -->`)
	out := corporateExtract("seed.ru", "redirect.example.net", []string{"seed.ru", "san.example.net", "*.wild.example.net", "192.168.1.1"}, headers, body)
	want := corporateObservations{Seed: [][3]string{{"seed.ru", "TLS_SAN", "TLS SAN of seed.ru"}, {"san.example.net", "TLS_SAN", "TLS SAN of seed.ru"}}, Page: [][3]string{
		{"static.example.com", "CSP", "script-src header of redirect.example.net"},
		{"events.example.net", "CSP", "connect-src header of redirect.example.net"},
		{"foreign.example.org", "CSP", "connect-src header of redirect.example.net"},
		{"pic.example.com", "CSP", "img-src header of redirect.example.net"},
		{"fonts.example.net", "CSP_REPORT_ONLY", "font-src header of redirect.example.net"},
		{"cdn.example.net", "HTML_PRECONNECT", "preconnect from redirect.example.net"},
		{"redirect.example.net", "HTML_CANONICAL", "canonical from redirect.example.net"},
		{"canonical.example.org", "HTML_CANONICAL", "canonical from redirect.example.net"},
	}}
	if !reflect.DeepEqual(out, want) {
		t.Fatalf("got %#v; want %#v", out, want)
	}
	for _, raw := range []string{"*.example.net", "'self'", "data:", "http://192.168.1.1", "https://*.example.net/", "https://user@host.example.net", "//example.net"} {
		if host := corporateCandidate(raw); host != "" {
			t.Errorf("accepted %q as %q", raw, host)
		}
	}
	if corporateCandidate("https://img.example.net/pic.png") != "img.example.net" || corporateCandidate("wss://stream.example.net/ws") != "stream.example.net" || corporateCandidate("https://пример.net") != "xn--e1afmkfd.net" {
		t.Fatal("lost exact candidate")
	}
}

func TestCorporateObservationsDNSDependencies(t *testing.T) {
	var queries []string
	out := corporateDependencies(context.Background(), "seed.ru", func(ctx context.Context, host, kind string) (string, error) {
		if host != "seed.ru" {
			t.Fatal(host)
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("missing DNS deadline")
		}
		queries = append(queries, kind)
		switch kind {
		case "CNAME":
			return "seed.ru. 30 IN CNAME edge.example.net.\nseed.ru. 30 IN CNAME edge.example.net.\nother.ru. 30 IN CNAME bad.example.net.\n", nil
		case "HTTPS":
			return "seed.ru. 60 IN HTTPS 1 api.example.net. alpn=h2\nother.ru. 60 IN HTTPS 1 bad.example.net.\nseed.ru. 60 IN HTTPS 1 . alpn=h2\nseed.ru. 60 IN HTTPS 1 seed.ru.\n", nil
		default:
			return "", errors.New("fixture failed")
		}
	})
	if !reflect.DeepEqual(queries, []string{"CNAME", "HTTPS", "SVCB"}) || !reflect.DeepEqual(out.Items, [][2]string{{"api.example.net", "DNS_HTTPS"}, {"edge.example.net", "DNS_CNAME"}}) || !reflect.DeepEqual(out.Warnings, []string{"DNS_SVCB unavailable"}) {
		t.Fatalf("%v %#v", queries, out)
	}
	if got := corporateDNSAnswers("seed.ru. 30 IN SVCB 0 svc.example.net.", "seed.ru", "SVCB"); !reflect.DeepEqual(got, []string{"svc.example.net"}) {
		t.Fatal(got)
	}
	var b corporateDNSBuffer
	if _, err := b.Write([]byte(strings.Repeat("a", corporateDocumentLimit))); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte("x")); err == nil {
		t.Fatal("uncapped output")
	}
}

func TestCorporateObservationsBoundedInventory(t *testing.T) {
	var active atomic.Int32
	out := corporateResolveInventory(context.Background(), []string{"a.example.net", "b.example.net", "c.example.net"}, 2, time.Second, func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		n := active.Add(1)
		defer active.Add(-1)
		if n > 2 {
			t.Error("worker cap exceeded")
		}
		if network != "ip" || !strings.HasSuffix(host, ".") {
			t.Error("non-exact DNS query")
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Error("missing per-host deadline")
		}
		if host == "b.example.net." {
			return nil, errors.New("NXDOMAIN")
		}
		return []netip.Addr{netip.MustParseAddr("2606:4700::1111"), netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("::ffff:8.8.8.8"), netip.MustParseAddr("10.1.2.3"), netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("168.63.129.16"), netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("100.64.1.1")}, nil
	})
	want := map[string][]string{"a.example.net": {"8.8.8.8", "2606:4700::1111"}, "b.example.net": {}, "c.example.net": {"8.8.8.8", "2606:4700::1111"}}
	if !reflect.DeepEqual(out, want) {
		t.Fatalf("got %#v; want %#v", out, want)
	}
}

func TestCorporateObservationsCaps(t *testing.T) {
	sans := []string{"safe.example.net"}
	body := strings.Builder{}
	records := strings.Builder{}
	for i := 0; i < 60; i++ {
		sans = append(sans, fmt.Sprintf("name%d.com", i))
		fmt.Fprintf(&body, `<link rel="canonical" href="https://h%02d.example.net/">`, i)
		fmt.Fprintf(&records, "seed.ru. 60 IN HTTPS 1 h%02d.example.net.\n", i)
	}
	out := corporateExtract("seed.ru", "seed.ru", sans, nil, []byte(body.String()))
	if len(out.Seed) != 0 || len(out.Page) != 32 || out.Page[31][0] != "h31.example.net" {
		t.Fatalf("incorrect co-tenancy or canonical cap: %#v", out)
	}
	got := corporateDNSAnswers(records.String(), "seed.ru", "HTTPS")
	if len(got) != 32 || got[31] != "h31.example.net" {
		t.Fatal(got)
	}
}
