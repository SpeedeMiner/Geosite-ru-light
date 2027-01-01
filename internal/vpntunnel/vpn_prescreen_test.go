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

func TestVPNPrescreenSevenCycleFullCoverage(t *testing.T) {
	const total = 1487
	hosts := make([]string, total)
	for i := 0; i < total; i++ {
		hosts[i] = fmt.Sprintf("svc-%04d.vendor.net", i)
	}
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	covered := map[string]bool{}
	for d := 0; d < PublishedAuditShards; d++ {
		day := start.AddDate(0, 0, d).Format(time.DateOnly)
		plan, err := PrescreenPlan(PrescreenRequest{Published: hosts, Day: day}, RuntimeDeps{})
		if err != nil {
			t.Fatalf("day %s: %v", day, err)
		}
		if len(plan) != 212 && len(plan) != 213 {
			t.Fatalf("day %s: shard size=%d want 212 or 213", day, len(plan))
		}
		daySeen := map[string]bool{}
		for _, h := range plan {
			if daySeen[h] {
				t.Fatalf("day %s: duplicate host %s", day, h)
			}
			daySeen[h] = true
			if covered[h] {
				t.Fatalf("day %s: host %s repeated across shards", day, h)
			}
			covered[h] = true
		}
	}
	if len(covered) != total {
		t.Fatalf("covered %d/%d hosts across %d cycles", len(covered), total, PublishedAuditShards)
	}
	reversed := make([]string, total)
	for i := range hosts {
		reversed[i] = hosts[total-1-i]
	}
	p1, err := PrescreenPlan(PrescreenRequest{Published: hosts, Day: "2027-01-01"}, RuntimeDeps{})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := PrescreenPlan(PrescreenRequest{Published: reversed, Day: "2027-01-01"}, RuntimeDeps{})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p1, p2) {
		t.Fatal("sharding must be independent of input ordering")
	}
}

func TestVPNPrescreenPriorityAndRootDeduplication(t *testing.T) {
	hosts := []string{}
	for i := 0; i < 14; i++ {
		hosts = append(hosts, fmt.Sprintf("h%02d.vendor.net", i))
	}
	hosts = append(hosts,
		"covered.example.org",
		"sub.covered.example.org",
		"compact.ru",
		"sub.compact.su",
	)
	priority := []string{"new-a.vendor.net", "new-b.vendor.net", "new-a.vendor.net", "sub.covered.example.org", "compact.ru"}
	deps := RuntimeDeps{
		CompactTarget: func(host string) bool {
			return len(host) > 3 && (host[len(host)-3:] == ".ru" || host[len(host)-3:] == ".su")
		},
	}
	plan, err := PrescreenPlan(PrescreenRequest{
		Published: hosts,
		Priority:  priority,
		Roots:     []string{"covered.example.org"},
		Day:       "2027-01-01",
	}, deps)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, h := range plan {
		if seen[h] {
			t.Fatalf("duplicate host in plan: %s", h)
		}
		seen[h] = true
		if h == "covered.example.org" || h == "sub.covered.example.org" || h == "compact.ru" || h == "sub.compact.su" {
			t.Fatalf("deduplicated host leaked into plan: %s", h)
		}
	}
	if !reflect.DeepEqual(plan[:2], []string{"new-a.vendor.net", "new-b.vendor.net"}) {
		t.Fatalf("priority hosts not scheduled first: %v", plan)
	}
	if len(plan) != 4 {
		t.Fatalf("expected 2 priority + 2 shard hosts (14/7), got %d: %v", len(plan), plan)
	}
}

func TestVPNPrescreenCatchUpMissedCycles(t *testing.T) {
	hosts := make([]string, 70)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("c%02d.vendor.net", i)
	}
	// 0 missed days: yesterday succeeded -> 1/7 shard (10 hosts)
	got, err := PrescreenPlan(PrescreenRequest{Published: hosts, Day: "2027-01-08", LastSuccessfulDay: "2027-01-07"}, RuntimeDeps{})
	if err != nil || len(got) != 10 {
		t.Fatalf("0 missed: len=%d err=%v", len(got), err)
	}
	// 2 missed days (Jan 6 and Jan 7) -> 3/7 shards (30 hosts)
	got, err = PrescreenPlan(PrescreenRequest{Published: hosts, Day: "2027-01-08", LastSuccessfulDay: "2027-01-05"}, RuntimeDeps{})
	if err != nil || len(got) != 30 {
		t.Fatalf("2 missed: len=%d err=%v", len(got), err)
	}
	// >= 6 missed days -> capped at full 7/7 (all 70 hosts, no duplicates)
	got, err = PrescreenPlan(PrescreenRequest{Published: hosts, Day: "2027-01-20", LastSuccessfulDay: "2027-01-01"}, RuntimeDeps{})
	if err != nil || len(got) != 70 {
		t.Fatalf("many missed: len=%d err=%v", len(got), err)
	}
	seen := map[string]bool{}
	for _, h := range got {
		if seen[h] {
			t.Fatalf("duplicate host during catch-up: %s", h)
		}
		seen[h] = true
	}
	// Empty, same-day, or future LastSuccessfulDay -> no catch-up (1/7 only)
	for _, last := range []string{"", "2027-01-08", "2027-01-09"} {
		got, err = PrescreenPlan(PrescreenRequest{Published: hosts, Day: "2027-01-08", LastSuccessfulDay: last}, RuntimeDeps{})
		if err != nil || len(got) != 10 {
			t.Fatalf("last=%q: len=%d err=%v", last, len(got), err)
		}
	}
	// Invalid LastSuccessfulDay -> error
	if _, err = PrescreenPlan(PrescreenRequest{Published: hosts, Day: "2027-01-08", LastSuccessfulDay: "not-a-date"}, RuntimeDeps{}); err == nil {
		t.Fatal("expected error for invalid LastSuccessfulDay")
	}
}
