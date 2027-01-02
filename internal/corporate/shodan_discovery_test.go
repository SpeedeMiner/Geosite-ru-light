package corporate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func shodanTestInventory() (map[string][2]string, []asnPrefix) {
	return map[string][2]string{"AS1": {"CORE_CORPORATE", "A"}, "AS2": {"SHARED_INFRA", "B"}}, []asnPrefix{
		{netip.MustParsePrefix("8.8.8.0/24"), []string{"AS1"}},
		{netip.MustParsePrefix("1.1.1.0/24"), []string{"AS2"}},
		{netip.MustParsePrefix("9.9.9.0/24"), []string{"AS1", "AS2"}},
		{netip.MustParsePrefix("2001:4860::/32"), []string{"AS1"}},
		{netip.MustParsePrefix("8.8.4.0/24"), []string{"AS1"}},
	}
}

func TestShodanSelectCoreIPs(t *testing.T) {
	policy, prefixes := shodanTestInventory()
	observed := map[string][]string{"seed": {"8.8.8.8", "8.8.4.4", "1.1.1.1", "9.9.9.9", "2001:4860::1", "10.0.0.1", "8.8.8.8"}}
	got := selectShodanCoreIPs(observed, policy, prefixes, "8.8.4.4", 12)
	if len(got) != 2 || got[0].ip.String() != "8.8.8.8" || got[1].ip.String() != "8.8.4.4" {
		t.Fatalf("targets: %+v", got)
	}
}

func TestShodanForwardDNSVerification(t *testing.T) {
	policy, prefixes := shodanTestInventory()
	resolver := &shodanReplayResolver{forward: map[string][]netip.Addr{
		"good.example.net":    {netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("8.8.4.4")},
		"shared.example.net":  {netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("1.1.1.1")},
		"other.example.net":   {netip.MustParseAddr("8.8.4.4")},
		"private.example.net": {netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("10.0.0.1")},
	}}
	input := shodanScheduleInput{Observed: map[string][]string{"seed": {"8.8.8.8"}}, Limit: 1}
	r, err := runShodanDiscovery(context.Background(), input, policy, prefixes, 0, time.Now,
		func(string) ([]string, error) {
			return []string{"good.example.net", "shared.example.net", "other.example.net", "private.example.net"}, nil
		}, resolver, func(string) bool { return true })
	if err != nil || len(r.Candidates) != 1 || r.Candidates[0].Domain != "good.example.net" {
		t.Fatalf("%+v %v", r, err)
	}
}

type shodanTestTransport struct {
	status int
	body   string
}

func (t shodanTestTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: t.status, Body: io.NopCloser(strings.NewReader(t.body)), Header: make(http.Header)}, nil
}

func TestShodanBreakerAnd404(t *testing.T) {
	for _, status := range []int{404, 403, 429, 500, 200} {
		breaker := &shodanRunBreaker{}
		client := &http.Client{Transport: shodanTestTransport{status, "invalid json"}}
		_, err := fetchShodanInternetDB(context.Background(), client, breaker, "8.8.8.8")
		if status == 404 {
			if err != nil || !breaker.Allow() {
				t.Fatalf("404: %v", err)
			}
		} else if err == nil || breaker.Allow() {
			t.Fatalf("status %d: %v", status, err)
		}
	}
	policy, prefixes := shodanTestInventory()
	input := shodanScheduleInput{Observed: map[string][]string{"seed": {"8.8.8.8", "8.8.8.9", "8.8.8.10"}}, Limit: 3}
	r, err := runShodanDiscovery(context.Background(), input, policy, prefixes, 0, time.Now,
		func(string) ([]string, error) { return nil, errors.New("network failure") }, &shodanReplayResolver{}, func(string) bool { return true })
	if err != nil || len(r.Attempted) != 2 || len(r.Warnings) != 3 || !strings.Contains(r.Warnings[2].Error, "circuit open") {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestShodanFallbackIPsFromASNResultAndForwardDNS(t *testing.T) {
	policy := map[string][2]string{
		"AS100": {"CORE_CORPORATE", "A"},
		"AS200": {"CORE_CORPORATE", "B"},
		"AS300": {"SHARED_INFRA", "S"},
	}
	prefixes := []asnPrefix{
		{netip.MustParsePrefix("8.8.8.0/24"), []string{"AS100"}},
		{netip.MustParsePrefix("8.8.4.0/24"), []string{"AS200"}},
		{netip.MustParsePrefix("1.1.1.0/24"), []string{"AS300"}},
	}

	// Offline Shodan InternetDB mock server.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := strings.TrimPrefix(r.URL.Path, "/")
		var hosts []string
		switch ip {
		case "8.8.8.1":
			hosts = []string{"ok-as100.corporate-fixture.net", "wrong-asn.corporate-fixture.net"}
		case "8.8.4.1":
			hosts = []string{"ok-as200.corporate-fixture.net", "mixed.corporate-fixture.net"}
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"hostnames": hosts})
	}))
	defer srv.Close()

	resolver := &shodanReplayResolver{forward: map[string][]netip.Addr{
		"ok-as100.corporate-fixture.net":  {netip.MustParseAddr("8.8.8.1")},
		"wrong-asn.corporate-fixture.net": {netip.MustParseAddr("8.8.4.1")},
		"ok-as200.corporate-fixture.net":  {netip.MustParseAddr("8.8.4.1")},
		"mixed.corporate-fixture.net":     {netip.MustParseAddr("8.8.4.1"), netip.MustParseAddr("1.1.1.1")},
	}}

	// Simulate no-PTR fallback IPs (including a SHARED_INFRA IP that must be filtered out).
	asnRes := asnResult{
		NoPTRIPs: []string{"8.8.8.1", "8.8.8.2", "8.8.4.1", "1.1.1.10"},
	}
	in := shodanScheduleInput{
		Observed:    map[string][]string{"seed": {"8.8.8.99"}},
		FallbackIPs: asnRes.NoPTRIPs,
		Limit:       shodanMaxIPs,
	}
	breaker := &shodanRunBreaker{}
	r, err := runShodanDiscovery(context.Background(), in, policy, prefixes, 0, time.Now,
		func(ip string) ([]string, error) {
			return fetchShodanInternetDBFromBase(context.Background(), srv.Client(), breaker, srv.URL, ip)
		}, resolver, func(string) bool { return true })
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(r.Candidates) != 2 {
		t.Fatalf("expected 2 forward-verified fallback candidates, got %+v", r.Candidates)
	}
	got := map[string]string{}
	for _, c := range r.Candidates {
		got[c.Domain] = c.ASN
	}
	if got["ok-as100.corporate-fixture.net"] != "AS100" || got["ok-as200.corporate-fixture.net"] != "AS200" {
		t.Fatalf("unexpected verified candidates: %+v", r.Candidates)
	}
	// Fallback IPs must be attempted round-robin across ASNs before observed IP, and SHARED_INFRA excluded.
	if len(r.Attempted) != 4 || r.Attempted[0] != "8.8.8.1" || r.Attempted[1] != "8.8.4.1" || r.Attempted[2] != "8.8.8.2" || r.Attempted[3] != "8.8.8.99" {
		t.Fatalf("unexpected attempt order: %v", r.Attempted)
	}
	// Observed-IP cursor advances only for non-fallback observed targets.
	if r.Cursor != "8.8.8.99" {
		t.Fatalf("expected cursor to advance to observed IP 8.8.8.99, got %q", r.Cursor)
	}
}

func TestShodanHTTPTestServerCircuitBreaker(t *testing.T) {
	for _, tc := range []struct {
		status    int
		wantErr   bool
		wantAllow bool
	}{
		{http.StatusNotFound, false, true},
		{http.StatusTooManyRequests, true, false},
		{http.StatusForbidden, true, false},
		{http.StatusInternalServerError, true, false},
	} {
		t.Run(fmt.Sprintf("status_%d", tc.status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()
			breaker := &shodanRunBreaker{}
			names, err := fetchShodanInternetDBFromBase(context.Background(), srv.Client(), breaker, srv.URL, "8.8.8.1")
			if (err != nil) != tc.wantErr {
				t.Fatalf("status %d: err=%v wantErr=%v", tc.status, err, tc.wantErr)
			}
			if breaker.Allow() != tc.wantAllow {
				t.Fatalf("status %d: breaker.Allow()=%v want=%v", tc.status, breaker.Allow(), tc.wantAllow)
			}
			if tc.status == http.StatusNotFound && len(names) != 0 {
				t.Fatalf("expected empty list on 404, got %v", names)
			}
		})
	}
}
