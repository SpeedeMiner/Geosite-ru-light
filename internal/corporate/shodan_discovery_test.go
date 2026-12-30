package corporate

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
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
