package main

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func registrationFixture(t *testing.T, dns string, services string, codes []int, bodies []string, whoisReply string) (*registrationRegistry, *[]string, *[]time.Duration) {
	t.Helper()
	r := newRegistrationRegistry()
	calls := []string{}
	sleeps := []time.Duration{}
	now := time.Now()
	r.now = func() time.Time { return now }
	r.sleep = func(ctx context.Context, d time.Duration) error {
		if e := ctx.Err(); e != nil {
			return e
		}
		sleeps = append(sleeps, d)
		now = now.Add(d)
		return nil
	}
	r.parent = func(ctx context.Context, root string, c registrationCounts) registrationRow {
		calls = append(calls, "dns:"+root)
		return registrationRow{"status": dns}
	}
	r.https = func(ctx context.Context, raw string, limit int64, c registrationCounts) (any, error) {
		calls = append(calls, raw)
		if d, ok := ctx.Deadline(); !ok || time.Until(d) > 7*time.Second || limit != 1048576 {
			t.Fatal("unbounded registry request")
		}
		if raw == "https://data.iana.org/rdap/dns.json" {
			if services == "error" {
				return nil, fmt.Errorf("fixture failure")
			}
			return []any{200, json.RawMessage(services)}, nil
		}
		if len(codes) == 0 {
			t.Fatalf("unexpected RDAP request: %s", raw)
		}
		code, b := codes[0], bodies[0]
		codes, bodies = codes[1:], bodies[1:]
		return []any{code, json.RawMessage(b)}, nil
	}
	r.whois = func(ctx context.Context, server, name string, c registrationCounts) (any, error) {
		calls = append(calls, server+":"+name)
		if d, ok := ctx.Deadline(); !ok || time.Until(d) > 7*time.Second {
			t.Fatal("unbounded WHOIS")
		}
		if server == "whois.iana.org" {
			return "whois: whois.verisign-grs.com\n", nil
		}
		return whoisReply, nil
	}
	return r, &calls, &sleeps
}

const registrationTestServices = `{"services":[[["com","net"],["https://rdap.example.net/"]]]}`
const registrationTestRegistered = `{"objectClassName":"domain","ldhName":"EXAMPLE.COM."}`

func TestRegistrationRegistryCombinations(t *testing.T) {
	for _, tc := range []struct {
		name, dns, services string
		require             bool
		codes               []int
		bodies              []string
		whois, want         string
		calls               int
	}{
		{"delegated", "delegated", registrationTestServices, false, nil, nil, "", "registered", 1},
		{"inconclusive", "inconclusive", registrationTestServices, false, nil, nil, "", "inconclusive", 1},
		{"absent and absent", "absent", registrationTestServices, false, []int{404}, []string{`{"errorCode":404}`}, "", "unregistered", 3},
		{"absent but registered", "absent", registrationTestServices, false, []int{200}, []string{registrationTestRegistered}, "", "registered", 3},
		{"wrong identity", "absent", registrationTestServices, false, []int{200}, []string{`{"objectClassName":"domain","ldhName":"other.com"}`}, "", "inconclusive", 3},
		{"generic 404", "absent", registrationTestServices, false, []int{404}, []string{`{}`}, "", "inconclusive", 3},
		{"429 no WHOIS fallback", "absent", registrationTestServices, false, []int{429}, []string{`{}`}, "", "inconclusive", 3},
		{"parking RDAP registered", "delegated", registrationTestServices, true, []int{200}, []string{registrationTestRegistered}, "", "registered", 3},
		{"parking RDAP absent", "delegated", registrationTestServices, true, []int{404}, []string{`{"errorCode":404}`}, "", "inconclusive", 3},
		{"parking RDAP error", "delegated", registrationTestServices, true, []int{429}, []string{`{}`}, "", "inconclusive", 3},
		{"parking no bootstrap", "delegated", `{"services":[]}`, true, nil, nil, "", "inconclusive", 2},
		{"no HTTPS registry", "absent", `{"services":[[["com"],["http://rdap.example.net"]]]}`, false, nil, nil, "", "inconclusive", 2},
		{"bootstrap failure", "absent", "error", false, nil, nil, "", "inconclusive", 2},
		{"WHOIS fallback", "absent", `{"services":[]}`, false, nil, nil, `No match for "example.com".`, "unregistered", 4},
		{"WHOIS fallback registered", "absent", `{"services":[]}`, false, nil, nil, "Domain Name: EXAMPLE.COM\n", "registered", 4},
		{"WHOIS blocked", "absent", `{"services":[]}`, false, nil, nil, "Rate limit\nNo match for \"example.com\".", "inconclusive", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, calls, _ := registrationFixture(t, tc.dns, tc.services, tc.codes, tc.bodies, tc.whois)
			out := r.check(context.Background(), "example.com", tc.require, r.bootstrap)
			if out["status"] != tc.want || len(*calls) != tc.calls || out["registrable_domain"] != "example.com" {
				t.Fatalf("%v calls %v", out, *calls)
			}
		})
	}
}
func TestRegistrationRegistryBatch(t *testing.T) {
	r, calls, _ := registrationFixture(t, "absent", `{"services":[[["uk"],["https://rdap.example.net/"]]]}`, []int{404}, []string{`{"errorCode":404}`}, "")
	req := registrationRequest{Budget: 60, DomainTimeout: 45}
	for i := 0; i < 5; i++ {
		req.Targets = append(req.Targets, registrationTarget{fmt.Sprintf("s%d.example.co.uk", i), "example.co.uk"})
	}
	req.Targets = append(req.Targets, registrationTarget{"foo.ru", "foo.ru"}, registrationTarget{"wrong.example.com", "other.com"})
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out := r.run(ctx, "batch", req)
	for _, target := range req.Targets[:5] {
		if out[target.Host]["status"] != "unregistered" || out[target.Host]["registrable_domain"] != target.Root {
			t.Fatal(out)
		}
	}
	if len(*calls) != 3 || r.counts["cache_lookups"] != 6 || r.counts["cache_hits"] != 4 {
		t.Fatalf("calls %v counters %v", *calls, r.counts)
	}
	for _, target := range req.Targets[5:] {
		if out[target.Host]["reason"] != "no_safe_registrable_domain" {
			t.Fatal(out)
		}
	}
	r, calls, _ = registrationFixture(t, "absent", registrationTestServices, nil, nil, "")
	req.Targets = []registrationTarget{{"example.com", "example.com"}}
	ctx2, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	out = r.run(ctx2, "batch", req)
	if out["example.com"]["reason"] != "batch_budget_exhausted" || len(*calls) != 1 {
		t.Fatalf("deferred %v calls %v", out, *calls)
	}
}
func TestRegistrationRegistryRateAndRetry(t *testing.T) {
	r, _, sleeps := registrationFixture(t, "delegated", registrationTestServices, nil, nil, "")
	ctx := context.Background()
	for _, p := range [][2]string{{"com", "rdap.example.net"}, {"net", "RDAP.EXAMPLE.NET."}, {"net", "whois.example.net"}} {
		if e := r.rate(ctx, p[0], p[1]); e != nil {
			t.Fatal(e)
		}
	}
	if !reflect.DeepEqual(*sleeps, []time.Duration{time.Second, time.Second}) {
		t.Fatal(*sleeps)
	}
	for _, tc := range []struct {
		codes  []int
		bodies []string
		want   string
		n      int
	}{{[]int{429, 200}, []string{`{}`, registrationTestRegistered}, "registered", 2}, {[]int{404}, []string{`{"errorCode":404}`}, "absent", 1}, {[]int{429, 429, 429}, []string{`{}`, `{}`, `{}`}, "inconclusive", 3}} {
		r, calls, _ := registrationFixture(t, "delegated", registrationTestServices, tc.codes, tc.bodies, "")
		v, attempts := r.independent(ctx, "example.com")
		if v["status"] != tc.want || len(attempts) != tc.n || len(*calls) != tc.n+1 || r.counts["cache_hits"] != tc.n-1 {
			t.Fatalf("%v %v %v %v", v, attempts, *calls, r.counts)
		}
	}
	r, calls, _ := registrationFixture(t, "delegated", `{"services":[]}`, nil, nil, "")
	v, attempts := r.independent(ctx, "example.com")
	if v["status"] != "no_bootstrap" || len(attempts) != 1 || len(*calls) != 1 {
		t.Fatal(v, attempts, *calls)
	}
}
func TestRegistrationRegistryDeadlineAndWHOIS(t *testing.T) {
	r := newRegistrationRegistry()
	r.parent = func(ctx context.Context, root string, c registrationCounts) registrationRow {
		<-ctx.Done()
		return registrationStatus("delegated")
	}
	req := registrationRequest{Targets: []registrationTarget{{"example.com", "example.com"}}, Budget: 1, DomainTimeout: .01}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	out := r.run(ctx, "check", req)
	if out["example.com"]["reason"] != "registration_domain_deadline" || out["example.com"]["status"] != "inconclusive" {
		t.Fatal(out)
	}
	for _, tc := range []struct{ server, reply, want string }{{"whois.verisign-grs.com", `No match for "example.com".`, "absent"}, {"whois.verisign-grs.com", `No match for "other.com".`, "inconclusive"}, {"whois.nic.uk", `No match for "example.com"`, "absent"}, {"whois.denic.de", "Status: free\n", "absent"}, {"whois.nic.fr", "%% NOT FOUND\n", "absent"}, {"whois.example.com", "Status: free\n", "inconclusive"}, {"whois.nic.fr", "%% NOT FOUND\nquota exceeded", "inconclusive"}, {"whois.denic.de", "Status: free\nDomain Name: EXAMPLE.COM\n", "registered"}} {
		if v := registrationWHOISVerdict("example.com", tc.server, tc.reply); v["status"] != tc.want {
			t.Fatal(tc, v)
		}
	}
	// Three pinned endpoints at most, no fallback on an inconclusive response.
	services := `{"services":[[["com"],["https://a.example.net","https://b.example.net","https://c.example.net","https://d.example.net"]]]}`
	r, calls, _ := registrationFixture(t, "absent", services, []int{500, 404, 429}, []string{`{}`, `{}`, `{}`}, "")
	if v := r.check(ctx, "example.com", false, r.bootstrap); v["status"] != "inconclusive" || len(*calls) != 5 || strings.Contains(strings.Join(*calls, " "), "d.example.net") {
		t.Fatal(v, *calls)
	}
}

func TestRegistrationRegistryReview(t *testing.T) {
	r, calls, _ := registrationFixture(t, "delegated", registrationTestServices, []int{429, 200, 404}, []string{`{}`, registrationTestRegistered, `{"errorCode":404}`}, "")
	req := registrationRequest{Targets: []registrationTarget{{"example.com", "example.com"}, {"a.example.com", "example.com"}, {"other.com", "other.com"}}, Budget: 135 * 3, DomainTimeout: 45}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out := r.run(ctx, "review", req)
	if !reflect.DeepEqual(out["example.com"], out["a.example.com"]) || out["example.com"]["registration"].(registrationRow)["status"] != "registered" || out["example.com"]["independent_rdap"].(registrationRow)["status"] != "registered" || len(out["example.com"]["independent_rdap_attempts"].([]registrationRow)) != 2 || out["other.com"]["independent_rdap"].(registrationRow)["status"] != "absent" || len(*calls) != 6 || r.counts["cache_hits"] != 2 {
		t.Fatalf("review %v calls %v counters %v", out, *calls, r.counts)
	}
}

func TestWhoisServerTransientFailureNotCached(t *testing.T) {
	r, _, _ := registrationFixture(t, "no_answer", "", nil, nil, "")
	calls := 0
	r.whois = func(ctx context.Context, server, name string, c registrationCounts) (any, error) {
		calls++
		if calls == 1 {
			return nil, fmt.Errorf("temporary failure")
		}
		return "whois: whois.verisign-grs.com\n", nil
	}
	if s, err := r.whoisServer(context.Background(), "com"); err == nil || s != "" {
		t.Fatalf("first lookup: %q %v", s, err)
	}
	if _, ok := r.whoisServers["com"]; ok {
		t.Fatal("cached error")
	}
	if s, err := r.whoisServer(context.Background(), "com"); err != nil || s != "whois.verisign-grs.com" || calls != 2 {
		t.Fatalf("retry: %q %v calls=%d", s, err, calls)
	}
}

func TestRegistrationBatchRetriesFailedBootstrap(t *testing.T) {
	r, _, _ := registrationFixture(t, "absent", registrationTestServices, []int{404, 404}, []string{`{"errorCode":404}`, `{"errorCode":404}`}, "")
	https := r.https
	attempts := 0
	r.https = func(ctx context.Context, raw string, limit int64, counts registrationCounts) (any, error) {
		if raw == "https://data.iana.org/rdap/dns.json" {
			attempts++
			if attempts <= 2 {
				return nil, fmt.Errorf("temporary bootstrap failure")
			}
		}
		return https(ctx, raw, limit, counts)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req := registrationRequest{DomainTimeout: 10, Targets: []registrationTarget{
		{"first.com", "first.com"}, {"second.com", "second.com"}, {"third.com", "third.com"},
	}}
	out := r.run(ctx, "batch", req)
	if attempts != 3 || out["first.com"]["status"] != "inconclusive" ||
		out["second.com"]["status"] != "unregistered" || out["third.com"]["status"] != "unregistered" {
		t.Fatalf("bootstrap attempts=%d results=%v", attempts, out)
	}
}
