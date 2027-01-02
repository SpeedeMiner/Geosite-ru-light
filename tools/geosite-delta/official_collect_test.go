package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func officialFixtureSource(id string) officialSource {
	enabled := true
	return officialSource{ID: id, Owner: "Vendor", URL: "https://docs.vendor.net/endpoints", Parser: "html", License: "Host facts only", MaxBytes: 2097152, Enabled: &enabled, Suffixes: []string{"vendor.net"}, Anchors: []string{"api.vendor.net"}}
}

func TestOfficialRegistrySourceLimit(t *testing.T) {
	for _, count := range []int{0, 20, 64, 65} {
		sources := make([]officialSource, count)
		for i := range sources {
			sources[i] = officialFixtureSource(fmt.Sprintf("vendor-%d", i))
		}
		raw, err := json.Marshal(struct {
			Schema  int              `json:"schema_version"`
			Sources []officialSource `json:"sources"`
		}{1, sources})
		if err != nil {
			t.Fatal(err)
		}
		_, err = officialRegistry(raw)
		if (err == nil) != (count > 0 && count <= 64) {
			t.Fatalf("count %d: unexpected error %v", count, err)
		}
	}
}
func TestOfficialCollectParsers(t *testing.T) {
	s := officialFixtureSource("vendor")
	for name, parser := range map[string]string{"endpoints.html": "html", "endpoints.md": "markdown", "endpoints.json": "json_endpoints", "openapi.json": "openapi_json"} {
		s.Parser = parser
		raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "official-endpoints", name))
		if err != nil {
			t.Fatal(err)
		}
		hosts, err := officialParseHosts(raw, s)
		if err != nil || !reflect.DeepEqual(hosts, []string{"api.vendor.net", "auth.vendor.net"}) {
			t.Fatalf("%s: %v %v", name, hosts, err)
		}
	}
	s.Parser = "html"
	raw := []byte(`<a href="attr.vendor.net">API.VENDOR.NET</a> auth&#46;vendor.net <script>script.vendor.net</script><style>css.vendor.net</style><template>hidden.vendor.net</template><noscript>no.vendor.net</noscript><!-- comment.vendor.net --> *.wild.vendor.net user@mail.vendor.net _underscore.vendor.net bad.vendor.net. https://outside.org`)
	hosts, err := officialParseHosts(raw, s)
	if err != nil || !reflect.DeepEqual(hosts, []string{"api.vendor.net", "auth.vendor.net"}) {
		t.Fatalf("%v %v", hosts, err)
	}
	for _, raw := range [][]byte{[]byte(`<script>api.vendor.net</script>`), []byte(`<p>no anchors</p>`), {0xff}} {
		if _, err := officialParseHosts(raw, s); err == nil {
			t.Fatal("accepted invalid doc")
		}
	}
	s.Parser = "json_endpoints"
	for _, raw := range []string{`{"endpoints":[]}`, `{"endpoints":[{"address":null}]}`, `{"endpoints":[{"address":"api.vendor.net"},{}]}`} {
		if _, err := officialParseHosts([]byte(raw), s); err == nil {
			t.Fatal(raw)
		}
	}
}
func TestOfficialCollectCacheAndPolicy(t *testing.T) {
	s := officialFixtureSource("vendor")
	if got := officialSourceKey(s); got != "73816d89edbb314534927d42d52d3d5c3ca0c3f828d937b5bb104f7863cc3e6c" {
		t.Fatal(got)
	}
	bad := officialFixtureSource("bad")
	disabled := officialFixtureSource("disabled")
	v := false
	disabled.Enabled = &v
	raw := []byte(`<p>api.vendor.net auth.vendor.net</p>`)
	report, cache := officialCollect(context.Background(), []officialSource{s, bad, disabled}, nil, func(string) string { return "" }, func(_ context.Context, s officialSource, _ officialCacheEntry) (officialFetchResult, error) {
		body := raw
		if s.ID == "bad" {
			body = []byte("layout drift other.vendor.net")
		}
		return officialFetchResult{200, body, s.URL, `"v1"`, nil}, nil
	})
	rows := report["sources"].([]map[string]any)
	if rows[0]["source_health"] != "healthy" || rows[1]["reason"] != "missing_endpoint_anchors" || rows[2]["source_health"] != "disabled" || len(cache) != 1 || len(report["candidates"].([]map[string]any)) != 2 {
		t.Fatal(report, cache)
	}
	id := officialIdentity{strings.Repeat("a", 40), "100", "1", "pull_request", strings.Repeat("b", 64)}
	report["source_sha"], report["source_run"], report["source_attempt"], report["event"], report["rolling_sha256"] = id.Base, id.Run, id.Attempt, id.Event, id.Rolling
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = validateOfficialReport(encoded, id, map[string]officialSource{s.ID: s, bad.ID: bad, disabled.ID: disabled}); err != nil {
		t.Fatal(err)
	}

	report2, cache2 := officialCollect(context.Background(), []officialSource{s}, cache, func(h string) string {
		if strings.HasPrefix(h, "auth") {
			return "already_covered"
		}
		return ""
	}, func(_ context.Context, s officialSource, old officialCacheEntry) (officialFetchResult, error) {
		if old["etag"] != `"v1"` {
			t.Fatal(old)
		}
		return officialFetchResult{status: 304, final: s.URL}, nil
	})
	if !reflect.DeepEqual(cache, cache2) || len(report2["candidates"].([]map[string]any)) != 1 || len(report2["observed_hosts"].([]string)) != 2 {
		t.Fatal(report2, cache2)
	}
	report3, cache3 := officialCollect(context.Background(), []officialSource{s}, cache, func(string) string { return "" }, func(context.Context, officialSource, officialCacheEntry) (officialFetchResult, error) {
		return officialFetchResult{}, officialFailure("dns_failure")
	})
	if len(report3["candidates"].([]map[string]any)) != 0 || len(report3["observed_hosts"].([]string)) != 0 || !reflect.DeepEqual(cache, cache3) {
		t.Fatal(report3, cache3)
	}
	// Changed registry anchors/URL invalidate cache and reject 304.
	s.Anchors = append(s.Anchors, "other.vendor.net")
	report4, cache4 := officialCollect(context.Background(), []officialSource{s}, cache, func(string) string { return "" }, func(_ context.Context, s officialSource, old officialCacheEntry) (officialFetchResult, error) {
		if old != nil {
			t.Fatal("stale cache")
		}
		return officialFetchResult{status: 304, final: s.URL}, nil
	})
	if len(cache4) != 0 || report4["sources"].([]map[string]any)[0]["source_health"] != "degraded" {
		t.Fatal(report4, cache4)
	}
}
func TestOfficialCollectTransport(t *testing.T) {
	s := officialFixtureSource("vendor")
	s.MaxBytes = 100
	public := netip.MustParseAddr("8.8.8.8")
	lookup := func(context.Context, string, string) ([]netip.Addr, error) { return []netip.Addr{public}, nil }
	response := func(status int, headers http.Header, body string) *http.Response {
		return &http.Response{StatusCode: status, Header: headers, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
	}
	for _, raw := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "100.64.1.1", "::1", "ff02::1", "::ffff:127.0.0.1", "2002::1", "2001::1"} {
		_, err := officialFetchWith(context.Background(), s, nil, func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{public, netip.MustParseAddr(raw)}, nil
		}, func(context.Context, netip.Addr, *http.Request) (*http.Response, error) {
			t.Fatal("dialed unsafe result")
			return nil, nil
		})
		if err == nil || err.Error() != "non_public_dns" {
			t.Fatal(raw, err)
		}
	}
	for _, location := range []string{"http://docs.vendor.net/", "https://169.254.169.254/", "https://other.vendor.net/", "https://user@docs.vendor.net/", "https://docs.vendor.net:444/", "https://docs.vendor.net/#frag", "https://docs.vendor.net/a\\b"} {
		calls := 0
		_, err := officialFetchWith(context.Background(), s, nil, lookup, func(context.Context, netip.Addr, *http.Request) (*http.Response, error) {
			calls++
			return response(302, http.Header{"Location": {location}}, ""), nil
		})
		if err == nil || calls != 1 {
			t.Fatal(location, calls, err)
		}
	}
	calls := 0
	prior := officialCacheEntry{"final_url": s.URL, "etag": `"v1"`, "last_modified": "Fri, 04 Dec 2026 00:00:00 GMT"}
	out, err := officialFetchWith(context.Background(), s, prior, lookup, func(ctx context.Context, ip netip.Addr, r *http.Request) (*http.Response, error) {
		calls++
		if ip != public || r.Method != "GET" || r.URL.String() != s.URL || r.Header.Get("If-None-Match") != `"v1"` || r.Header.Get("If-Modified-Since") != prior["last_modified"] || r.Header.Get("Accept-Encoding") != "identity" || r.Header.Get("Authorization") != "" {
			t.Fatal(r)
		}
		if d, ok := ctx.Deadline(); !ok || time.Until(d) > officialRequestTimeout {
			t.Fatal("no deadline")
		}
		return response(304, http.Header{}, ""), nil
	})
	if err != nil || out.status != 304 || calls != 1 {
		t.Fatal(out, err)
	}
	for _, tc := range []struct {
		encoding     string
		length       int64
		body, reason string
	}{{"gzip", 1, "x", "unsupported_content_encoding"}, {"", 101, "x", "size_cap"}, {"", -1, strings.Repeat("x", 101), "size_cap"}, {"", 5, "x", "truncated_response"}} {
		_, err := officialFetchWith(context.Background(), s, nil, lookup, func(context.Context, netip.Addr, *http.Request) (*http.Response, error) {
			r := response(200, http.Header{"Content-Encoding": {tc.encoding}}, tc.body)
			r.ContentLength = tc.length
			return r, nil
		})
		if err == nil || err.Error() != tc.reason {
			t.Fatal(tc, err)
		}
	}
	calls = 0
	out, err = officialFetchWith(context.Background(), s, nil, lookup, func(_ context.Context, _ netip.Addr, r *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return response(302, http.Header{"Location": {"/new"}}, ""), nil
		}
		if r.URL.Path != "/new" || r.Header.Get("If-None-Match") != "" {
			t.Fatal(r)
		}
		return response(200, http.Header{"Etag": {"v2"}}, "api.vendor.net"), nil
	})
	if err != nil || calls != 2 || out.final != "https://docs.vendor.net/new" || out.etag != "v2" {
		t.Fatal(out, err)
	}
	calls = 0
	_, err = officialFetchWith(context.Background(), s, nil, lookup, func(context.Context, netip.Addr, *http.Request) (*http.Response, error) {
		calls++
		return response(302, http.Header{"Location": {"/new"}}, ""), nil
	})
	if err == nil || err.Error() != "redirect_limit" || calls != 4 {
		t.Fatal(calls, err)
	}
	_, err = officialFetchWith(context.Background(), s, nil, lookup, func(context.Context, netip.Addr, *http.Request) (*http.Response, error) {
		return nil, errors.New("private diagnostic")
	})
	if err == nil || err.Error() != "transport_unavailable" {
		t.Fatal(err)
	}
}

func TestOfficialCollectZeroHostsDegraded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		switch r.URL.Path {
		case "/healthy":
			_, _ = w.Write([]byte(`<p>api.vendor.net auth.vendor.net</p>`))
		case "/zero":
			_, _ = w.Write([]byte(`<p>no matching hosts here</p>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	healthySrc := officialFixtureSource("healthy-src")
	zeroSrc := officialFixtureSource("zero-src")
	disabledSrc := officialFixtureSource("disabled-src")
	off := false
	disabledSrc.Enabled = &off

	prior := officialCacheEntry{
		"source_key": officialSourceKey(zeroSrc),
		"sha256":     strings.Repeat("d", 64),
		"hosts":      []any{"api.vendor.net"},
		"final_url":  zeroSrc.URL,
		"etag":       `"prev"`,
	}
	cache := map[string]officialCacheEntry{zeroSrc.ID: prior}

	fetch := func(_ context.Context, s officialSource, _ officialCacheEntry) (officialFetchResult, error) {
		path := "/healthy"
		if s.ID == zeroSrc.ID {
			path = "/zero"
		}
		resp, err := srv.Client().Get(srv.URL + path)
		if err != nil {
			return officialFetchResult{}, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return officialFetchResult{}, err
		}
		return officialFetchResult{status: resp.StatusCode, raw: body, final: s.URL}, nil
	}

	report, next := officialCollect(context.Background(), []officialSource{healthySrc, zeroSrc, disabledSrc}, cache, func(string) string { return "" }, fetch)
	rows := report["sources"].([]map[string]any)
	if rows[0]["source_health"] != "healthy" {
		t.Fatalf("expected healthy-src healthy, got %#v", rows[0])
	}
	if rows[1]["source_health"] != "degraded" || rows[1]["reason"] != "zero_hosts_extracted" {
		t.Fatalf("expected zero-src degraded zero_hosts_extracted, got %#v", rows[1])
	}
	if rows[2]["source_health"] != "disabled" {
		t.Fatalf("expected disabled-src disabled, got %#v", rows[2])
	}
	if !reflect.DeepEqual(next[zeroSrc.ID], prior) {
		t.Fatalf("expected prior cache entry preserved, got %#v want %#v", next[zeroSrc.ID], prior)
	}
	wantSummary := "OFFICIAL_SOURCES healthy=1 degraded=1 disabled=1 degraded_sources=zero-src:zero_hosts_extracted"
	if got := officialSourcesSummary(report); got != wantSummary {
		t.Fatalf("summary mismatch: got %q want %q", got, wantSummary)
	}

	reportHealthy, _ := officialCollect(context.Background(), []officialSource{healthySrc, disabledSrc}, nil, func(string) string { return "" }, fetch)
	wantClean := "OFFICIAL_SOURCES healthy=1 degraded=0 disabled=1"
	if got := officialSourcesSummary(reportHealthy); got != wantClean {
		t.Fatalf("clean summary mismatch: got %q want %q", got, wantClean)
	}
}

func TestOfficialEndpointSourcesRegistryFile(t *testing.T) {
	path := filepath.Join("..", "..", "data", "official-endpoint-sources.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := officialRegistry(raw)
	if err != nil {
		t.Fatalf("officialRegistry failed: %v", err)
	}
	if len(reg) < 35 {
		t.Fatalf("expected at least 35 sources, got %d", len(reg))
	}
	seen := map[string]bool{}
	for id, s := range reg {
		if seen[id] {
			t.Fatalf("duplicate source id: %s", id)
		}
		seen[id] = true
		if !officialURL(s.URL) {
			t.Fatalf("invalid url for %s: %s", id, s.URL)
		}
		switch s.Parser {
		case "html", "markdown", "json_endpoints", "openapi_json":
		default:
			t.Fatalf("invalid parser_type for %s: %s", id, s.Parser)
		}
		if s.MaxBytes < 1 || s.MaxBytes > 2*1024*1024 {
			t.Fatalf("invalid max_bytes for %s: %d", id, s.MaxBytes)
		}
		if len(s.Suffixes) == 0 || len(s.Anchors) == 0 {
			t.Fatalf("empty suffixes or required_hosts for %s", id)
		}
	}
}
