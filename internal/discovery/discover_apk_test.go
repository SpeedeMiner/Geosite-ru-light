package discovery

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

type apkMockDNSResolver struct {
	results map[string]depsDNSResult
}

func (m *apkMockDNSResolver) Resolve(_ context.Context, host string) depsDNSResult {
	if res, ok := m.results[host]; ok {
		return res
	}
	return depsDNSResult{}
}

func buildTestAPKBytes(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func encodeUTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(out[i*2:], v)
	}
	return out
}

func writeMinimalGeositeDAT(t *testing.T, path string, ruDomains []string) {
	t.Helper()
	var domains []*router.Domain
	for _, d := range ruDomains {
		domains = append(domains, &router.Domain{
			Type:  router.Domain_RootDomain,
			Value: d,
		})
	}
	list := &router.GeoSiteList{
		Entry: []*router.GeoSite{
			{
				CountryCode: "RU",
				Domain:      domains,
			},
		},
	}
	raw, err := proto.Marshal(list)
	if err != nil {
		t.Fatalf("marshal geosite DAT: %v", err)
	}
	if err := os.WriteFile(path, raw, 0644); err != nil {
		t.Fatalf("write geosite DAT: %v", err)
	}
}

func TestLoadApkPackagesFileCommentsAndDedup(t *testing.T) {
	dir := t.TempDir()
	pkgFile := filepath.Join(dir, "packages.txt")
	content := "# Header comment\n" +
		"ru.oneme.app\n" +
		"  ru.sberbankmobile # inline comment\n" +
		"\n" +
		"ru.oneme.app # duplicate\n" +
		"# trailing comment\n" +
		"com.avito.android\n"
	if err := os.WriteFile(pkgFile, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	pkgs, err := loadApkPackagesFile(pkgFile)
	if err != nil {
		t.Fatalf("loadApkPackagesFile: %v", err)
	}
	want := []string{"ru.oneme.app", "ru.sberbankmobile", "com.avito.android"}
	if len(pkgs) != len(want) {
		t.Fatalf("got %v, want %v", pkgs, want)
	}
	for i := range want {
		if pkgs[i] != want[i] {
			t.Fatalf("pkgs[%d] = %q, want %q", i, pkgs[i], want[i])
		}
	}
}

func TestDiscoverApkRuStoreEndToEndAndImportCandidates(t *testing.T) {
	dir := t.TempDir()

	// Build two in-memory APKs:
	// 1. ru.test.bank: NSC plaintext + DEX + assets JSON
	bankAPK := buildTestAPKBytes(t, map[string][]byte{
		"res/xml/network_security_config.xml": []byte(`<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <domain-config>
    <domain includeSubdomains="true">nsc-bank.example.org</domain>
    <domain>covered-existing.com</domain>
    <domain>bank-internal.ru</domain>
  </domain-config>
</network-security-config>`),
		"classes.dex": []byte(
			"dex\x00https://api-bank.example.net/v1/auth\x00" +
				"https://foreign-only.example.net/ping\x00" +
				"https://cdn-ru.example.net/static/app.js\x00" +
				"https://firebaselogging.googleapis.com/v1\x00" +
				"https://app-measurement.com/a\x00" +
				"https://analytics.appsflyer.com/inappevent\x00" +
				"https://schemas.android.com/apk/res/android\x00" +
				"https://www.w3.org/2001/XMLSchema\x00" +
				"https://MainActivity.java/path\x00" +
				"https://libnative.so/load\x00",
		),
		"assets/config.json": []byte(`{"endpoint":"https://asset-cfg.example.org/conf"}`),
	})

	// 2. ru.test.queryapp (discovered via --rustore-queries with --max-per-query 1):
	// Uses binary AXML (UTF-16LE) in network_security_config_v2.xml + DEX.
	var axmlBuf bytes.Buffer
	axmlBuf.Write([]byte{0x03, 0x00, 0x08, 0x00, 0x00, 0x00})
	axmlBuf.Write(encodeUTF16LE("axml-nsc.example.org"))
	axmlBuf.Write([]byte{0x00, 0x00})
	queryAPK := buildTestAPKBytes(t, map[string][]byte{
		"res/xml/network_security_config_v2.xml": axmlBuf.Bytes(),
		"classes2.dex":                           []byte("https://api-bank.example.net/shared"),
	})

	var downloadHits int32
	var bankHits int32
	var v1FallbackHits int32

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("User-Agent"); got != discoverApkDefaultUserAgent {
			t.Errorf("wrong User-Agent header: got %q, want %q on %s", got, discoverApkDefaultUserAgent, r.URL.Path)
		}
		if strings.HasPrefix(r.URL.Path, "/applicationData/") {
			if got := r.Header.Get("ruStoreVerCode"); got != "110802" {
				t.Errorf("missing/wrong ruStoreVerCode header: %q on %s", got, r.URL.Path)
				http.Error(w, "bad header", http.StatusBadRequest)
				return
			}
			if got := r.Header.Get("Content-Type"); !strings.Contains(got, "application/json") {
				t.Errorf("missing Content-Type application/json: %q on %s", got, r.URL.Path)
			}
		}

		switch {
		case r.URL.Path == "/applicationData/apps":
			// Return 2 apps; --max-per-query 1 must pick only the first one.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": "OK",
				"body": map[string]any{
					"content": []map[string]any{
						{"packageName": "ru.test.queryapp"},
						{"packageName": "ru.test.cloneapp"},
					},
				},
			})

		case r.URL.Path == "/applicationData/overallInfo/ru.test.bank":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": "OK",
				"body": map[string]any{"appId": 101, "versionCode": 200, "packageName": "ru.test.bank"},
			})

		case r.URL.Path == "/applicationData/overallInfo/ru.test.scanned":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": "OK",
				"body": map[string]any{"appId": 102, "versionCode": 55, "packageName": "ru.test.scanned"},
			})

		case r.URL.Path == "/applicationData/overallInfo/ru.test.queryapp":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": "OK",
				"body": map[string]any{"appId": 103, "versionCode": 10, "packageName": "ru.test.queryapp"},
			})

		case r.URL.Path == "/applicationData/overallInfo/ru.test.cloneapp":
			t.Errorf("ru.test.cloneapp should not be queried because --max-per-query=1")
			http.NotFound(w, r)

		case r.URL.Path == "/applicationData/v2/download-link":
			var req struct {
				AppID int64 `json:"appId"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			switch req.AppID {
			case 101:
				atomic.AddInt32(&bankHits, 1)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"code": "OK",
					"body": map[string]any{
						"downloadUrls": []map[string]any{
							{"url": srv.URL + "/dl/bank.apk", "size": len(bankAPK)},
						},
					},
				})
			case 102:
				t.Errorf("ru.test.scanned (appId 102) should have been skipped via --state")
				http.Error(w, "should skip", http.StatusInternalServerError)
			case 103:
				// Force fallback to v1 download-link.
				http.Error(w, "v2 unavailable", http.StatusNotFound)
			default:
				http.NotFound(w, r)
			}

		case r.URL.Path == "/applicationData/download-link":
			atomic.AddInt32(&v1FallbackHits, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": "OK",
				"body": map[string]any{
					"apkUrl": srv.URL + "/dl/queryapp.apk",
				},
			})

		case r.URL.Path == "/dl/bank.apk":
			atomic.AddInt32(&downloadHits, 1)
			_, _ = w.Write(bankAPK)

		case r.URL.Path == "/dl/queryapp.apk":
			atomic.AddInt32(&downloadHits, 1)
			_, _ = w.Write(queryAPK)

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Write packages file, existing state file, geosite DAT, and review file.
	pkgFile := filepath.Join(dir, "packages.txt")
	if err := os.WriteFile(pkgFile, []byte("# comment\nru.test.bank # bank\nru.test.scanned\n"), 0644); err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(dir, "state.json")
	if err := os.WriteFile(stateFile, []byte("{\"ru.test.scanned\": 55}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	datFile := filepath.Join(dir, "geosite_RU.dat")
	writeMinimalGeositeDAT(t, datFile, []string{"covered-existing.com"})

	outJSONL := filepath.Join(dir, "out.jsonl")
	reportMD := filepath.Join(dir, "report.md")

	geoIP := newGeoIPPrefixSet([]netip.Prefix{
		netip.MustParsePrefix("77.88.0.0/16"),
	})
	resolver := &apkMockDNSResolver{
		results: map[string]depsDNSResult{
			"nsc-bank.example.org":     {IPs: []netip.Addr{netip.MustParseAddr("77.88.1.1")}},
			"axml-nsc.example.org":     {IPs: []netip.Addr{netip.MustParseAddr("77.88.1.2"), netip.MustParseAddr("1.1.1.1")}},
			"api-bank.example.net":     {IPs: []netip.Addr{netip.MustParseAddr("77.88.2.2")}},
			"cdn-ru.example.net":       {IPs: []netip.Addr{netip.MustParseAddr("8.8.8.8")}, CNAMEs: []string{"edge.qrator.net"}},
			"asset-cfg.example.org":    {IPs: []netip.Addr{netip.MustParseAddr("77.88.3.3")}},
			"foreign-only.example.net": {IPs: []netip.Addr{netip.MustParseAddr("8.8.4.4")}},
		},
	}

	client := newRustoreClient(srv.URL, "110802", 5*time.Second, srv.Client().Transport)
	summary, err := runDiscoverApk(testDeps(), context.Background(), client, resolver, geoIP, discoverApkOptions{
		PackagesPath:   pkgFile,
		RustoreQueries: []string{"TestQuery"},
		MaxPerQuery:    1,
		RustoreBaseURL: srv.URL,
		RustoreVerCode: "110802",
		StatePath:      stateFile,
		MaxApps:        25,
		MaxApkMB:       300,
		CurrentGeosite: datFile,
		Concurrency:    4,
		APITimeout:     5 * time.Second,
		DNSTimeout:     2 * time.Second,
		BudgetSeconds:  30,
		TopN:           50,
		OutJSONL:       outJSONL,
		ReportMD:       reportMD,
	})
	if err != nil {
		t.Fatalf("runDiscoverApk: %v", err)
	}

	if summary.RustoreAPKsParsed != 2 {
		t.Fatalf("RustoreAPKsParsed = %d, want 2", summary.RustoreAPKsParsed)
	}
	if summary.SkippedAlreadyScan != 1 {
		t.Fatalf("SkippedAlreadyScan = %d, want 1", summary.SkippedAlreadyScan)
	}
	if atomic.LoadInt32(&v1FallbackHits) != 1 {
		t.Fatalf("expected v1 download-link fallback once, got %d", v1FallbackHits)
	}
	if atomic.LoadInt32(&downloadHits) != 2 {
		t.Fatalf("expected 2 APK downloads, got %d", downloadHits)
	}

	// Verify state was updated with new versionCodes.
	updatedState, err := loadApkScanState(stateFile)
	if err != nil {
		t.Fatalf("loadApkScanState: %v", err)
	}
	if updatedState["ru.test.bank"] != 200 || updatedState["ru.test.queryapp"] != 10 || updatedState["ru.test.scanned"] != 55 {
		t.Fatalf("unexpected updated state: %#v", updatedState)
	}

	// Parse output JSONL and verify ordering:
	// NSC first (nsc-bank.example.org ratio=1.00, then axml-nsc.example.org ratio=0.50),
	// then non-NSC by ru_ip_ratio DESC, app_count DESC, domain ASC:
	// api-bank.example.net (ratio=1.00, apps=2), asset-cfg.example.org (ratio=1.00, apps=1), cdn-ru.example.net (ratio=0.00, ru_cdn_cname=true).
	// foreign-only.example.net, SDKs, artifacts, 18 TLD, covered-existing.com must be excluded.
	f, err := os.Open(outJSONL)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	var recs []importedCandidate
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var rec importedCandidate
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatalf("unmarshal jsonl: %v", err)
		}
		recs = append(recs, rec)
	}
	wantDomains := []string{
		"nsc-bank.example.org",
		"axml-nsc.example.org",
		"api-bank.example.net",
		"asset-cfg.example.org",
		"cdn-ru.example.net",
	}
	if len(recs) != len(wantDomains) {
		t.Fatalf("got %d candidates (%#v), want %d (%v)", len(recs), recs, len(wantDomains), wantDomains)
	}
	for i, wantD := range wantDomains {
		if recs[i].Domain != wantD {
			t.Fatalf("recs[%d].Domain = %q, want %q (all=%v)", i, recs[i].Domain, wantD, recs)
		}
		if recs[i].Source != "discover-apk" {
			t.Fatalf("recs[%d].Source = %q, want discover-apk", i, recs[i].Source)
		}
		if recs[i].AppID == "" {
			t.Fatalf("recs[%d].AppID is empty", i)
		}
		if !strings.Contains(recs[i].Evidence, "rule_hint=full") {
			t.Fatalf("recs[%d].Evidence missing rule_hint=full: %q", i, recs[i].Evidence)
		}
	}

	// Verify compatibility with import-candidates.
	reviewFile := filepath.Join(dir, "reviews.tsv")
	if err := os.WriteFile(reviewFile, []byte("# domain\tdecision\trationale\n"), 0644); err != nil {
		t.Fatal(err)
	}
	queueFile := filepath.Join(dir, "queue.tsv")
	if err := candidateIntakeCommand("import-candidates", []string{
		"--input", outJSONL,
		"--queue", queueFile,
		"--dat", datFile,
		"--reviews", reviewFile,
	}); err != nil {
		t.Fatalf("import-candidates failed: %v", err)
	}
	queueRows, err := readDiscoveryTSV(queueFile)
	if err != nil {
		t.Fatalf("readDiscoveryTSV: %v", err)
	}
	if len(queueRows) != len(wantDomains) {
		t.Fatalf("import-candidates imported %d rows, want %d", len(queueRows), len(wantDomains))
	}
}

func TestDiscoverApkCircuitBreakerOn403And429(t *testing.T) {
	dir := t.TempDir()

	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&hits, 1)
		if n%2 == 0 {
			http.Error(w, "rate limited", http.StatusTooManyRequests)
		} else {
			http.Error(w, "forbidden", http.StatusForbidden)
		}
	}))
	defer srv.Close()

	pkgFile := filepath.Join(dir, "packages.txt")
	pkgs := "ru.pkg.one\nru.pkg.two\nru.pkg.three\nru.pkg.four\nru.pkg.five\nru.pkg.six\nru.pkg.seven\n"
	if err := os.WriteFile(pkgFile, []byte(pkgs), 0644); err != nil {
		t.Fatal(err)
	}

	outJSONL := filepath.Join(dir, "out.jsonl")
	reportMD := filepath.Join(dir, "report.md")
	client := newRustoreClient(srv.URL, "110802", 5*time.Second, srv.Client().Transport)
	client.sleepFn = func(context.Context, time.Duration) error { return nil }

	summary, err := runDiscoverApk(testDeps(), context.Background(), client, &apkMockDNSResolver{}, nil, discoverApkOptions{
		PackagesPath:   pkgFile,
		RustoreBaseURL: srv.URL,
		RustoreVerCode: "110802",
		MaxApps:        25,
		MaxApkMB:       300,
		Concurrency:    2,
		APITimeout:     5 * time.Second,
		RequestDelay:   0,
		DNSTimeout:     2 * time.Second,
		BudgetSeconds:  30,
		TopN:           50,
		OutJSONL:       outJSONL,
		ReportMD:       reportMD,
	})
	if err != nil {
		t.Fatalf("expected soft stop without error, got: %v", err)
	}
	if !summary.CircuitBreakerHit {
		t.Fatalf("expected CircuitBreakerHit=true")
	}
	// pkg 1: hit 1 -> 403 (0 retries)
	// pkg 2..5: even hit -> 429 -> retry -> odd hit -> 403 (1 retry each) => 1 + 4*2 = 9 hits total.
	if got := atomic.LoadInt32(&hits); got != 9 {
		t.Fatalf("expected 9 HTTP attempts (5 blocked packages with 4 retries on 429), got %d", got)
	}
	if summary.Rustore429Retries != 4 {
		t.Fatalf("expected Rustore429Retries=4, got %d", summary.Rustore429Retries)
	}

	mdBytes, err := os.ReadFile(reportMD)
	if err != nil {
		t.Fatal(err)
	}
	md := string(mdBytes)
	if !strings.Contains(md, "WARNING") || !strings.Contains(md, "circuit breaker") {
		t.Fatalf("expected circuit breaker warning in report.md, got:\n%s", md)
	}
	if !strings.Contains(md, "HTTP 403:") || !strings.Contains(md, "HTTP 429 retries: **4**") {
		t.Fatalf("expected HTTP status and 429 retry breakdown in report.md, got:\n%s", md)
	}
	if !strings.Contains(md, "/applicationData/overallInfo/ru.pkg.one") {
		t.Fatalf("expected endpoint in report.md, got:\n%s", md)
	}
}

func TestDiscoverApkRetry429AndRetryAfter(t *testing.T) {
	dir := t.TempDir()

	okAPK := buildTestAPKBytes(t, map[string][]byte{
		"classes.dex": []byte("https://retry-ok.example.org/api"),
	})

	var pkg1Attempts int32
	var pkg2Attempts int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("User-Agent"); got != discoverApkDefaultUserAgent {
			t.Errorf("wrong User-Agent %q on %s", got, r.URL.Path)
		}
		switch r.URL.Path {
		case "/applicationData/overallInfo/ru.retry.ok":
			n := atomic.AddInt32(&pkg1Attempts, 1)
			if n == 1 {
				http.Error(w, "too many requests", http.StatusTooManyRequests)
				return
			}
			if n == 2 {
				w.Header().Set("Retry-After", "3")
				http.Error(w, "too many requests", http.StatusTooManyRequests)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": "OK",
				"body": map[string]any{"appId": 201, "versionCode": 1, "packageName": "ru.retry.ok"},
			})
		case "/applicationData/v2/download-link":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": "OK",
				"body": map[string]any{
					"downloadUrls": []map[string]any{
						{"url": srv.URL + "/dl/ok.apk", "size": len(okAPK)},
					},
				},
			})
		case "/dl/ok.apk":
			_, _ = w.Write(okAPK)
		case "/applicationData/overallInfo/ru.retry.fail":
			atomic.AddInt32(&pkg2Attempts, 1)
			http.Error(w, "still rate limited", http.StatusTooManyRequests)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	pkgFile := filepath.Join(dir, "packages.txt")
	if err := os.WriteFile(pkgFile, []byte("ru.retry.ok\nru.retry.fail\n"), 0644); err != nil {
		t.Fatal(err)
	}

	var recordedSleeps []time.Duration
	client := newRustoreClient(srv.URL, "110802", 5*time.Second, srv.Client().Transport)
	client.sleepFn = func(_ context.Context, d time.Duration) error {
		recordedSleeps = append(recordedSleeps, d)
		return nil
	}

	geoIP := newGeoIPPrefixSet([]netip.Prefix{netip.MustParsePrefix("77.88.0.0/16")})
	resolver := &apkMockDNSResolver{
		results: map[string]depsDNSResult{
			"retry-ok.example.org": {IPs: []netip.Addr{netip.MustParseAddr("77.88.1.1")}},
		},
	}

	outJSONL := filepath.Join(dir, "out.jsonl")
	reportMD := filepath.Join(dir, "report.md")
	summary, err := runDiscoverApk(testDeps(), context.Background(), client, resolver, geoIP, discoverApkOptions{
		PackagesPath:   pkgFile,
		RustoreBaseURL: srv.URL,
		RustoreVerCode: "110802",
		MaxApps:        10,
		MaxApkMB:       300,
		Concurrency:    2,
		APITimeout:     5 * time.Second,
		RequestDelay:   0,
		DNSTimeout:     2 * time.Second,
		BudgetSeconds:  30,
		TopN:           50,
		OutJSONL:       outJSONL,
		ReportMD:       reportMD,
	})
	if err != nil {
		t.Fatalf("runDiscoverApk: %v", err)
	}
	if summary.CircuitBreakerHit {
		t.Fatalf("CircuitBreakerHit should be false, got true")
	}
	if summary.RustoreAPKsParsed != 1 {
		t.Fatalf("RustoreAPKsParsed = %d, want 1", summary.RustoreAPKsParsed)
	}
	if got := atomic.LoadInt32(&pkg1Attempts); got != 3 {
		t.Fatalf("pkg1Attempts = %d, want 3", got)
	}
	if got := atomic.LoadInt32(&pkg2Attempts); got != 3 {
		t.Fatalf("pkg2Attempts = %d, want 3 (1 initial + 2 retries)", got)
	}
	if summary.Rustore429Retries != 4 {
		t.Fatalf("Rustore429Retries = %d, want 4", summary.Rustore429Retries)
	}
	wantSleeps := []time.Duration{2 * time.Second, 3 * time.Second, 2 * time.Second, 5 * time.Second}
	if len(recordedSleeps) != len(wantSleeps) {
		t.Fatalf("recordedSleeps = %v, want %v", recordedSleeps, wantSleeps)
	}
	for i := range wantSleeps {
		if recordedSleeps[i] != wantSleeps[i] {
			t.Fatalf("recordedSleeps[%d] = %v, want %v (all=%v)", i, recordedSleeps[i], wantSleeps[i], recordedSleeps)
		}
	}

	mdBytes, err := os.ReadFile(reportMD)
	if err != nil {
		t.Fatal(err)
	}
	md := string(mdBytes)
	if !strings.Contains(md, "HTTP 429: **1**") || !strings.Contains(md, "/applicationData/overallInfo/ru.retry.fail") || !strings.Contains(md, "HTTP 429 retries: **4**") {
		t.Fatalf("expected 429 status, endpoint, and retries in report.md, got:\n%s", md)
	}
}

func TestDiscoverApkPackagesBeforeQueriesAndQueryRateLimit(t *testing.T) {
	dir := t.TempDir()

	pkgAPK := buildTestAPKBytes(t, map[string][]byte{
		"classes.dex": []byte("https://from-pkg.example.org/api"),
	})
	queryAPK := buildTestAPKBytes(t, map[string][]byte{
		"classes.dex": []byte("https://from-query.example.org/api"),
	})

	var requestOrder []string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestOrder = append(requestOrder, r.URL.Path+"?"+r.URL.RawQuery)
		switch {
		case r.URL.Path == "/applicationData/overallInfo/ru.first.pkg":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": "OK",
				"body": map[string]any{"appId": 301, "versionCode": 1, "packageName": "ru.first.pkg"},
			})
		case r.URL.Path == "/applicationData/overallInfo/ru.from.q1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": "OK",
				"body": map[string]any{"appId": 302, "versionCode": 1, "packageName": "ru.from.q1"},
			})
		case r.URL.Path == "/applicationData/v2/download-link":
			var req struct {
				AppID int64 `json:"appId"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			dlPath := "/dl/pkg.apk"
			size := len(pkgAPK)
			if req.AppID == 302 {
				dlPath = "/dl/q1.apk"
				size = len(queryAPK)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": "OK",
				"body": map[string]any{
					"downloadUrls": []map[string]any{
						{"url": srv.URL + dlPath, "size": size},
					},
				},
			})
		case r.URL.Path == "/dl/pkg.apk":
			_, _ = w.Write(pkgAPK)
		case r.URL.Path == "/dl/q1.apk":
			_, _ = w.Write(queryAPK)
		case r.URL.Path == "/applicationData/apps":
			q := r.URL.Query().Get("query")
			switch q {
			case "FirstQuery":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"code": "OK",
					"body": map[string]any{
						"content": []map[string]any{{"packageName": "ru.from.q1"}},
					},
				})
			case "RateLimitedQuery":
				http.Error(w, "rate limited", http.StatusTooManyRequests)
			case "ShouldNotRun":
				t.Errorf("query %q should not have been called after rate-limit", q)
				http.NotFound(w, r)
			default:
				http.NotFound(w, r)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	pkgFile := filepath.Join(dir, "packages.txt")
	if err := os.WriteFile(pkgFile, []byte("ru.first.pkg\n"), 0644); err != nil {
		t.Fatal(err)
	}

	client := newRustoreClient(srv.URL, "110802", 5*time.Second, srv.Client().Transport)
	client.sleepFn = func(context.Context, time.Duration) error { return nil }

	geoIP := newGeoIPPrefixSet([]netip.Prefix{netip.MustParsePrefix("77.88.0.0/16")})
	resolver := &apkMockDNSResolver{
		results: map[string]depsDNSResult{
			"from-pkg.example.org":   {IPs: []netip.Addr{netip.MustParseAddr("77.88.1.1")}},
			"from-query.example.org": {IPs: []netip.Addr{netip.MustParseAddr("77.88.1.2")}},
		},
	}

	outJSONL := filepath.Join(dir, "out.jsonl")
	reportMD := filepath.Join(dir, "report.md")
	summary, err := runDiscoverApk(testDeps(), context.Background(), client, resolver, geoIP, discoverApkOptions{
		PackagesPath:   pkgFile,
		RustoreQueries: []string{"FirstQuery", "RateLimitedQuery", "ShouldNotRun"},
		MaxPerQuery:    1,
		RustoreBaseURL: srv.URL,
		RustoreVerCode: "110802",
		MaxApps:        10,
		MaxApkMB:       300,
		Concurrency:    2,
		APITimeout:     5 * time.Second,
		RequestDelay:   0,
		DNSTimeout:     2 * time.Second,
		BudgetSeconds:  30,
		TopN:           50,
		OutJSONL:       outJSONL,
		ReportMD:       reportMD,
	})
	if err != nil {
		t.Fatalf("runDiscoverApk: %v", err)
	}
	if !summary.QueriesRateLimited {
		t.Fatalf("expected QueriesRateLimited=true")
	}
	if summary.QueriesRun != 2 {
		t.Fatalf("QueriesRun = %d, want 2", summary.QueriesRun)
	}
	if summary.RustoreAPKsParsed != 2 {
		t.Fatalf("RustoreAPKsParsed = %d, want 2 (both --packages and already-collected query package)", summary.RustoreAPKsParsed)
	}
	if summary.FinalSelected != 2 {
		t.Fatalf("FinalSelected = %d, want 2", summary.FinalSelected)
	}
	// Verify --packages (ru.first.pkg) was processed BEFORE any /applicationData/apps query.
	pkgIdx, queryIdx := -1, -1
	for i, req := range requestOrder {
		if pkgIdx == -1 && strings.HasPrefix(req, "/applicationData/overallInfo/ru.first.pkg") {
			pkgIdx = i
		}
		if queryIdx == -1 && strings.HasPrefix(req, "/applicationData/apps?") {
			queryIdx = i
		}
	}
	if pkgIdx == -1 || queryIdx == -1 || pkgIdx > queryIdx {
		t.Fatalf("expected --packages to be processed before --rustore-queries; order=%v", requestOrder)
	}
}

func TestDiscoverApkOfflineXAPKDir(t *testing.T) {
	dir := t.TempDir()
	apkDir := filepath.Join(dir, "apks")
	if err := os.MkdirAll(apkDir, 0755); err != nil {
		t.Fatal(err)
	}

	innerAPK := buildTestAPKBytes(t, map[string][]byte{
		"classes.dex": []byte("https://nested-xapk.example.org/api"),
	})
	xapkBytes := buildTestAPKBytes(t, map[string][]byte{
		"base.apk": innerAPK,
	})
	if err := os.WriteFile(filepath.Join(apkDir, "ru.offline.app.xapk"), xapkBytes, 0644); err != nil {
		t.Fatal(err)
	}

	outJSONL := filepath.Join(dir, "out.jsonl")
	geoIP := newGeoIPPrefixSet([]netip.Prefix{netip.MustParsePrefix("77.88.0.0/16")})
	resolver := &apkMockDNSResolver{
		results: map[string]depsDNSResult{
			"nested-xapk.example.org": {IPs: []netip.Addr{netip.MustParseAddr("77.88.9.9")}},
		},
	}

	summary, err := runDiscoverApk(testDeps(), context.Background(), nil, resolver, geoIP, discoverApkOptions{
		ApkDir:        apkDir,
		Concurrency:   2,
		DNSTimeout:    2 * time.Second,
		BudgetSeconds: 30,
		TopN:          50,
		OutJSONL:      outJSONL,
	})
	if err != nil {
		t.Fatalf("runDiscoverApk offline: %v", err)
	}
	if summary.LocalAPKsParsed != 1 || summary.FinalSelected != 1 {
		t.Fatalf("unexpected summary: LocalAPKsParsed=%d FinalSelected=%d", summary.LocalAPKsParsed, summary.FinalSelected)
	}
	if summary.TopCandidates[0].Domain != "nested-xapk.example.org" || summary.TopCandidates[0].PrimaryApp != "ru.offline.app" {
		t.Fatalf("unexpected candidate: %#v", summary.TopCandidates[0])
	}
}

func TestDiscoverApkDNSState(t *testing.T) {
	testDiscoverDNSState(t, false)
}

func testDiscoverDNSState(t *testing.T, leaks bool) {
	t.Helper()
	for _, tc := range []struct {
		name      string
		hostCount int
		failed    int
		err       error
		saved     bool
	}{
		{"single_timeout_of_three", 3, 1, &net.DNSError{IsTimeout: true}, true},
		{"majority_timeout_of_three", 3, 2, &net.DNSError{IsTimeout: true}, false},
		{"single_timeout_of_one", 1, 1, &net.DNSError{IsTimeout: true}, false},
		{"NXDOMAIN_of_three", 3, 1, &net.DNSError{IsNotFound: true}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			hosts := make([]string, tc.hostCount)
			for i := range hosts {
				if leaks {
					hosts[i] = []string{"checkip.amazonaws.com", "api.ipify.org", "ipinfo.io"}[i]
				} else {
					hosts[i] = fmt.Sprintf("from-pkg-%d.example.org", i)
				}
			}
			dex := make([]string, len(hosts))
			for i, host := range hosts {
				dex[i] = "https://" + host + "/"
			}
			apk := buildTestAPKBytes(t, map[string][]byte{"classes.dex": []byte(strings.Join(dex, "\x00"))})
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/applicationData/overallInfo/ru.test.app":
					_, _ = w.Write([]byte(`{"code":"OK","body":{"appId":42,"versionCode":100,"packageName":"ru.test.app"}}`))
				case "/applicationData/v2/download-link":
					_ = json.NewEncoder(w).Encode(map[string]any{"code": "OK", "body": map[string]any{"downloadUrls": []map[string]any{{"url": srv.URL + "/dl/app.apk", "size": len(apk)}}}})
				case "/dl/app.apk":
					_, _ = w.Write(apk)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			pkgs, state := filepath.Join(dir, "pkgs.txt"), filepath.Join(dir, "state.json")
			if err := os.WriteFile(pkgs, []byte("ru.test.app\n"), 0644); err != nil {
				t.Fatal(err)
			}
			client := newRustoreClient(srv.URL, discoverApkDefaultVerCode, 5*time.Second, srv.Client().Transport)
			results := make(map[string]depsDNSResult)
			for i := 0; i < tc.failed; i++ {
				results[hosts[i]] = depsDNSResult{Err: tc.err}
			}
			resolver := &apkMockDNSResolver{results: results}
			var err error
			if leaks {
				_, err = runDiscoverIpLeaks(testDeps(), context.Background(), client, resolver, discoverIpLeaksOptions{PackagesPath: pkgs, StatePath: state, MaxApps: 5, MaxApkMB: 100, TopN: 50, Concurrency: 2, DNSTimeout: 2 * time.Second, OutJSONL: filepath.Join(dir, "out.jsonl")})
			} else {
				_, err = runDiscoverApk(testDeps(), context.Background(), client, resolver, nil, discoverApkOptions{PackagesPath: pkgs, StatePath: state, MaxApps: 5, MaxApkMB: 100, TopN: 50, Concurrency: 2, DNSTimeout: 2 * time.Second, OutJSONL: filepath.Join(dir, "out.jsonl")})
			}
			if err != nil {
				t.Fatal(err)
			}
			versions, err := loadApkScanState(state)
			if err != nil {
				t.Fatal(err)
			}
			if got := versions["ru.test.app"]; (got == 100) != tc.saved {
				t.Fatalf("version=%d saved=%v", got, tc.saved)
			}
		})
	}
}

func TestIsApkArtifactOrSDKAllowsProTLD(t *testing.T) {
	for _, host := range []string{"konsol.pro", "axenix.pro", "prebook.pro"} {
		if isApkArtifactOrSDK(host) {
			t.Errorf("valid .pro domain %q was falsely filtered as APK artifact", host)
		}
	}
	for _, host := range []string{"MainActivity.java", "config.xml", "libnative.so", "firebaseio.com", "googleapis.com"} {
		if !isApkArtifactOrSDK(host) {
			t.Errorf("APK artifact/SDK %q should remain filtered", host)
		}
	}
}
