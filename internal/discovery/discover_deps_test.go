package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

type mockDepsDNS struct {
	mu      sync.Mutex
	records map[string]depsDNSResult
}

func (m *mockDepsDNS) Resolve(_ context.Context, host string) depsDNSResult {
	m.mu.Lock()
	res, ok := m.records[host]
	m.mu.Unlock()
	if !ok {
		return depsDNSResult{Err: fmt.Errorf("nxdomain: %s", host)}
	}
	return res
}

// rewriteToServerTransport routes any https://<seed>/... request to a local
// httptest.Server while preserving the original Host header.
type rewriteToServerTransport struct {
	target *url.URL
	base   http.RoundTripper
}

func (t *rewriteToServerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	origHost := req.URL.Hostname()
	clone.Host = origHost
	clone.URL.Scheme = t.target.Scheme
	clone.URL.Host = t.target.Host
	return t.base.RoundTrip(clone)
}

func TestDiscoverDepsHTTPServerHARAndImportCompatibility(t *testing.T) {
	dir := t.TempDir()
	p := func(name string) string { return filepath.Join(dir, name) }

	// GeoIP RU fixture (5.255.255.0/24, 77.88.0.0/18, 2a02:6b8::/32).
	geoipPath := p("geoip_RU.dat")
	makeTestGeoIPDAT(t, geoipPath)
	geoIP, err := loadGeoIPDAT(geoipPath, "RU")
	if err != nil {
		t.Fatal(err)
	}

	// GeoSite DAT fixture with covered RU and BLOCK domains.
	geositePath := p("geosite_RU.dat")
	datBytes, err := proto.Marshal(&router.GeoSiteList{
		Entry: []*router.GeoSite{
			{
				CountryCode: "RU",
				Domain: []*router.Domain{
					{Type: router.Domain_RootDomain, Value: "covered.org"},
				},
			},
			{
				CountryCode: "BLOCK",
				Domain: []*router.Domain{
					{Type: router.Domain_RootDomain, Value: "blocked.org"},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(geositePath, datBytes, 0600); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "bank-a.ru":
			w.Header().Set("Content-Security-Policy",
				"default-src 'self' https://api.ru-partner.net *.media.shared-cdn.org https://www.googletagmanager.com data: blob:;")
			w.Header().Set("Content-Security-Policy-Report-Only",
				"connect-src wss://ws.ru-edge.com https://sentry.io https://blocked.org/report")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<!doctype html>
<html>
<head>
  <link rel="preconnect" href="https://static.ru-partner.net">
  <link rel="dns-prefetch" href="//cdn.multi-parent.org">
  <link rel="preload" href="https://covered.org/app.js" as="script">
  <script src="https://cdn.jsdelivr.net/npm/app.js"></script>
</head>
<body>
  <img src="https://regional.ru/logo.png">
  <img src="https://bank-a.ru/self.png">
  <a href="https://www.w3.org/2000/svg">svg</a>
  <a href="https://schema.org/Organization">schema</a>
  <form action="https://foreign-single.com/submit"></form>
  <!-- <script src="https://commented-out.net/ignored.js"></script> -->
</body>
</html>`)

		case "shop-b.by":
			switch r.URL.Path {
			case "/":
				http.Redirect(w, r, "https://shop-b.by/r1", http.StatusFound)
			case "/r1":
				http.Redirect(w, r, "https://shop-b.by/r2", http.StatusFound)
			default:
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprint(w, `<html><body>
					<script src="https://cdn.multi-parent.org/sdk.js"></script>
					<img src="https://api.ru-partner.net/img.png">
					<script src="https://connect.facebook.net/en_US/fbevents.js"></script>
				</body></html>`)
			}

		case "redirect-loop.ru":
			// 4 redirects exceeds discoverDepsMaxRedirects (3).
			switch r.URL.Path {
			case "/":
				http.Redirect(w, r, "https://redirect-loop.ru/1", http.StatusFound)
			case "/1":
				http.Redirect(w, r, "https://redirect-loop.ru/2", http.StatusFound)
			case "/2":
				http.Redirect(w, r, "https://redirect-loop.ru/3", http.StatusFound)
			case "/3":
				http.Redirect(w, r, "https://redirect-loop.ru/4", http.StatusFound)
			default:
				w.WriteHeader(http.StatusOK)
				fmt.Fprint(w, `<img src="https://never-reached.net/x.png">`)
			}

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	targetURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	// Seeds file mixing local/ru.txt prefixes and plain URLs.
	seedsPath := p("seeds.txt")
	seedsContent := strings.Join([]string{
		"# comment",
		"domain:bank-a.ru",
		"https://shop-b.by/",
		"full:redirect-loop.ru",
	}, "\n") + "\n"
	if err := os.WriteFile(seedsPath, []byte(seedsContent), 0600); err != nil {
		t.Fatal(err)
	}

	// Minimal .har fixture directory.
	harDir := p("hars")
	if err := os.MkdirAll(harDir, 0755); err != nil {
		t.Fatal(err)
	}
	harPayload := `{
		"log": {
			"version": "1.2",
			"entries": [
				{"request": {"url": "https://har-cdn.example-ru.net/v1/data"}},
				{"request": {"url": "https://cdn.multi-parent.org/pixel.gif"}},
				{"request": {"url": "https://fonts.googleapis.com/css2?family=Inter"}},
				{"request": {"url": "https://habr.com/ru/feed/"}}
			]
		}
	}`
	if err := os.WriteFile(filepath.Join(harDir, "portal-d.kz.har"), []byte(harPayload), 0600); err != nil {
		t.Fatal(err)
	}

	fetcher := newNetDepsHTTPFetcher(3*time.Second, &rewriteToServerTransport{
		target: targetURL,
		base:   srv.Client().Transport,
	})

	dns := &mockDepsDNS{
		records: map[string]depsDNSResult{
			"api.ru-partner.net": {
				IPs: []netip.Addr{netip.MustParseAddr("5.255.255.10")}, // 1.00 RU
			},
			"har-cdn.example-ru.net": {
				IPs: []netip.Addr{netip.MustParseAddr("77.88.55.1")}, // 1.00 RU
			},
			"static.ru-partner.net": {
				IPs: []netip.Addr{netip.MustParseAddr("77.88.55.2"), netip.MustParseAddr("8.8.8.8")}, // 0.50 RU
			},
			"cdn.multi-parent.org": {
				IPs: []netip.Addr{netip.MustParseAddr("8.8.8.8")}, // 0.00 RU, parent_count=3, no RU CDN -> dropped
			},
			"ws.ru-edge.com": {
				IPs:    []netip.Addr{netip.MustParseAddr("8.8.4.4")}, // 0.00 RU, kept via ru_cdn_cname
				CNAMEs: []string{"edge.qrator.net"},
			},
			"foreign-single.com": {
				IPs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}, // 0.00 RU, single parent, no RU CDN -> dropped
			},
			"media.shared-cdn.org": {
				IPs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, // bogon only -> dropped
			},
		},
	}

	outJSONL := p("04_deps.jsonl")
	reportMD := p("04_deps.md")
	summary, err := runDiscoverDeps(testDeps(), context.Background(), fetcher, dns, geoIP, discoverDepsOptions{
		SeedsPath:      seedsPath,
		HARDir:         harDir,
		GeoIPPath:      geoipPath,
		CurrentGeosite: geositePath,
		MaxSeeds:       100,
		SeedOffset:     0,
		Concurrency:    4,
		Timeout:        3 * time.Second,
		BudgetSeconds:  30,
		TopN:           50,
		OutJSONL:       outJSONL,
		ReportMD:       reportMD,
	})
	if err != nil {
		t.Fatalf("runDiscoverDeps failed: %v", err)
	}

	if summary.HTTPSucceeded != 2 || summary.HTTPErrors != 1 {
		t.Fatalf("HTTP succeeded=%d errors=%d, want 2/1", summary.HTTPSucceeded, summary.HTTPErrors)
	}
	if summary.HARFilesLoaded != 1 || summary.HARErrors != 0 {
		t.Fatalf("HAR loaded=%d errors=%d, want 1/0", summary.HARFilesLoaded, summary.HARErrors)
	}
	if summary.FilteredTracker < 5 {
		t.Fatalf("FilteredTracker = %d, want >= 5", summary.FilteredTracker)
	}
	if summary.FilteredCriteria != 2 {
		t.Fatalf("FilteredCriteria = %d, want 2 (foreign-single.com + cdn.multi-parent.org)", summary.FilteredCriteria)
	}
	if summary.DNSNoPublicIP != 1 {
		t.Fatalf("DNSNoPublicIP = %d, want 1 (media.shared-cdn.org)", summary.DNSNoPublicIP)
	}
	if summary.FinalSelected != 4 {
		t.Fatalf("FinalSelected = %d, want 4", summary.FinalSelected)
	}

	rawJSONL, err := os.ReadFile(outJSONL)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawJSONL)), "\n")
	if len(lines) != 4 {
		t.Fatalf("JSONL lines = %d, want 4:\n%s", len(lines), string(rawJSONL))
	}

	var recs []importedCandidate
	for _, line := range lines {
		var rec importedCandidate
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid JSONL line %q: %v", line, err)
		}
		if rec.Source != "discover-deps" {
			t.Errorf("rec.Source = %q, want discover-deps", rec.Source)
		}
		if !strings.Contains(rec.Evidence, "rule_hint=full") {
			t.Errorf("missing rule_hint=full in evidence: %q", rec.Evidence)
		}
		recs = append(recs, rec)
	}

	gotOrder := []string{recs[0].Domain, recs[1].Domain, recs[2].Domain, recs[3].Domain}
	wantOrder := []string{
		"api.ru-partner.net",     // ratio=1.00, parent_count=2
		"har-cdn.example-ru.net", // ratio=1.00, parent_count=1
		"static.ru-partner.net",  // ratio=0.50, parent_count=1
		"ws.ru-edge.com",         // ratio=0.00, parent_count=1, ru_cdn_cname=true
	}
	if !reflect.DeepEqual(gotOrder, wantOrder) {
		t.Fatalf("order = %v, want %v", gotOrder, wantOrder)
	}

	if !strings.Contains(recs[0].Evidence, "parent_count=2") ||
		!strings.Contains(recs[0].Evidence, "parents=bank-a.ru,shop-b.by") ||
		!strings.Contains(recs[0].Evidence, "source_kind=csp,html") ||
		!strings.Contains(recs[0].Evidence, "ru_ip_ratio=1.00") {
		t.Errorf("unexpected evidence for api.ru-partner.net: %q", recs[0].Evidence)
	}
	if !strings.Contains(recs[3].Evidence, "ru_cdn_cname=true") {
		t.Errorf("expected ru_cdn_cname=true for ws.ru-edge.com: %q", recs[3].Evidence)
	}

	// Verify report markdown was written and contains expected sections.
	reportBytes, err := os.ReadFile(reportMD)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(reportBytes), "api.ru-partner.net") {
		t.Errorf("report markdown missing top candidate:\n%s", string(reportBytes))
	}

	// Verify strict compatibility with `geosite-delta import-candidates`.
	reviewsPath := p("reviews.tsv")
	if err := os.WriteFile(reviewsPath, []byte("# empty\n"), 0600); err != nil {
		t.Fatal(err)
	}
	queuePath := p("queue.tsv")
	err = candidateIntakeCommand("import-candidates", []string{
		"--input", outJSONL,
		"--queue", queuePath,
		"--dat", geositePath,
		"--reviews", reviewsPath,
	})
	if err != nil {
		t.Fatalf("import-candidates rejected discover-deps JSONL: %v", err)
	}
	rows, err := readDiscoveryTSV(queuePath)
	if err != nil {
		t.Fatalf("readDiscoveryTSV failed: %v", err)
	}
	if len(rows) != 4 {
		t.Fatalf("imported queue rows = %d, want 4", len(rows))
	}
}

func TestDiscoverDepsExtractorsAndTrackerFilter(t *testing.T) {
	csp := extractCSPHosts([]string{
		"default-src 'self' 'unsafe-inline' https: data: *.cdn.partner.net https://api.partner.org:8443/v2; script-src 'nonce-abc' static.partner.com/js",
	})
	wantCSP := []string{"api.partner.org", "cdn.partner.net", "static.partner.com"}
	if !reflect.DeepEqual(csp, wantCSP) {
		t.Fatalf("extractCSPHosts = %v, want %v", csp, wantCSP)
	}

	htmlBody := []byte(`
		<html>
		<head>
			<link rel="preconnect" href="https://pre.partner.net">
			<link rel="dns-prefetch" href='//dns.partner.net'>
			<link rel="preload" href=https://unquoted.partner.net/a.woff2>
		</head>
		<body>
			<script>var x = "<img src='https://inside-script.net/x.png'>";</script>
			<!-- <a href="https://inside-comment.net/x">no</a> -->
			<img src="https://img.partner.net/1.png">
			<form action="https://pay.partner.net/checkout"></form>
			<a href="mailto:user@partner.net">mail</a>
			<a href="/relative/path">rel</a>
		</body>
		</html>
	`)
	gotHTML := extractHTMLHosts(htmlBody)
	wantHTML := []string{
		"dns.partner.net",
		"img.partner.net",
		"pay.partner.net",
		"pre.partner.net",
		"unquoted.partner.net",
	}
	if !reflect.DeepEqual(gotHTML, wantHTML) {
		t.Fatalf("extractHTMLHosts = %v, want %v", gotHTML, wantHTML)
	}

	for _, tracker := range []string{
		"fonts.googleapis.com",
		"fonts.gstatic.com",
		"www.googletagmanager.com",
		"www.google-analytics.com",
		"stats.g.doubleclick.net",
		"cdnjs.cloudflare.com",
		"cdn.jsdelivr.net",
		"o123.ingest.sentry.io",
		"connect.facebook.net",
		"www.w3.org",
		"schema.org",
		"wa.me",
		"t.me",
		"telegram.me",
		"telegram.org",
		"bsky.app",
		"gmpg.org",
		"s.w.org",
		"wordpress.org",
		"www.slideshare.net",
		"cdn.slidesharecdn.com",
		"cdn.gtranslate.net",
	} {
		if !isDepsGlobalTrackerOrCDN(tracker) {
			t.Errorf("expected %q to be filtered as global tracker/CDN", tracker)
		}
	}
	if isDepsGlobalTrackerOrCDN("api.ru-partner.net") {
		t.Errorf("did not expect api.ru-partner.net to be filtered as global tracker/CDN")
	}
}

func TestDiscoverDepsMultipleSeedsFilesAndDeduplication(t *testing.T) {
	dir := t.TempDir()
	p := func(name string) string { return filepath.Join(dir, name) }

	seeds1 := p("local_ru.txt")
	if err := os.WriteFile(seeds1, []byte(strings.Join([]string{
		"# local seeds",
		"domain:alpha.ru",
		"https://beta.by/home",
	}, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	seeds2 := p("ru_top_seeds.txt")
	if err := os.WriteFile(seeds2, []byte(strings.Join([]string{
		"beta.by",
		"gamma.kz",
		"delta.su",
	}, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	loaded, err := loadDepsSeedsFiles([]string{seeds1, seeds2})
	if err != nil {
		t.Fatalf("loadDepsSeedsFiles failed: %v", err)
	}
	gotHosts := make([]string, len(loaded))
	for i, s := range loaded {
		gotHosts[i] = s.Host
	}
	wantHosts := []string{"alpha.ru", "beta.by", "delta.su", "gamma.kz"}
	if !reflect.DeepEqual(gotHosts, wantHosts) {
		t.Fatalf("loaded hosts = %v, want %v", gotHosts, wantHosts)
	}

	// Verify runDiscoverDeps merges both files before rotating by MaxSeeds and reports total unique seeds.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><img src="https://cdn.partner-multi.net/logo.png"></body></html>`)
	}))
	defer srv.Close()

	targetURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	fetcher := newNetDepsHTTPFetcher(2*time.Second, &rewriteToServerTransport{
		target: targetURL,
		base:   srv.Client().Transport,
	})
	dns := &mockDepsDNS{
		records: map[string]depsDNSResult{
			"cdn.partner-multi.net": {
				IPs:    []netip.Addr{netip.MustParseAddr("5.255.255.10")},
				CNAMEs: []string{"edge.ngenix.net"},
			},
		},
	}

	outJSONL := p("deps_multi.jsonl")
	reportMD := p("deps_multi.md")
	summary, err := runDiscoverDeps(testDeps(), context.Background(), fetcher, dns, nil, discoverDepsOptions{
		SeedsPaths:    []string{seeds1, seeds2},
		MaxSeeds:      2,
		SeedOffset:    0,
		Concurrency:   2,
		Timeout:       2 * time.Second,
		BudgetSeconds: 10,
		TopN:          10,
		OutJSONL:      outJSONL,
		ReportMD:      reportMD,
	})
	if err != nil {
		t.Fatalf("runDiscoverDeps failed: %v", err)
	}
	if summary.TotalUniqueSeeds != 4 || summary.SelectedSeeds != 2 {
		t.Fatalf("TotalUniqueSeeds=%d SelectedSeeds=%d, want 4/2", summary.TotalUniqueSeeds, summary.SelectedSeeds)
	}

	repBytes, err := os.ReadFile(reportMD)
	if err != nil {
		t.Fatal(err)
	}
	rep := string(repBytes)
	for _, want := range []string{
		"Seed files (2):",
		seeds1,
		seeds2,
		"Unique seeds loaded from all files: **4** (selected: **2**, offset: **0**)",
	} {
		if !strings.Contains(rep, want) {
			t.Errorf("report missing %q:\n%s", want, rep)
		}
	}
}
