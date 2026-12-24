package discovery

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

type mockCruxDNS struct {
	mu      sync.Mutex
	records map[string]cruxDNSResult
	delay   time.Duration
	calls   int
}

func (m *mockCruxDNS) Resolve(ctx context.Context, host string) cruxDNSResult {
	if m.delay > 0 {
		select {
		case <-time.After(m.delay):
		case <-ctx.Done():
			return cruxDNSResult{Err: ctx.Err()}
		}
	}
	m.mu.Lock()
	m.calls++
	res, ok := m.records[host]
	m.mu.Unlock()
	if !ok {
		return cruxDNSResult{Err: context.DeadlineExceeded}
	}
	return res
}

func makeTestGeoIPDAT(t *testing.T, path string) {
	t.Helper()
	cidr := func(s string) *router.CIDR {
		p := netip.MustParsePrefix(s)
		return &router.CIDR{
			Ip:     p.Addr().AsSlice(),
			Prefix: uint32(p.Bits()),
		}
	}
	raw, err := proto.Marshal(&router.GeoIPList{
		Entry: []*router.GeoIP{
			{
				CountryCode: "RU",
				Cidr: []*router.CIDR{
					cidr("5.255.255.0/24"),
					cidr("77.88.0.0/18"),
					cidr("2a02:6b8::/32"),
				},
			},
			{
				CountryCode: "US",
				Cidr: []*router.CIDR{
					cidr("8.8.8.0/24"),
				},
			},
			{
				CountryCode:  "RU",
				InverseMatch: true,
				Cidr: []*router.CIDR{
					cidr("1.1.1.0/24"),
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func writeGzipFile(t *testing.T, path, content string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
}

func writeZipCSVFile(t *testing.T, path, entryName, content string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(entryName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestDiscoverCruxGeoIPDATAndLookup(t *testing.T) {
	dir := t.TempDir()
	geoipPath := filepath.Join(dir, "geoip_RU.dat")
	makeTestGeoIPDAT(t, geoipPath)

	matcher, err := loadGeoIPDAT(geoipPath, "RU")
	if err != nil {
		t.Fatalf("loadGeoIPDAT failed: %v", err)
	}
	if matcher.PrefixCount() != 3 {
		t.Fatalf("PrefixCount = %d, want 3", matcher.PrefixCount())
	}

	cases := []struct {
		ip   string
		want bool
	}{
		{"5.255.255.77", true},
		{"77.88.55.242", true},
		{"::ffff:5.255.255.10", true}, // 4-in-6 unmapped
		{"2a02:6b8::2:242", true},
		{"8.8.8.8", false}, // US
		{"1.1.1.1", false}, // InverseMatch ignored
		{"2001:4860::1", false},
	}
	for _, tc := range cases {
		got := matcher.Contains(netip.MustParseAddr(tc.ip))
		if got != tc.want {
			t.Errorf("Contains(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestDiscoverCruxParsingScoringTopNAndImportCompatibility(t *testing.T) {
	dir := t.TempDir()
	p := func(name string) string { return filepath.Join(dir, name) }

	// GeoIP RU fixture.
	geoipPath := p("geoip_RU.dat")
	makeTestGeoIPDAT(t, geoipPath)
	geoIP, err := loadGeoIPDAT(geoipPath, "RU")
	if err != nil {
		t.Fatal(err)
	}

	// GeoSite DAT fixture.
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

	// 1. CrUX .csv.gz (origin,rank)
	cruxCSV := strings.Join([]string{
		"origin,rank",
		"https://shop-ru.com,5000",      // rank<=10k (+2), all RU IP (+3), RU CDN (+2), RU NS (+1) => score 8
		"https://portal-cdn.net,50000",  // rank<=100k (+1), RU CDN (+2), non-RU IP => score 3
		"https://mixed-ip.org,5000",     // rank<=10k (+2), 1 RU + 1 foreign IP (ratio 0.5 -> +0), no CDN/NS => score 2 (dropped)
		"https://foreign-only.com,100",  // rank<=10k (+2), foreign IP => score 2 (dropped)
		"https://google.com,1",          // global giant (filtered pre-DNS)
		"https://sub.cloudflare.com,10", // global giant (filtered pre-DNS)
		"https://covered.org,200",       // already covered (filtered pre-DNS)
		"https://habr.com,300",          // project exclusion (filtered pre-DNS)
		"https://example.ru,400",        // 18 TLD (filtered pre-DNS)
		"https://deep-ru.io,250000",     // rank>100k (+0), all RU IP (+3, plus bogon filtered) => score 3
	}, "\n") + "\n"
	writeGzipFile(t, p("crux.csv.gz"), cruxCSV)

	// 2. Tranco .zip (rank,domain)
	trancoCSV := strings.Join([]string{
		"1,facebook.com",       // global giant
		"1200,shop-ru.com",     // overlaps with CrUX with better rank 1200!
		"8000,ns-only-top.org", // rank<=10k (+2), RU NS (+1) => score 3
		"9000,ru-ip-top.com",   // rank<=10k (+2), all RU IPv6 (+3) => score 5
	}, "\n") + "\n"
	writeZipCSVFile(t, p("tranco.csv.zip"), "top-1m.csv", trancoCSV)

	// 3. Plain .csv (rank,domain)
	plainCSV := strings.Join([]string{
		"rank,domain",
		"15000,mid-ru.org", // rank<=100k (+1), all RU IP (+3) => score 4
	}, "\n") + "\n"
	if err := os.WriteFile(p("extra.csv"), []byte(plainCSV), 0600); err != nil {
		t.Fatal(err)
	}

	dns := &mockCruxDNS{
		records: map[string]cruxDNSResult{
			"shop-ru.com": {
				IPs:    []netip.Addr{netip.MustParseAddr("5.255.255.10"), netip.MustParseAddr("10.0.0.1")}, // bogon 10.0.0.1 ignored
				CNAMEs: []string{"shop-ru.ngenix.net"},
				NS:     []string{"ns1.reg.ru"},
			},
			"portal-cdn.net": {
				IPs:    []netip.Addr{netip.MustParseAddr("8.8.8.8")},
				CNAMEs: []string{"edge.edgecenter.ru"},
			},
			"mixed-ip.org": {
				IPs: []netip.Addr{netip.MustParseAddr("5.255.255.20"), netip.MustParseAddr("8.8.8.8")},
			},
			"foreign-only.com": {
				IPs: []netip.Addr{netip.MustParseAddr("8.8.8.8")},
			},
			"deep-ru.io": {
				IPs: []netip.Addr{netip.MustParseAddr("77.88.55.1"), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.168.1.5")},
			},
			"ns-only-top.org": {
				IPs: []netip.Addr{netip.MustParseAddr("8.8.8.8")},
				NS:  []string{"ns1.timeweb.ru"},
			},
			"ru-ip-top.com": {
				IPs: []netip.Addr{netip.MustParseAddr("2a02:6b8::1")},
			},
			"mid-ru.org": {
				IPs: []netip.Addr{netip.MustParseAddr("5.255.255.99")},
			},
		},
	}

	outJSONL := p("02_crux.jsonl")
	reportMD := p("02_crux.md")
	opts := discoverCruxOptions{
		Sources: []discoverFeedSpec{
			{Name: "crux_global", Target: p("crux.csv.gz")},
			{Name: "tranco", Target: p("tranco.csv.zip")},
			{Name: "extra_csv", Target: p("extra.csv")},
		},
		GeoIPPath:      geoipPath,
		CurrentGeosite: geositePath,
		MaxInputRows:   1000,
		Concurrency:    4,
		Timeout:        2 * time.Second,
		BudgetSeconds:  30,
		TopN:           4, // 5 candidates pass (>=3); verify --top-n 4 trims the lowest one (deep-ru.io)
		OutJSONL:       outJSONL,
		ReportMD:       reportMD,
	}

	summary, err := runDiscoverCrux(testDeps(), context.Background(), http.DefaultClient, dns, geoIP, opts)
	if err != nil {
		t.Fatalf("runDiscoverCrux failed: %v", err)
	}

	if summary.PassedScoreFilter != 5 {
		t.Fatalf("PassedScoreFilter = %d, want 5 (ns-only-top.org rejected due to ru_ip_ratio=0 and no ru_cdn_cname)", summary.PassedScoreFilter)
	}
	if summary.FinalSelected != 4 {
		t.Fatalf("FinalSelected = %d, want 4", summary.FinalSelected)
	}
	if summary.FilteredGiant != 3 {
		t.Fatalf("FilteredGiant = %d, want 3", summary.FilteredGiant)
	}
	if summary.Filtered18TLD != 1 || summary.FilteredCovered != 1 || summary.FilteredExcluded != 1 {
		t.Fatalf("unexpected filter counts: 18tld=%d covered=%d excluded=%d",
			summary.Filtered18TLD, summary.FilteredCovered, summary.FilteredExcluded)
	}

	rawJSONL, err := os.ReadFile(outJSONL)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawJSONL)), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 JSONL lines, got %d:\n%s", len(lines), string(rawJSONL))
	}

	var gotDomains []string
	var recs []importedCandidate
	for _, line := range lines {
		var rec importedCandidate
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid JSONL line %q: %v", line, err)
		}
		if rec.Source != "discover-crux" {
			t.Errorf("rec.Source = %q, want discover-crux", rec.Source)
		}
		for _, tok := range []string{"score=", "rank=", "ru_ip_ratio="} {
			if !strings.Contains(rec.Evidence, tok) {
				t.Errorf("rec.Evidence missing %q: %q", tok, rec.Evidence)
			}
		}
		gotDomains = append(gotDomains, rec.Domain)
		recs = append(recs, rec)
	}

	// Expected order:
	// 1. shop-ru.com (score=8, rank=1200, ru_ip_ratio=1.00)
	// 2. ru-ip-top.com (score=5, rank=9000, ru_ip_ratio=1.00)
	// 3. mid-ru.org (score=4, rank=15000, ru_ip_ratio=1.00)
	// 4. portal-cdn.net (score=3, rank=50000, ru_ip_ratio=0.00, ru_cdn_cname=true)
	// (ns-only-top.org is dropped despite score=3 because ru_ip_ratio==0 and no ru_cdn_cname;
	//  deep-ru.io score=3 rank=250000 is trimmed by top-n=4)
	wantDomains := []string{"shop-ru.com", "ru-ip-top.com", "mid-ru.org", "portal-cdn.net"}
	if !reflect.DeepEqual(gotDomains, wantDomains) {
		t.Fatalf("ordered domains = %v, want %v", gotDomains, wantDomains)
	}
	if !strings.Contains(recs[0].Evidence, "score=8 rank=1200 ru_ip_ratio=1.00 cname=shop-ru.ngenix.net") {
		t.Errorf("unexpected top evidence: %q", recs[0].Evidence)
	}

	// Verify report markdown.
	reportBytes, err := os.ReadFile(reportMD)
	if err != nil {
		t.Fatal(err)
	}
	report := string(reportBytes)
	for _, snippet := range []string{
		"# CrUX / Tranco Top-List Candidate Discovery Report",
		"| `crux_global` | ok |",
		"| `tranco` | ok |",
		"| `extra_csv` | ok |",
		"| `shop-ru.com` | 8 | 1200 |",
	} {
		if !strings.Contains(report, snippet) {
			t.Errorf("report missing %q:\n%s", snippet, report)
		}
	}

	// Verify direct compatibility with import-candidates.
	if err := os.WriteFile(p("reviews.tsv"), []byte(""), 0600); err != nil {
		t.Fatal(err)
	}
	importArgs := []string{
		"-input", outJSONL,
		"-queue", p("queue.tsv"),
		"-dat", geositePath,
		"-reviews", p("reviews.tsv"),
	}
	if err := candidateIntakeCommand("import-candidates", importArgs); err != nil {
		t.Fatalf("import-candidates rejected discover-crux JSONL: %v", err)
	}
	rows, err := readDiscoveryTSV(p("queue.tsv"))
	if err != nil || len(rows) != len(wantDomains) {
		t.Fatalf("imported queue mismatch: len=%d err=%v", len(rows), err)
	}
}

func TestDiscoverCruxBudgetSecondsSoftStop(t *testing.T) {
	dir := t.TempDir()
	p := func(name string) string { return filepath.Join(dir, name) }

	geoipPath := p("geoip_RU.dat")
	makeTestGeoIPDAT(t, geoipPath)
	geoIP, err := loadGeoIPDAT(geoipPath, "RU")
	if err != nil {
		t.Fatal(err)
	}

	var rows []string
	records := make(map[string]cruxDNSResult)
	for i := 1; i <= 20; i++ {
		host := "site" + string(rune('a'+(i%26))) + string(rune('0'+(i/10))) + string(rune('0'+(i%10))) + ".org"
		rows = append(rows, strings.Join([]string{strconv.Itoa(i), host}, ","))
		records[host] = cruxDNSResult{
			IPs: []netip.Addr{netip.MustParseAddr("5.255.255.10")},
		}
	}
	csvPath := p("slow.csv")
	if err := os.WriteFile(csvPath, []byte(strings.Join(rows, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Each resolve takes 300ms with concurrency 1; 1s budget allows ~2-3 resolves and skips the rest.
	dns := &mockCruxDNS{
		records: records,
		delay:   300 * time.Millisecond,
	}

	outJSONL := p("budget.jsonl")
	reportMD := p("budget.md")
	summary, err := runDiscoverCrux(testDeps(), context.Background(), http.DefaultClient, dns, geoIP, discoverCruxOptions{
		Sources:       []discoverFeedSpec{{Name: "slow", Target: csvPath}},
		GeoIPPath:     geoipPath,
		MaxInputRows:  100,
		Concurrency:   1,
		Timeout:       2 * time.Second,
		BudgetSeconds: 1,
		TopN:          100,
		OutJSONL:      outJSONL,
		ReportMD:      reportMD,
	})
	if err != nil {
		t.Fatalf("expected soft stop without error, got: %v", err)
	}
	if !summary.BudgetExceeded {
		t.Fatalf("expected BudgetExceeded=true")
	}
	if summary.DNSResolved == 0 {
		t.Fatalf("expected at least 1 domain resolved before budget expired")
	}
	if summary.DNSBudgetSkipped == 0 {
		t.Fatalf("expected remaining domains to be skipped after budget expired")
	}
	raw, err := os.ReadFile(outJSONL)
	if err != nil || len(strings.TrimSpace(string(raw))) == 0 {
		t.Fatalf("expected partial JSONL output to be preserved, err=%v", err)
	}
	rep, err := os.ReadFile(reportMD)
	if err != nil || !strings.Contains(string(rep), "Soft time budget reached") {
		t.Fatalf("expected budget note in report, err=%v", err)
	}
}

func TestDiscoverCruxRemotePartialFailure(t *testing.T) {
	dir := t.TempDir()
	p := func(name string) string { return filepath.Join(dir, name) }

	geoipPath := p("geoip_RU.dat")
	makeTestGeoIPDAT(t, geoipPath)
	geoIP, err := loadGeoIPDAT(geoipPath, "RU")
	if err != nil {
		t.Fatal(err)
	}

	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write([]byte("origin,rank\nhttps://alive-ru.org,500\n"))
	_ = gz.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/broken.csv.zip":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/ok.csv.gz":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(gzBuf.Bytes())
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dns := &mockCruxDNS{
		records: map[string]cruxDNSResult{
			"alive-ru.org": {IPs: []netip.Addr{netip.MustParseAddr("5.255.255.5")}},
		},
	}

	outJSONL := p("partial.jsonl")
	reportMD := p("partial.md")
	summary, err := runDiscoverCrux(testDeps(), context.Background(), srv.Client(), dns, geoIP, discoverCruxOptions{
		Sources: []discoverFeedSpec{
			{Name: "broken_src", Target: srv.URL + "/broken.csv.zip"},
			{Name: "ok_src", Target: srv.URL + "/ok.csv.gz"},
		},
		GeoIPPath:     geoipPath,
		MaxInputRows:  100,
		Concurrency:   2,
		Timeout:       2 * time.Second,
		BudgetSeconds: 10,
		TopN:          50,
		OutJSONL:      outJSONL,
		ReportMD:      reportMD,
	})
	if err != nil {
		t.Fatalf("expected partial failure to succeed, got: %v", err)
	}
	if len(summary.Warnings) != 1 || summary.FinalSelected != 1 {
		t.Fatalf("unexpected summary: warnings=%v selected=%d", summary.Warnings, summary.FinalSelected)
	}
	rep, err := os.ReadFile(reportMD)
	if err != nil || !strings.Contains(string(rep), "## Warnings") || !strings.Contains(string(rep), "broken_src") {
		t.Fatalf("expected warning for broken_src in report:\n%s", string(rep))
	}

	// If ALL sources fail, must return error.
	_, err = runDiscoverCrux(testDeps(), context.Background(), srv.Client(), dns, geoIP, discoverCruxOptions{
		Sources: []discoverFeedSpec{
			{Name: "broken_only", Target: srv.URL + "/broken.csv.zip"},
		},
		GeoIPPath:     geoipPath,
		MaxInputRows:  100,
		Concurrency:   2,
		Timeout:       2 * time.Second,
		BudgetSeconds: 10,
		TopN:          50,
		OutJSONL:      p("fail.jsonl"),
	})
	if err == nil {
		t.Fatal("expected error when all sources fail")
	}
}

func TestDiscoverCruxDefaultsAndValidation(t *testing.T) {
	if len(defaultCruxSources) != 2 {
		t.Fatalf("expected 2 default sources, got %d", len(defaultCruxSources))
	}
	want := map[string]string{
		"crux_global": "https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/current.csv.gz",
		"tranco":      "https://tranco-list.eu/top-1m.csv.zip",
	}
	for _, s := range defaultCruxSources {
		if want[s.Name] != s.Target {
			t.Errorf("default source %s = %q, want %q", s.Name, s.Target, want[s.Name])
		}
	}

	dir := t.TempDir()
	geoipPath := filepath.Join(dir, "geoip_RU.dat")
	makeTestGeoIPDAT(t, geoipPath)
	outPath := filepath.Join(dir, "out.jsonl")

	// Missing --geoip
	if err := testDiscoverCruxCommand([]string{"--default-sources", "--out-jsonl", outPath}); err == nil {
		t.Error("expected error when --geoip is missing")
	}
	// Missing sources
	if err := testDiscoverCruxCommand([]string{"--geoip", geoipPath, "--out-jsonl", outPath}); err == nil {
		t.Error("expected error when no sources provided")
	}
	// Duplicate source names
	if err := testDiscoverCruxCommand([]string{"--geoip", geoipPath, "--source", "dup=" + geoipPath, "--source", "dup=" + geoipPath, "--out-jsonl", outPath}); err == nil {
		t.Error("expected error for duplicate source name")
	}
	// Output aliasing input
	if err := testDiscoverCruxCommand([]string{"--geoip", geoipPath, "--source", "s=" + geoipPath, "--out-jsonl", geoipPath}); err == nil {
		t.Error("expected error when --out-jsonl aliases input")
	}
}

func TestDiscoverCruxDenylistFeedAndUnavailableWarning(t *testing.T) {
	dir := t.TempDir()
	p := func(name string) string { return filepath.Join(dir, name) }

	geoipPath := p("geoip_RU.dat")
	makeTestGeoIPDAT(t, geoipPath)
	geoIP, err := loadGeoIPDAT(geoipPath, "RU")
	if err != nil {
		t.Fatal(err)
	}

	// Local denylist file (inside-raw.lst style).
	localDeny := p("inside-raw.lst")
	if err := os.WriteFile(localDeny, []byte("# blocked domains\nrule34video.com\nrule34gen.com\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// HTTP server serving one valid Adblock denylist feed and one unavailable (503) feed.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/nsfw-ok.txt":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(strings.Join([]string{
				"! Title: HaGeZi NSFW Adblock",
				"! Comment line",
				"||example.com^",
				"||adult-site.org^$third-party",
				"||adblock-opts.net$important,document",
				"@@||clean-ru-service.org^",
			}, "\n") + "\n"))
		case "/nsfw-down.txt":
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	csvPath := p("ranks.csv")
	csvContent := strings.Join([]string{
		"rank,domain",
		"100,rule34video.com",
		"200,cdn.rule34gen.com",
		"250,sub.example.com",
		"300,adult-site.org",
		"350,adblock-opts.net",
		"400,clean-ru-service.org",
	}, "\n") + "\n"
	if err := os.WriteFile(csvPath, []byte(csvContent), 0600); err != nil {
		t.Fatal(err)
	}

	dns := &mockCruxDNS{
		records: map[string]cruxDNSResult{
			"rule34video.com":      {IPs: []netip.Addr{netip.MustParseAddr("5.255.255.1")}},
			"cdn.rule34gen.com":    {IPs: []netip.Addr{netip.MustParseAddr("5.255.255.2")}},
			"sub.example.com":      {IPs: []netip.Addr{netip.MustParseAddr("5.255.255.5")}},
			"adult-site.org":       {IPs: []netip.Addr{netip.MustParseAddr("5.255.255.3")}},
			"adblock-opts.net":     {IPs: []netip.Addr{netip.MustParseAddr("5.255.255.6")}},
			"clean-ru-service.org": {IPs: []netip.Addr{netip.MustParseAddr("5.255.255.4")}},
		},
	}

	outJSONL := p("crux_deny.jsonl")
	reportMD := p("crux_deny.md")
	summary, err := runDiscoverCrux(testDeps(), context.Background(), srv.Client(), dns, geoIP, discoverCruxOptions{
		Sources: []discoverFeedSpec{{Name: "test", Target: csvPath}},
		DenylistFeeds: []string{
			localDeny,
			srv.URL + "/nsfw-ok.txt",
			srv.URL + "/nsfw-down.txt",
		},
		GeoIPPath:     geoipPath,
		MaxInputRows:  100,
		Concurrency:   2,
		Timeout:       2 * time.Second,
		BudgetSeconds: 10,
		TopN:          50,
		OutJSONL:      outJSONL,
		ReportMD:      reportMD,
	})
	if err != nil {
		t.Fatalf("expected runDiscoverCrux to succeed despite unavailable denylist feed, got: %v", err)
	}

	if summary.DenylistDomains != 5 {
		t.Fatalf("DenylistDomains = %d, want 5", summary.DenylistDomains)
	}
	if summary.FilteredDenylist != 5 {
		t.Fatalf("FilteredDenylist = %d, want 5", summary.FilteredDenylist)
	}
	if summary.UniquePreDNS != 1 || summary.FinalSelected != 1 {
		t.Fatalf("UniquePreDNS=%d FinalSelected=%d, want 1/1", summary.UniquePreDNS, summary.FinalSelected)
	}
	if len(summary.Warnings) != 1 || !strings.Contains(summary.Warnings[0], "nsfw-down.txt") {
		t.Fatalf("expected 1 warning mentioning nsfw-down.txt, got: %v", summary.Warnings)
	}

	rawJSONL, err := os.ReadFile(outJSONL)
	if err != nil {
		t.Fatal(err)
	}
	var rec importedCandidate
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(rawJSONL))), &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Domain != "clean-ru-service.org" {
		t.Fatalf("selected domain = %q, want clean-ru-service.org", rec.Domain)
	}

	repBytes, err := os.ReadFile(reportMD)
	if err != nil {
		t.Fatal(err)
	}
	rep := string(repBytes)
	for _, want := range []string{"## Warnings", "nsfw-down.txt", "Filtered by denylist feeds: **5**"} {
		if !strings.Contains(rep, want) {
			t.Errorf("report missing %q:\n%s", want, rep)
		}
	}
}

func TestDiscoverCruxParseDenylistAdblockSyntax(t *testing.T) {
	cases := []struct {
		raw    string
		want   string
		wantOK bool
	}{
		{"||example.com^", "example.com", true},
		{"||sub.example.org^$third-party", "sub.example.org", true},
		{"||tracker.net$important,domain=foo.com", "tracker.net", true},
		{"  ||UPPER.COM^  ", "upper.com", true},
		{"! Adblock comment", "", false},
		{"   ! indented comment", "", false},
		{"@@||allowed.com^", "", false},
		{"# hash comment", "", false},
		{"plain-domain.org", "plain-domain.org", true},
	}
	for _, tc := range cases {
		got, ok := parseDenylistFeedHost(tc.raw)
		if ok != tc.wantOK || got != tc.want {
			t.Errorf("parseDenylistFeedHost(%q) = (%q, %v), want (%q, %v)", tc.raw, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestDiscoverCruxOutRegionalSeeds(t *testing.T) {
	dir := t.TempDir()
	p := func(name string) string { return filepath.Join(dir, name) }

	geoipPath := p("geoip_RU.dat")
	makeTestGeoIPDAT(t, geoipPath)
	geoIP, err := loadGeoIPDAT(geoipPath, "RU")
	if err != nil {
		t.Fatal(err)
	}

	// CrUX source with www. prefixes, tie ranks, and non-regional domains.
	cruxCSV := strings.Join([]string{
		"origin,rank",
		"https://www.ozon.ru,500",       // overridden by rank 100 in tranco
		"https://www.wildberries.ru,50", // rank 50 -> #1
		"https://zeta.by,200",           // tie rank 200 -> #4 (after alpha.kz)
		"https://alpha.kz,200",          // tie rank 200 -> #3
		"https://non-regional.org,10",   // not regional -> excluded from regional seeds
		"https://late-site.su,900",      // rank 900 -> trimmed by limit
	}, "\n") + "\n"
	writeGzipFile(t, p("crux.csv.gz"), cruxCSV)

	// Tranco source improving ozon.ru rank and adding duplicate www.wildberries.ru with worse rank.
	trancoCSV := strings.Join([]string{
		"100,ozon.ru",        // improves ozon.ru to rank 100 -> #2
		"300,wildberries.ru", // worse than 50 -> stays 50
		"150,www.ozon.ru",    // worse than 100 -> stays 100
		"800,extra.xn--p1ai", // .рф punycode -> trimmed by limit
	}, "\n") + "\n"
	writeZipCSVFile(t, p("tranco.csv.zip"), "top-1m.csv", trancoCSV)

	dns := &mockCruxDNS{
		records: map[string]cruxDNSResult{
			"non-regional.org": {IPs: []netip.Addr{netip.MustParseAddr("5.255.255.10")}},
		},
	}

	outJSONL := p("crux.jsonl")
	reportMD := p("crux.md")
	regionalPath := p("ru_top_seeds.txt")

	summary, err := runDiscoverCrux(testDeps(), context.Background(), http.DefaultClient, dns, geoIP, discoverCruxOptions{
		Sources: []discoverFeedSpec{
			{Name: "crux_global", Target: p("crux.csv.gz")},
			{Name: "tranco", Target: p("tranco.csv.zip")},
		},
		GeoIPPath:        geoipPath,
		MaxInputRows:     1000,
		Concurrency:      2,
		Timeout:          2 * time.Second,
		BudgetSeconds:    10,
		TopN:             50,
		OutJSONL:         outJSONL,
		ReportMD:         reportMD,
		OutRegionalSeeds: regionalPath,
		MaxRegionalSeeds: 4,
	})
	if err != nil {
		t.Fatalf("runDiscoverCrux failed: %v", err)
	}
	if summary.RegionalSeedsExported != 4 {
		t.Fatalf("RegionalSeedsExported = %d, want 4", summary.RegionalSeedsExported)
	}

	raw, err := os.ReadFile(regionalPath)
	if err != nil {
		t.Fatalf("read regional seeds failed: %v", err)
	}
	if bytes.Contains(raw, []byte("\r")) {
		t.Fatalf("regional seeds file must use LF line endings only, got CR bytes")
	}
	gotLines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	wantLines := []string{
		"wildberries.ru", // rank 50 (deduped from www.wildberries.ru + wildberries.ru)
		"ozon.ru",        // rank 100 (best rank across crux/tranco, deduped from www.ozon.ru)
		"alpha.kz",       // rank 200, alpha.kz < zeta.by
		"zeta.by",        // rank 200
	}
	if !reflect.DeepEqual(gotLines, wantLines) {
		t.Fatalf("regional seeds = %v, want %v", gotLines, wantLines)
	}

	repBytes, err := os.ReadFile(reportMD)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(repBytes), "Regional (18 TLD) top seeds exported: **4**") {
		t.Errorf("report missing regional seeds count:\n%s", string(repBytes))
	}
}
