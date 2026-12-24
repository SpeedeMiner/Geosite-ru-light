package discovery

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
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

func makeSelfSignedCert(t *testing.T, dnsNames []string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-san"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

type mockSanDNS struct {
	mu      sync.Mutex
	records map[string][]netip.Addr
}

func (m *mockSanDNS) LookupIPs(_ context.Context, host string) ([]netip.Addr, error) {
	m.mu.Lock()
	ips, ok := m.records[host]
	m.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("nxdomain: %s", host)
	}
	return append([]netip.Addr(nil), ips...), nil
}

func TestDiscoverSanLocalTLSServerAndImportCompatibility(t *testing.T) {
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

	// Build in-memory self-signed certificates keyed by SNI ServerName.
	goodCert := makeSelfSignedCert(t, []string{
		"seed-good.com",      // self -> skipped
		"*.sibling-wild.net", // wildcard -> stripped, from_wildcard=true
		"partner-ru.org",     // direct -> from_wildcard=false
		"covered.org",        // already in geosite RU -> filtered
		"blocked.org",        // already in geosite BLOCK -> filtered
		"regional.ru",        // 18 regional zones -> filtered
		"bogon-only.net",     // resolves only to bogons -> dropped in DNS phase
	})

	sharedSANs := make([]string, 0, 55)
	sharedSANs = append(sharedSANs, "seed-shared.com")
	for i := 1; i <= 54; i++ {
		sharedSANs = append(sharedSANs, fmt.Sprintf("tenant-%d.example-cdn.net", i))
	}
	sharedCert := makeSelfSignedCert(t, sharedSANs)

	foreignCert := makeSelfSignedCert(t, []string{
		"seed-foreign.com",
		"nonru-peer.com",
	})

	certsBySNI := map[string]*tls.Certificate{
		"seed-good.com":    &goodCert,
		"seed-shared.com":  &sharedCert,
		"seed-foreign.com": &foreignCert,
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if c, ok := certsBySNI[hello.ServerName]; ok {
				return c, nil
			}
			return nil, fmt.Errorf("unknown SNI %q", hello.ServerName)
		},
	}
	srv.StartTLS()
	defer srv.Close()

	// Seed file in local/ru.txt format (with comments, prefixes, subdomains).
	seedsPath := p("seeds.txt")
	seedsContent := strings.Join([]string{
		"# comment line",
		"domain:www.seed-good.com",
		"DOMAIN-SUFFIX,seed-shared.com",
		"seed-foreign.com",
		"full:api.seed-good.com", // collapses to seed-good.com
	}, "\n") + "\n"
	if err := os.WriteFile(seedsPath, []byte(seedsContent), 0600); err != nil {
		t.Fatal(err)
	}

	fetcher := &netSanTLSFetcher{
		dialTimeout: 2 * time.Second,
		dialHostPort: func(_ string) string {
			return srv.Listener.Addr().String()
		},
	}
	dns := &mockSanDNS{
		records: map[string][]netip.Addr{
			"partner-ru.org":   {netip.MustParseAddr("5.255.255.10")},                               // 1.00 RU
			"sibling-wild.net": {netip.MustParseAddr("77.88.55.1"), netip.MustParseAddr("8.8.8.8")}, // 0.50 RU
			"nonru-peer.com":   {netip.MustParseAddr("8.8.4.4")},                                    // 0.00 RU
			"bogon-only.net":   {netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("10.0.0.1")}, // bogons only
		},
	}

	outJSONL := p("03_san.jsonl")
	reportMD := p("03_san.md")
	summary, err := runDiscoverSan(testDeps(), context.Background(), fetcher, dns, geoIP, discoverSanOptions{
		SeedsPath:      seedsPath,
		GeoIPPath:      geoipPath,
		CurrentGeosite: geositePath,
		MaxSANPerCert:  50,
		MaxSeeds:       100,
		SeedOffset:     0,
		Concurrency:    4,
		Timeout:        2 * time.Second,
		BudgetSeconds:  30,
		TopN:           50,
		OutJSONL:       outJSONL,
		ReportMD:       reportMD,
	})
	if err != nil {
		t.Fatalf("runDiscoverSan failed: %v", err)
	}

	if summary.TotalUniqueSeeds != 3 || summary.SelectedSeeds != 3 {
		t.Fatalf("seeds total=%d selected=%d, want 3/3", summary.TotalUniqueSeeds, summary.SelectedSeeds)
	}
	if summary.SkippedSharedCert != 1 {
		t.Fatalf("SkippedSharedCert = %d, want 1", summary.SkippedSharedCert)
	}
	if summary.Filtered18TLD != 1 {
		t.Fatalf("Filtered18TLD = %d, want 1", summary.Filtered18TLD)
	}
	if summary.FilteredCovered != 2 {
		t.Fatalf("FilteredCovered = %d, want 2 (covered.org + blocked.org)", summary.FilteredCovered)
	}
	if summary.DNSNoPublicIP != 1 {
		t.Fatalf("DNSNoPublicIP = %d, want 1 (bogon-only.net)", summary.DNSNoPublicIP)
	}
	if summary.FilteredZeroRUIP != 1 {
		t.Fatalf("FilteredZeroRUIP = %d, want 1 (nonru-peer.com)", summary.FilteredZeroRUIP)
	}
	if summary.FinalSelected != 2 {
		t.Fatalf("FinalSelected = %d, want 2", summary.FinalSelected)
	}

	// Read and verify JSONL records strictly match importedCandidate schema.
	rawJSONL, err := os.ReadFile(outJSONL)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawJSONL)), "\n")
	if len(lines) != 2 {
		t.Fatalf("JSONL lines = %d, want 2:\n%s", len(lines), string(rawJSONL))
	}

	var recs []importedCandidate
	for _, line := range lines {
		var rec importedCandidate
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid JSONL line %q: %v", line, err)
		}
		if rec.Source != "discover-san" {
			t.Errorf("rec.Source = %q, want discover-san", rec.Source)
		}
		recs = append(recs, rec)
	}

	// Expected ranking by RUIPRatio DESC: partner-ru.org (1.00), sibling-wild.net (0.50).
	// nonru-peer.com (0.00) is filtered out because geoIP is provided.
	if recs[0].Domain != "partner-ru.org" ||
		!strings.Contains(recs[0].Evidence, "parent=seed-good.com") ||
		!strings.Contains(recs[0].Evidence, "cert_san_count=7") ||
		!strings.Contains(recs[0].Evidence, "ru_ip_ratio=1.00") ||
		!strings.Contains(recs[0].Evidence, "from_wildcard=false") {
		t.Errorf("unexpected first record: %+v", recs[0])
	}
	if recs[1].Domain != "sibling-wild.net" ||
		!strings.Contains(recs[1].Evidence, "parent=seed-good.com") ||
		!strings.Contains(recs[1].Evidence, "ru_ip_ratio=0.50") ||
		!strings.Contains(recs[1].Evidence, "from_wildcard=true") {
		t.Errorf("unexpected second record: %+v", recs[1])
	}

	// Verify markdown report mentions skipped_shared_cert and candidates.
	rawReport, err := os.ReadFile(reportMD)
	if err != nil {
		t.Fatal(err)
	}
	reportStr := string(rawReport)
	for _, want := range []string{"skipped_shared_cert", "partner-ru.org", "sibling-wild.net"} {
		if !strings.Contains(reportStr, want) {
			t.Errorf("report missing %q", want)
		}
	}
	if strings.Contains(reportStr, "nonru-peer.com") {
		t.Errorf("report should not include filtered zero-RU-IP domain nonru-peer.com")
	}

	// End-to-end compatibility with `import-candidates`.
	reviewsPath := p("reviews.tsv")
	if err := os.WriteFile(reviewsPath, []byte("# domain\tdecision\trationale\n"), 0600); err != nil {
		t.Fatal(err)
	}
	queuePath := p("queue.tsv")
	if err := candidateIntakeCommand("import-candidates", []string{
		"--input", outJSONL,
		"--queue", queuePath,
		"--dat", geositePath,
		"--reviews", reviewsPath,
	}); err != nil {
		t.Fatalf("import-candidates failed on discover-san JSONL: %v", err)
	}

	rows, err := readDiscoveryTSV(queuePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("imported queue rows = %d, want 2", len(rows))
	}
}

func TestDiscoverSanSeedRotationAndDeduplication(t *testing.T) {
	dir := t.TempDir()
	seedsPath := filepath.Join(dir, "seeds.txt")
	content := strings.Join([]string{
		"# header",
		"domain:sub.alpha.com",
		"domain:www.alpha.com",
		"DOMAIN-SUFFIX,beta.net @ru",
		"gamma.org",
		"delta.io",
		"epsilon.dev",
	}, "\n")
	if err := os.WriteFile(seedsPath, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	all, err := loadSanSeeds(seedsPath)
	if err != nil {
		t.Fatal(err)
	}
	wantAll := []string{"alpha.com", "beta.net", "delta.io", "epsilon.dev", "gamma.org"}
	if !reflect.DeepEqual(all, wantAll) {
		t.Fatalf("loadSanSeeds = %v, want %v", all, wantAll)
	}

	// Explicit offset with wrap-around.
	got, off := selectSanSeeds(all, 2, 4, time.Now())
	if off != 4 || !reflect.DeepEqual(got, []string{"gamma.org", "alpha.com"}) {
		t.Fatalf("selectSanSeeds(offset=4) = (%v, %d), want ([gamma.org alpha.com], 4)", got, off)
	}

	// Automatic weekly rotation produces different slices across consecutive ISO weeks.
	w1 := time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC)  // ISO week 2
	w2 := time.Date(2026, 1, 12, 12, 0, 0, 0, time.UTC) // ISO week 3
	s1, off1 := selectSanSeeds(all, 2, -1, w1)
	s2, off2 := selectSanSeeds(all, 2, -1, w2)
	if off1 == off2 || reflect.DeepEqual(s1, s2) {
		t.Fatalf("expected different weekly slices: week1=(%v,%d) week2=(%v,%d)", s1, off1, s2, off2)
	}
}

func TestDiscoverSanWithoutGeoIPAndBoundaryMaxSAN(t *testing.T) {
	dir := t.TempDir()
	p := func(name string) string { return filepath.Join(dir, name) }

	// Boundary test: maxSANPerCert = 2.
	// exact.com has 2 SANs (allowed), over.com has 3 SANs (skipped).
	exactCert := makeSelfSignedCert(t, []string{"exact.com", "peer-ok.org"})
	overCert := makeSelfSignedCert(t, []string{"over.com", "peer-skip1.org", "peer-skip2.org"})

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			switch hello.ServerName {
			case "exact.com":
				return &exactCert, nil
			case "over.com":
				return &overCert, nil
			default:
				return nil, fmt.Errorf("unexpected SNI %q", hello.ServerName)
			}
		},
	}
	srv.StartTLS()
	defer srv.Close()

	seedsPath := p("seeds.txt")
	if err := os.WriteFile(seedsPath, []byte("exact.com\nover.com\n"), 0600); err != nil {
		t.Fatal(err)
	}

	fetcher := &netSanTLSFetcher{
		dialTimeout:  2 * time.Second,
		dialHostPort: func(_ string) string { return srv.Listener.Addr().String() },
	}
	dns := &mockSanDNS{
		records: map[string][]netip.Addr{
			"peer-ok.org": {netip.MustParseAddr("1.1.1.1")},
		},
	}

	outJSONL := p("san.jsonl")
	summary, err := runDiscoverSan(testDeps(), context.Background(), fetcher, dns, nil, discoverSanOptions{
		SeedsPath:     seedsPath,
		MaxSANPerCert: 2,
		MaxSeeds:      10,
		SeedOffset:    0,
		Concurrency:   2,
		Timeout:       2 * time.Second,
		BudgetSeconds: 10,
		TopN:          10,
		OutJSONL:      outJSONL,
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.SkippedSharedCert != 1 {
		t.Fatalf("SkippedSharedCert = %d, want 1", summary.SkippedSharedCert)
	}
	if summary.FinalSelected != 1 {
		t.Fatalf("FinalSelected = %d, want 1", summary.FinalSelected)
	}

	raw, err := os.ReadFile(outJSONL)
	if err != nil {
		t.Fatal(err)
	}
	var rec importedCandidate
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(raw))), &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Domain != "peer-ok.org" || !strings.Contains(rec.Evidence, "ru_ip_ratio=n/a") {
		t.Fatalf("unexpected record without geoip: %+v", rec)
	}
}

func TestDiscoverSanSkipsWWWMirrorAndPrioritizesCrossDomain(t *testing.T) {
	dir := t.TempDir()
	p := func(name string) string { return filepath.Join(dir, name) }

	geoipPath := p("geoip_RU.dat")
	makeTestGeoIPDAT(t, geoipPath)
	geoIP, err := loadGeoIPDAT(geoipPath, "RU")
	if err != nil {
		t.Fatal(err)
	}

	// alpha.com cert has:
	// - www.alpha.com (trivial www mirror -> skipped, counted in skipped_www_mirror)
	// - api.alpha.com (non-www subdomain, RU IP 1.00)
	// - lk.alpha.com (non-www subdomain, RU IP 1.00)
	// - cross-low.org (cross-domain, RU IP 0.50 -> still ranked above subdomains with 1.00!)
	// - cross-high.org (cross-domain, RU IP 1.00 -> ranked first)
	alphaCert := makeSelfSignedCert(t, []string{
		"alpha.com",
		"www.alpha.com",
		"api.alpha.com",
		"lk.alpha.com",
		"cross-low.org",
		"cross-high.org",
	})

	// beta.com cert has a smaller SAN count (3) and a cross-domain with RU IP 1.00
	// to verify cert_san_count ASC tie-breaking within cross-domain group.
	betaCert := makeSelfSignedCert(t, []string{
		"beta.com",
		"www.beta.com",
		"cross-tight.org",
	})

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			switch hello.ServerName {
			case "alpha.com":
				return &alphaCert, nil
			case "beta.com":
				return &betaCert, nil
			default:
				return nil, fmt.Errorf("unexpected SNI %q", hello.ServerName)
			}
		},
	}
	srv.StartTLS()
	defer srv.Close()

	seedsPath := p("seeds.txt")
	if err := os.WriteFile(seedsPath, []byte("alpha.com\nbeta.com\n"), 0600); err != nil {
		t.Fatal(err)
	}

	fetcher := &netSanTLSFetcher{
		dialTimeout:  2 * time.Second,
		dialHostPort: func(_ string) string { return srv.Listener.Addr().String() },
	}
	dns := &mockSanDNS{
		records: map[string][]netip.Addr{
			"www.alpha.com":   {netip.MustParseAddr("5.255.255.1")},
			"www.beta.com":    {netip.MustParseAddr("5.255.255.2")},
			"api.alpha.com":   {netip.MustParseAddr("5.255.255.3")},                                 // subdomain, RU 1.00
			"lk.alpha.com":    {netip.MustParseAddr("5.255.255.4")},                                 // subdomain, RU 1.00
			"cross-high.org":  {netip.MustParseAddr("5.255.255.5")},                                 // cross-domain, RU 1.00, san_count=6
			"cross-tight.org": {netip.MustParseAddr("5.255.255.6")},                                 // cross-domain, RU 1.00, san_count=3
			"cross-low.org":   {netip.MustParseAddr("5.255.255.7"), netip.MustParseAddr("8.8.8.8")}, // cross-domain, RU 0.50, san_count=6
		},
	}

	outJSONL := p("san_priority.jsonl")
	reportMD := p("san_priority.md")
	summary, err := runDiscoverSan(testDeps(), context.Background(), fetcher, dns, geoIP, discoverSanOptions{
		SeedsPath:     seedsPath,
		GeoIPPath:     geoipPath,
		MaxSANPerCert: 50,
		MaxSeeds:      10,
		SeedOffset:    0,
		Concurrency:   2,
		Timeout:       2 * time.Second,
		BudgetSeconds: 10,
		TopN:          4, // should keep all 3 cross-domain + first subdomain (api.alpha.com), cutting lk.alpha.com
		OutJSONL:      outJSONL,
		ReportMD:      reportMD,
	})
	if err != nil {
		t.Fatalf("runDiscoverSan failed: %v", err)
	}

	if summary.SkippedWWWMirror != 2 {
		t.Fatalf("SkippedWWWMirror = %d, want 2", summary.SkippedWWWMirror)
	}
	if summary.FinalSelected != 4 {
		t.Fatalf("FinalSelected = %d, want 4", summary.FinalSelected)
	}

	rawJSONL, err := os.ReadFile(outJSONL)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawJSONL)), "\n")
	var gotDomains []string
	for _, line := range lines {
		var rec importedCandidate
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		gotDomains = append(gotDomains, rec.Domain)
	}
	wantDomains := []string{
		"cross-tight.org", // cross-domain, ratio=1.00, san_count=3
		"cross-high.org",  // cross-domain, ratio=1.00, san_count=6
		"cross-low.org",   // cross-domain, ratio=0.50, san_count=6
		"api.alpha.com",   // non-www subdomain, ratio=1.00, san_count=6, domain ASC
	}
	if !reflect.DeepEqual(gotDomains, wantDomains) {
		t.Fatalf("ordered domains = %v, want %v", gotDomains, wantDomains)
	}

	reportBytes, err := os.ReadFile(reportMD)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(reportBytes), "skipped_www_mirror") || !strings.Contains(string(reportBytes), "**2**") {
		t.Errorf("report missing skipped_www_mirror count:\n%s", string(reportBytes))
	}
}

func TestDiscoverSanFiltersZeroRUIPAndServicePrefixes(t *testing.T) {
	dir := t.TempDir()
	p := func(name string) string { return filepath.Join(dir, name) }

	geoipPath := p("geoip_RU.dat")
	makeTestGeoIPDAT(t, geoipPath)
	geoIP, err := loadGeoIPDAT(geoipPath, "RU")
	if err != nil {
		t.Fatal(err)
	}

	cert := makeSelfSignedCert(t, []string{
		"hosting-seed.com",
		"cpanel.hosting-seed.com",
		"webdisk.hosting-seed.com",
		"webmail.hosting-seed.com",
		"cpcalendars.hosting-seed.com",
		"cpcontacts.hosting-seed.com",
		"autoconfig.hosting-seed.com",
		"autodiscover.hosting-seed.com",
		"whm.hosting-seed.com",
		"mycpanel.hosting-seed.com", // not a first-level cpanel. prefix -> allowed
		"foreign-shared.org",        // ru_ip_ratio == 0 -> dropped when geoIP is set
		"ru-partial.org",            // ru_ip_ratio == 0.50 -> kept
		"ru-full.org",               // ru_ip_ratio == 1.00 -> kept
	})

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName == "hosting-seed.com" {
				return &cert, nil
			}
			return nil, fmt.Errorf("unexpected SNI %q", hello.ServerName)
		},
	}
	srv.StartTLS()
	defer srv.Close()

	seedsPath := p("seeds.txt")
	if err := os.WriteFile(seedsPath, []byte("hosting-seed.com\n"), 0600); err != nil {
		t.Fatal(err)
	}

	fetcher := &netSanTLSFetcher{
		dialTimeout:  2 * time.Second,
		dialHostPort: func(_ string) string { return srv.Listener.Addr().String() },
	}
	dns := &mockSanDNS{
		records: map[string][]netip.Addr{
			"cpanel.hosting-seed.com":       {netip.MustParseAddr("5.255.255.1")},
			"webdisk.hosting-seed.com":      {netip.MustParseAddr("5.255.255.1")},
			"webmail.hosting-seed.com":      {netip.MustParseAddr("5.255.255.1")},
			"cpcalendars.hosting-seed.com":  {netip.MustParseAddr("5.255.255.1")},
			"cpcontacts.hosting-seed.com":   {netip.MustParseAddr("5.255.255.1")},
			"autoconfig.hosting-seed.com":   {netip.MustParseAddr("5.255.255.1")},
			"autodiscover.hosting-seed.com": {netip.MustParseAddr("5.255.255.1")},
			"whm.hosting-seed.com":          {netip.MustParseAddr("5.255.255.1")},
			"mycpanel.hosting-seed.com":     {netip.MustParseAddr("5.255.255.2")},
			"foreign-shared.org":            {netip.MustParseAddr("8.8.8.8")},
			"ru-partial.org":                {netip.MustParseAddr("5.255.255.3"), netip.MustParseAddr("8.8.4.4")},
			"ru-full.org":                   {netip.MustParseAddr("77.88.55.1")},
		},
	}

	outJSONL := p("san_filters.jsonl")
	reportMD := p("san_filters.md")
	summary, err := runDiscoverSan(testDeps(), context.Background(), fetcher, dns, geoIP, discoverSanOptions{
		SeedsPath:     seedsPath,
		GeoIPPath:     geoipPath,
		MaxSANPerCert: 50,
		MaxSeeds:      10,
		SeedOffset:    0,
		Concurrency:   2,
		Timeout:       2 * time.Second,
		BudgetSeconds: 10,
		TopN:          50,
		OutJSONL:      outJSONL,
		ReportMD:      reportMD,
	})
	if err != nil {
		t.Fatalf("runDiscoverSan failed: %v", err)
	}

	if summary.FilteredServicePrefix != 8 {
		t.Fatalf("FilteredServicePrefix = %d, want 8", summary.FilteredServicePrefix)
	}
	if summary.UniquePreDNS != 4 {
		t.Fatalf("UniquePreDNS = %d, want 4", summary.UniquePreDNS)
	}
	if summary.FilteredZeroRUIP != 1 {
		t.Fatalf("FilteredZeroRUIP = %d, want 1", summary.FilteredZeroRUIP)
	}
	if summary.FinalSelected != 3 {
		t.Fatalf("FinalSelected = %d, want 3", summary.FinalSelected)
	}

	rawJSONL, err := os.ReadFile(outJSONL)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawJSONL)), "\n")
	var gotDomains []string
	for _, line := range lines {
		var rec importedCandidate
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		gotDomains = append(gotDomains, rec.Domain)
	}
	wantDomains := []string{"ru-full.org", "ru-partial.org", "mycpanel.hosting-seed.com"}
	if !reflect.DeepEqual(gotDomains, wantDomains) {
		t.Fatalf("selected domains = %v, want %v", gotDomains, wantDomains)
	}
}

func TestDiscoverSanMultipleSeedsFilesAndDeduplication(t *testing.T) {
	dir := t.TempDir()
	p := func(name string) string { return filepath.Join(dir, name) }

	seeds1 := p("local_ru.txt")
	if err := os.WriteFile(seeds1, []byte(strings.Join([]string{
		"# local seeds",
		"domain:www.alpha.ru",
		"beta.by",
	}, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	seeds2 := p("ru_top_seeds.txt")
	if err := os.WriteFile(seeds2, []byte(strings.Join([]string{
		"alpha.ru",
		"sub.beta.by",
		"gamma.kz",
		"delta.su",
	}, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	loaded, err := loadSanSeedsFiles([]string{seeds1, seeds2})
	if err != nil {
		t.Fatalf("loadSanSeedsFiles failed: %v", err)
	}
	wantSeeds := []string{"alpha.ru", "beta.by", "delta.su", "gamma.kz"}
	if !reflect.DeepEqual(loaded, wantSeeds) {
		t.Fatalf("loadSanSeedsFiles = %v, want %v", loaded, wantSeeds)
	}

	alphaCert := makeSelfSignedCert(t, []string{"alpha.ru", "peer-alpha.org"})
	betaCert := makeSelfSignedCert(t, []string{"beta.by", "peer-beta.org"})

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			switch hello.ServerName {
			case "alpha.ru":
				return &alphaCert, nil
			case "beta.by":
				return &betaCert, nil
			default:
				return nil, fmt.Errorf("unexpected SNI %q", hello.ServerName)
			}
		},
	}
	srv.StartTLS()
	defer srv.Close()

	fetcher := &netSanTLSFetcher{
		dialTimeout:  2 * time.Second,
		dialHostPort: func(_ string) string { return srv.Listener.Addr().String() },
	}
	dns := &mockSanDNS{
		records: map[string][]netip.Addr{
			"peer-alpha.org": {netip.MustParseAddr("5.255.255.1")},
			"peer-beta.org":  {netip.MustParseAddr("5.255.255.2")},
		},
	}

	outJSONL := p("san_multi.jsonl")
	reportMD := p("san_multi.md")
	summary, err := runDiscoverSan(testDeps(), context.Background(), fetcher, dns, nil, discoverSanOptions{
		SeedsPaths:    []string{seeds1, seeds2},
		MaxSANPerCert: 50,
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
		t.Fatalf("runDiscoverSan failed: %v", err)
	}
	if summary.TotalUniqueSeeds != 4 || summary.SelectedSeeds != 2 {
		t.Fatalf("TotalUniqueSeeds=%d SelectedSeeds=%d, want 4/2", summary.TotalUniqueSeeds, summary.SelectedSeeds)
	}
	if summary.FinalSelected != 2 {
		t.Fatalf("FinalSelected = %d, want 2", summary.FinalSelected)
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
		"Unique base seeds loaded from all files: **4** (selected: **2**, offset: **0**)",
	} {
		if !strings.Contains(rep, want) {
			t.Errorf("report missing %q:\n%s", want, rep)
		}
	}
}

func TestDiscoverSanRotationAcross52WeekYear(t *testing.T) {
	seeds := []string{"a.example", "b.example", "c.example", "d.example", "e.example", "f.example", "g.example"}
	_, a := selectSanSeeds(seeds, 2, -1, time.Date(2027, 12, 27, 12, 0, 0, 0, time.UTC))
	_, b := selectSanSeeds(seeds, 2, -1, time.Date(2028, 1, 3, 12, 0, 0, 0, time.UTC))
	if b != (a+2)%len(seeds) {
		t.Fatalf("rotation offsets %d -> %d", a, b)
	}
}
