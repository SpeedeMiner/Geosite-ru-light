package discovery

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type ipLeakRewriteTransport struct {
	target *url.URL
	base   http.RoundTripper
}

func (t *ipLeakRewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	cloned := req.Clone(req.Context())
	cloned.Header.Set("X-Orig-Host", req.URL.Hostname())
	cloned.URL.Scheme = t.target.Scheme
	cloned.URL.Host = t.target.Host
	cloned.Host = t.target.Host
	return t.base.RoundTrip(cloned)
}

func TestDiscoverIpLeaksEndToEndAndImportCandidates(t *testing.T) {
	dir := t.TempDir()

	// Build an in-memory APK with classes.dex, lib/arm64-v8a/libtest.so, assets/config.json, and nested split.apk.
	nestedSplit := buildTestAPKBytes(t, map[string][]byte{
		"classes.dex": []byte("https://ipinfo.io/json\x00"),
	})
	mainAPK := buildTestAPKBytes(t, map[string][]byte{
		"classes.dex": []byte(
			"dex\x00" +
				"https://api.ipify.org/?format=text\x00" +
				"https://api.juicyscore.com/v1/score\x00" +
				"stun:stun.webrtc.org:3478\x00" +
				"https://ip.bank-internal.ru/check\x00" + // 18 regional TLD -> filtered
				"https://ip.covered-existing.com/check\x00" + // already covered -> filtered
				"https://ip.habr.com/check\x00" + // excluded -> filtered
				"https://ip.example.com/check\x00" + // artifact domain -> filtered
				"https://ip.MainActivity.java/check\x00" + // artifact extension -> filtered
				"https://ip.nxdomain-test.org/check\x00" + // no public DNS -> filtered
				"TRANSPORT_VPN\x00tun0\x00",
		),
		"lib/arm64-v8a/libtest.so": []byte(
			"ELF\x00https://api.ipify.org/?format=text\x00" +
				"turns:turn.webrtc.org:443\x00" +
				"https://edge.myservice.org/cdn-cgi/trace\x00",
		),
		"assets/config.json": []byte(`{"url":"https://api.juicyscore.com/v2/init"}`),
		"split_config.apk":   nestedSplit,
	})

	apkDir := filepath.Join(dir, "apks")
	if err := os.MkdirAll(apkDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(apkDir, "ru.test.bank.apk"), mainAPK, 0644); err != nil {
		t.Fatal(err)
	}

	datPath := filepath.Join(dir, "geosite_RU.dat")
	writeMinimalGeositeDAT(t, datPath, []string{"covered-existing.com"})

	// Mock HTTP server for external IP detection and active IP-echo / GeoIP JSON probes.
	const mockExternalIP = "93.184.216.34"
	echoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origHost := r.Header.Get("X-Orig-Host")
		switch origHost {
		case "my-external-ip.test":
			_, _ = w.Write([]byte(mockExternalIP + "\n"))
		case "api.ipify.org":
			_, _ = w.Write([]byte(mockExternalIP))
		case "ipinfo.io":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ip":"203.0.113.5","country":"RU","asn":"AS12345"}`))
		case "edge.myservice.org":
			_, _ = w.Write([]byte("fl=123\nip=" + mockExternalIP + "\nloc=RU\n"))
		default:
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		}
	}))
	defer echoSrv.Close()

	srvURL, err := url.Parse(echoSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	probeClient := &http.Client{
		Timeout: 4 * time.Second,
		Transport: &ipLeakRewriteTransport{
			target: srvURL,
			base:   &http.Transport{DisableKeepAlives: true},
		},
	}

	resolver := &apkMockDNSResolver{
		results: map[string]depsDNSResult{
			"api.ipify.org":      {IPs: []netip.Addr{netip.MustParseAddr("104.26.13.205")}},
			"edge.myservice.org": {IPs: []netip.Addr{netip.MustParseAddr("104.21.10.20")}},
			"ipinfo.io":          {IPs: []netip.Addr{netip.MustParseAddr("34.117.59.81")}},
			"api.juicyscore.com": {IPs: []netip.Addr{netip.MustParseAddr("185.100.100.10")}},
			"stun.webrtc.org":    {IPs: []netip.Addr{netip.MustParseAddr("142.250.21.127")}},
			"turn.webrtc.org":    {IPs: []netip.Addr{netip.MustParseAddr("142.250.21.128")}},
			// Private IP only -> must be dropped.
			"ip.nxdomain-test.org": {IPs: []netip.Addr{netip.MustParseAddr("10.0.0.1")}},
		},
	}

	outJSONL := filepath.Join(dir, "ip_leaks.jsonl")
	reportMD := filepath.Join(dir, "ip_leaks.md")

	opts := discoverIpLeaksOptions{
		ApkDir:         apkDir,
		CurrentGeosite: datPath,
		MaxApps:        10,
		MaxApkMB:       100,
		TopN:           50,
		VerifyIPEcho:   true,
		Concurrency:    4,
		DNSTimeout:     2 * time.Second,
		BudgetSeconds:  30,
		OutJSONL:       outJSONL,
		ReportMD:       reportMD,
		ExternalIPURLs: []string{"http://my-external-ip.test/ip"},
		ProbeClient:    probeClient,
	}

	summary, err := runDiscoverIpLeaks(testDeps(), context.Background(), nil, resolver, opts)
	if err != nil {
		t.Fatalf("runDiscoverIpLeaks: %v", err)
	}

	if summary.LocalAPKsParsed != 1 {
		t.Fatalf("LocalAPKsParsed = %d, want 1", summary.LocalAPKsParsed)
	}
	if summary.ExternalIP != mockExternalIP {
		t.Fatalf("ExternalIP = %q, want %q", summary.ExternalIP, mockExternalIP)
	}
	if summary.ConfirmedIPEchoCount != 2 {
		t.Fatalf("ConfirmedIPEchoCount = %d, want 2 (api.ipify.org, edge.myservice.org); candidates=%+v", summary.ConfirmedIPEchoCount, summary.Candidates)
	}
	if summary.ConfirmedGeoJSONCount != 1 {
		t.Fatalf("ConfirmedGeoJSONCount = %d, want 1 (ipinfo.io)", summary.ConfirmedGeoJSONCount)
	}
	if len(summary.VPNMarkerApps) != 1 || summary.VPNMarkerApps[0].Package != "ru.test.bank" {
		t.Fatalf("VPNMarkerApps = %+v, want [ru.test.bank]", summary.VPNMarkerApps)
	}

	// Verify expected sorting:
	// 1-2: confirmed_ip_echo=true (api.ipify.org, edge.myservice.org)
	// 3:   confirmed_geo_json=true (ipinfo.io)
	// 4-6: remaining (api.juicyscore.com, stun.webrtc.org, turn.webrtc.org)
	wantOrder := []string{
		"api.ipify.org",
		"edge.myservice.org",
		"ipinfo.io",
		"api.juicyscore.com",
		"stun.webrtc.org",
		"turn.webrtc.org",
	}
	if len(summary.Candidates) != len(wantOrder) {
		t.Fatalf("got %d candidates (%+v), want %d", len(summary.Candidates), summary.Candidates, len(wantOrder))
	}
	for i, wantDomain := range wantOrder {
		if summary.Candidates[i].Domain != wantDomain {
			t.Fatalf("candidate[%d].Domain = %q, want %q", i, summary.Candidates[i].Domain, wantDomain)
		}
	}

	// Verify JSONL schema & compatibility with import-candidates.
	f, err := os.Open(outJSONL)
	if err != nil {
		t.Fatal(err)
	}
	var records []importedCandidate
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var rec importedCandidate
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatalf("invalid jsonl line: %v", err)
		}
		records = append(records, rec)
	}
	f.Close()
	if len(records) != len(wantOrder) {
		t.Fatalf("jsonl records = %d, want %d", len(records), len(wantOrder))
	}
	if records[0].Source != "discover-ip-leaks" || records[0].AppID != "ru.test.bank" {
		t.Fatalf("unexpected record[0]: %+v", records[0])
	}
	if !strings.Contains(records[0].Evidence, "confirmed_ip_echo=true") {
		t.Fatalf("expected confirmed_ip_echo=true in evidence, got %q", records[0].Evidence)
	}

	// Verify Markdown report includes VPN markers section and candidates.
	mdBytes, err := os.ReadFile(reportMD)
	if err != nil {
		t.Fatal(err)
	}
	md := string(mdBytes)
	for _, needle := range []string{"api.ipify.org", "stun.webrtc.org", "api.juicyscore.com", "TRANSPORT_VPN", "tun0", "ru.test.bank"} {
		if !strings.Contains(md, needle) {
			t.Errorf("report missing %q", needle)
		}
	}

	// Verify import-candidates accepts our JSONL cleanly.
	queuePath := filepath.Join(dir, "queue.tsv")
	reviewsPath := filepath.Join(dir, "reviews.tsv")
	if err := os.WriteFile(reviewsPath, []byte("# empty\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := candidateIntakeCommand("import-candidates", []string{
		"-input", outJSONL,
		"-queue", queuePath,
		"-dat", datPath,
		"-reviews", reviewsPath,
	}); err != nil {
		t.Fatalf("import-candidates failed: %v", err)
	}
	qRows, err := readDiscoveryTSV(queuePath)
	if err != nil {
		t.Fatalf("readDiscoveryTSV: %v", err)
	}
	if len(qRows) != len(wantOrder) {
		t.Fatalf("imported %d rows, want %d", len(qRows), len(wantOrder))
	}
}

func TestDiscoverIpLeaksRuStoreFlowAndState(t *testing.T) {
	dir := t.TempDir()

	apkBytes := buildTestAPKBytes(t, map[string][]byte{
		"classes.dex": []byte("https://checkip.amazonaws.com\x00stun:stun.test-voip.org:3478\x00"),
	})

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/applicationData/overallInfo/ru.test.app":
			_, _ = w.Write([]byte(`{"code":"OK","body":{"appId":42,"versionCode":100,"packageName":"ru.test.app"}}`))
		case "/applicationData/v2/download-link":
			_, _ = w.Write([]byte(`{"code":"OK","body":{"downloadUrls":[{"url":"` + srv.URL + `/dl/app.apk","size":1024}]}}`))
		case "/dl/app.apk":
			_, _ = w.Write(apkBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	pkgFile := filepath.Join(dir, "pkgs.txt")
	if err := os.WriteFile(pkgFile, []byte("ru.test.app\n"), 0644); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dir, "state.json")
	outJSONL := filepath.Join(dir, "out.jsonl")

	rsClient := newRustoreClient(srv.URL, discoverApkDefaultVerCode, 5*time.Second, srv.Client().Transport)
	resolver := &apkMockDNSResolver{
		results: map[string]depsDNSResult{
			"checkip.amazonaws.com": {IPs: []netip.Addr{netip.MustParseAddr("54.231.1.1")}},
			"stun.test-voip.org":    {IPs: []netip.Addr{netip.MustParseAddr("93.184.216.35")}},
		},
	}

	opts := discoverIpLeaksOptions{
		PackagesPath: pkgFile,
		StatePath:    statePath,
		MaxApps:      5,
		MaxApkMB:     100,
		TopN:         50,
		VerifyIPEcho: false,
		Concurrency:  2,
		DNSTimeout:   2 * time.Second,
		OutJSONL:     outJSONL,
	}

	summary, err := runDiscoverIpLeaks(testDeps(), context.Background(), rsClient, resolver, opts)
	if err != nil {
		t.Fatalf("first runDiscoverIpLeaks: %v", err)
	}
	if summary.RustoreAPKsParsed != 1 || summary.FinalSelected != 2 {
		t.Fatalf("first run: parsed=%d selected=%d, want 1 and 2", summary.RustoreAPKsParsed, summary.FinalSelected)
	}

	// Second run with same state file must skip already scanned version.
	summary2, err := runDiscoverIpLeaks(testDeps(), context.Background(), rsClient, resolver, opts)
	if err != nil {
		t.Fatalf("second runDiscoverIpLeaks: %v", err)
	}
	if summary2.SkippedAlreadyScan != 1 || summary2.RustoreAPKsParsed != 0 {
		t.Fatalf("second run: skipped=%d parsed=%d, want 1 and 0", summary2.SkippedAlreadyScan, summary2.RustoreAPKsParsed)
	}
}

func TestDiscoverIpLeaksDNSState(t *testing.T) {
	// The shared state test covers isolated failures, majority failures, and NXDOMAIN.
	testDiscoverDNSState(t, true)
}

func TestDiscoverIpLeaksFiltersGlobalInfrastructure(t *testing.T) {
	for _, host := range []string{"stun.l.google.com", "stun1.l.google.com", "appgallery.huawei.com", "service.hicloud.com"} {
		if !isIpLeakArtifact(host) {
			t.Errorf("%s should be filtered as global infrastructure", host)
		}
	}
	for _, host := range []string{"api.juicyscore.com", "antifraud.example.ru", "ip.bank.ru"} {
		if isIpLeakArtifact(host) {
			t.Errorf("%s should remain eligible for IP-leak discovery", host)
		}
	}

	var got []string
	scanBytesForIpLeaks([]byte("stun:stun.l.google.com:3478 stun:stun1.l.google.com:3478 https://appgallery.huawei.com/api https://api.juicyscore.com/check"), "dex", func(host, _, _, _ string) {
		if !isIpLeakArtifact(host) {
			got = append(got, host)
		}
	}, map[string]bool{})
	if strings.Contains(strings.Join(got, ","), "google.com") || strings.Contains(strings.Join(got, ","), "huawei.com") {
		t.Fatalf("global infrastructure escaped filtering: %v", got)
	}
	if !strings.Contains(strings.Join(got, ","), "api.juicyscore.com") {
		t.Fatalf("real antifraud host was filtered: %v", got)
	}
}

func TestProbeIpLeakURLRejectsRedirectStatusAndOversize(t *testing.T) {
	const address = "8.8.8.8"
	var redirectTargetHits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			w.Header().Set("Location", "/target")
			w.WriteHeader(http.StatusFound)
		case "/target":
			redirectTargetHits.Add(1)
		case "/unavailable":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/oversize":
			w.(http.Flusher).Flush()
			_, _ = w.Write([]byte(strings.Repeat("x", discoverIpLeaksMaxProbeBodyBytes)))
		}
		_, _ = w.Write([]byte(address))
	}))
	defer server.Close()

	for _, path := range []string{"/redirect", "/unavailable", "/oversize", "/echo"} {
		echo, geo := probeIpLeakURL(context.Background(), server.Client(), server.URL+path, address)
		if echo != (path == "/echo") || geo {
			t.Errorf("%s: echo=%t geo=%t", path, echo, geo)
		}
	}
	if redirectTargetHits.Load() != 0 {
		t.Fatal("probe followed a redirect")
	}
}
