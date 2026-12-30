package discovery

import (
	"archive/zip"
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/geosite"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

const (
	discoverIpLeaksDefaultMaxApps      = 80
	discoverIpLeaksDefaultMaxApkMB     = 600
	discoverIpLeaksDefaultBudgetSecs   = 2400
	discoverIpLeaksDefaultTopN         = 200
	discoverIpLeaksDefaultConcurrency  = 24
	discoverIpLeaksMaxProbeBodyBytes   = 64 << 10 // 64 KiB per active HTTP probe
	discoverIpLeaksProbeTimeout        = 4 * time.Second
	discoverIpLeaksMaxSampleURLs       = 3
	discoverIpLeaksMaxAppsInEvidence   = 5
	discoverIpLeaksDefaultExternalIPv4 = "https://api.ipify.org"
)

var (
	ipLeakHTTPURLRe          = regexp.MustCompile(`https?://[A-Za-z0-9._-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?`)
	ipLeakSTUNRe             = regexp.MustCompile(`(?i)(?:stuns?|turns?):(?://)?([A-Za-z0-9._-]+)(?::([0-9]{1,5}))?`)
	ipLeakGlobalInfraDomains = strings.Fields("google.com hicloud.com huawei.com")

	ipLeakEchoHostRe  = regexp.MustCompile(`(?i)(?:^|\.)(?:ipify\.org|ipinfo\.io|ip-api\.com|icanhazip\.com|ifconfig\.me|ifconfig\.co|ifconfig\.io|checkip\.amazonaws\.com|myip\.com|whatismyip\.com|whatismyipaddress\.com|ident\.me|ip\.sb|seeip\.org|ipapi\.co|ipapi\.com|ipwhois\.[a-z]{2,10}|ipgeolocation\.io|ipregistry\.co|ipdata\.co|geoplugin\.net|bigdatacloud\.net|ip-score\.com|2ip\.io|2ip\.me|ip2location\.io|extreme-ip-lookup\.com|abstractapi\.com|ipstack\.com|ipfind\.com|db-ip\.com|maxmind\.com)$`)
	ipLeakEchoSubRe   = regexp.MustCompile(`(?i)^(?:ip|myip|checkip|getip|geo|geoip|whoami|clientip|client-ip|ipcheck|ipinfo)\d*\.`)
	ipLeakEchoPathRe  = regexp.MustCompile(`(?i)(?:/cdn-cgi/trace|/(?:get|my|check|client[-_]?)?ip(?:/|$|\?)|/geoip(?:/|$|\?)|/ipinfo(?:/|$|\?)|/whoami(?:/|$|\?)|/detect[-_]?vpn|/vpn[-_]?check)`)
	ipLeakAntiFraudRe = regexp.MustCompile(`(?i)(?:juicyscore|online-metrix|threatmetrix|facct|group-ib|bizone|bi\.zone|antifraud|anti-fraud|fingerprint|fpjs|smartcaptcha|botdetect|appmetrica|mytracker)`)
	ipLeakVPNMarkerRe = regexp.MustCompile(`TRANSPORT_VPN|tun0|ppp0|http\.proxyHost`)
)

func isIpLeakArtifact(host string) bool {
	if candidateSuffix(host, ipLeakGlobalInfraDomains) {
		return true
	}
	if idx := strings.LastIndexByte(host, '.'); idx >= 0 {
		tld := host[idx+1:]
		if apkArtifactExtensions[tld] {
			return true
		}
	}
	if _, icann := publicsuffix.PublicSuffix(host); !icann {
		return true
	}
	if candidateSuffix(host, apkArtifactDomains) {
		return true
	}
	return false
}

func classifyIpLeakURL(rawURL, host string) (string, bool) {
	if ipLeakEchoHostRe.MatchString(host) || ipLeakEchoSubRe.MatchString(host) {
		return "ip_echo", true
	}
	if ipLeakEchoPathRe.MatchString(rawURL) {
		return "ip_echo_path", true
	}
	if ipLeakAntiFraudRe.MatchString(host) || ipLeakAntiFraudRe.MatchString(rawURL) {
		return "antifraud", true
	}
	return "", false
}

func classifyIpLeakHostOnly(host string) (string, bool) {
	if ipLeakEchoHostRe.MatchString(host) || ipLeakEchoSubRe.MatchString(host) {
		return "ip_echo", true
	}
	if ipLeakAntiFraudRe.MatchString(host) {
		return "antifraud", true
	}
	return "", false
}

type ipLeakExtractedHit struct {
	Host       string
	Category   string
	SourceKind string
	SampleURL  string
}

type ipLeakArchiveResult struct {
	Hits       []ipLeakExtractedHit
	VPNMarkers []string
}

func isIpLeakSoPath(lowerName string) bool {
	return strings.HasPrefix(lowerName, "lib/arm64-v8a/") && strings.HasSuffix(lowerName, ".so")
}

func isIpLeakAssetPath(lowerName string) bool {
	if !strings.HasPrefix(lowerName, "assets/") {
		return false
	}
	switch strings.ToLower(filepath.Ext(lowerName)) {
	case ".json", ".js", ".txt", ".conf", ".xml":
		return true
	default:
		return false
	}
}

func isIpLeakNSCPath(lowerName string) bool {
	return strings.HasPrefix(lowerName, "res/xml/network_security_config")
}

func scanBytesForIpLeaks(data []byte, sourceKind string, addHit func(host, cat, src, sampleURL string), vpnMarkers map[string]bool) {
	if sourceKind == "dex" {
		for _, m := range ipLeakVPNMarkerRe.FindAll(data, -1) {
			vpnMarkers[string(m)] = true
		}
	}
	for _, m := range ipLeakHTTPURLRe.FindAll(data, -1) {
		raw := strings.TrimRight(string(m), `.,;:'")}]>`)
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		host, ok := normalizeFeedHost(u.Hostname())
		if !ok {
			continue
		}
		cat, matched := classifyIpLeakURL(raw, host)
		if !matched {
			continue
		}
		addHit(host, cat, sourceKind, raw)
	}
	for _, m := range ipLeakSTUNRe.FindAllSubmatch(data, -1) {
		if len(m) < 2 {
			continue
		}
		host, ok := normalizeFeedHost(string(m[1]))
		if !ok {
			continue
		}
		addHit(host, "stun_turn", sourceKind, string(m[0]))
	}
	if sourceKind == "nsc" {
		for _, host := range extractHostsFromNetworkSecurityConfig(data) {
			if cat, matched := classifyIpLeakHostOnly(host); matched {
				addHit(host, cat, "nsc", "")
			}
		}
	}
}

func parseAPKForIpLeaks(path string) (ipLeakArchiveResult, error) {
	return parseAPKForIpLeaksDepth(path, 0)
}

func parseAPKForIpLeaksDepth(path string, depth int) (ipLeakArchiveResult, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return ipLeakArchiveResult{}, err
	}
	defer zr.Close()

	type hitKey struct {
		host string
		cat  string
		src  string
		url  string
	}
	seenHits := make(map[hitKey]bool)
	var hits []ipLeakExtractedHit
	vpnMarkers := make(map[string]bool)

	addHit := func(host, cat, src, sampleURL string) {
		if host == "" {
			return
		}
		k := hitKey{host: host, cat: cat, src: src, url: sampleURL}
		if seenHits[k] {
			return
		}
		seenHits[k] = true
		hits = append(hits, ipLeakExtractedHit{
			Host:       host,
			Category:   cat,
			SourceKind: src,
			SampleURL:  sampleURL,
		})
	}

	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		lowerName := strings.ToLower(strings.ReplaceAll(f.Name, "\\", "/"))

		// Nested .apk inside .xapk / .apks bundles (max 1 level deep).
		if depth == 0 && strings.HasSuffix(lowerName, ".apk") {
			nestedRes, err := scanNestedAPKForIpLeaks(f)
			if err != nil {
				continue
			}
			for _, h := range nestedRes.Hits {
				addHit(h.Host, h.Category, h.SourceKind, h.SampleURL)
			}
			for _, m := range nestedRes.VPNMarkers {
				vpnMarkers[m] = true
			}
			continue
		}

		var kind string
		switch {
		case isDexPath(lowerName):
			kind = "dex"
		case isIpLeakSoPath(lowerName):
			kind = "so"
		case isIpLeakAssetPath(lowerName):
			kind = "asset"
		case isIpLeakNSCPath(lowerName):
			kind = "nsc"
		default:
			continue
		}

		data, err := readZipEntryLimited(f, discoverApkMaxEntryBytes)
		if err != nil {
			continue
		}
		scanBytesForIpLeaks(data, kind, addHit, vpnMarkers)
	}

	return ipLeakArchiveResult{
		Hits:       hits,
		VPNMarkers: sortedCandidateSet(vpnMarkers),
	}, nil
}

func scanNestedAPKForIpLeaks(f *zip.File) (ipLeakArchiveResult, error) {
	rc, err := f.Open()
	if err != nil {
		return ipLeakArchiveResult{}, err
	}
	defer rc.Close()

	tmp, err := os.CreateTemp("", "geosite-nested-ipleak-*.apk")
	if err != nil {
		return ipLeakArchiveResult{}, err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	const maxNestedBytes = 300 << 20
	if _, err := io.Copy(tmp, io.LimitReader(rc, maxNestedBytes)); err != nil {
		tmp.Close()
		return ipLeakArchiveResult{}, err
	}
	if err := tmp.Close(); err != nil {
		return ipLeakArchiveResult{}, err
	}
	return parseAPKForIpLeaksDepth(tmpPath, 1)
}

func downloadAndParseAPKForIpLeaks(ctx context.Context, client *rustoreClient, dlURL string, maxBytes int64) (ipLeakArchiveResult, error) {
	tmpPath, err := client.downloadAPKToTemp(ctx, dlURL, maxBytes)
	if err != nil {
		return ipLeakArchiveResult{}, err
	}
	defer os.Remove(tmpPath)
	return parseAPKForIpLeaks(tmpPath)
}

// --- Options, Candidate & Summary Types ---

type discoverIpLeaksOptions struct {
	PackagesPath   string
	RustoreQueries []string
	MaxPerQuery    int
	ApkDir         string
	RustoreBaseURL string
	RustoreVerCode string
	StatePath      string
	CurrentGeosite string
	MaxApps        int
	MaxApkMB       int
	RequestDelay   time.Duration
	BudgetSeconds  int
	TopN           int
	VerifyIPEcho   bool
	Concurrency    int
	APITimeout     time.Duration
	DNSTimeout     time.Duration
	OutJSONL       string
	ReportMD       string

	// Test hooks (zero values use production defaults).
	ExternalIPURLs []string
	ProbeClient    *http.Client
}

type ipLeakPreCandidate struct {
	Domain      string
	Categories  map[string]bool
	Apps        map[string]bool
	SourceKinds map[string]bool
	SampleURLs  map[string]bool
}

type ipLeakVerifiedCandidate struct {
	Domain           string
	Categories       []string
	Apps             []string
	AppCount         int
	PrimaryApp       string
	SourceKinds      []string
	SampleURLs       []string
	ResolvedIPs      []string
	ConfirmedIPEcho  bool
	ConfirmedGeoJSON bool
}

type ipLeakVPNApp struct {
	Package     string
	VersionCode int64
	Markers     []string
}

type discoverIpLeaksSummary struct {
	PackagesLoaded          int
	QueriesRun              int
	PackagesFromQueries     int
	QueriesRateLimited      bool
	TargetPackages          int
	SkippedAlreadyScan      int
	SkippedExternalLink     int
	SkippedTooLarge         int
	SkippedMaxApps          int
	RustoreAPIErrors        int
	Rustore429Retries       int
	RustoreHTTPStatusCounts map[int]int
	RustoreHTTPErrors       []rustoreHTTPErrorSummary
	RustoreAPKsParsed       int
	LocalAPKsParsed         int
	LocalAPKErrors          int
	CircuitBreakerHit       bool
	CircuitBreakerNote      string
	BudgetExceeded          bool
	RawExtractions          int
	Filtered18TLD           int
	FilteredExcluded        int
	FilteredCovered         int
	FilteredArtifact        int
	UniquePreDNS            int
	DNSResolved             int
	DNSNoPublicIP           int
	DNSErrors               int
	DNSBudgetSkipped        int
	ExternalIP              string
	VerifyIPEcho            bool
	ConfirmedIPEchoCount    int
	ConfirmedGeoJSONCount   int
	FinalSelected           int
	Candidates              []ipLeakVerifiedCandidate
	VPNMarkerApps           []ipLeakVPNApp
}

// --- CLI Entry Point ---

func DiscoverIpLeaksCommand(args []string, deps Deps) error {
	fs := flag.NewFlagSet("discover-ip-leaks", flag.ContinueOnError)
	packagesPath := fs.String("packages", "data/rustore-mincifry-packages.txt", "path to file with RuStore packageName list (one per line, # comments supported)")
	rustoreQueriesRaw := fs.String("rustore-queries", "", "optional comma-separated list of app names to query in RuStore")
	maxPerQuery := fs.Int("max-per-query", 1, "maximum apps to take per --rustore-queries entry")
	apkDir := fs.String("apk-dir", "", "optional directory with local .apk/.xapk/.apks files (offline mode)")
	rustoreBaseURL := fs.String("rustore-base-url", discoverApkDefaultBaseURL, "RuStore API base URL")
	rustoreVerCode := fs.String("rustore-ver-code", discoverApkDefaultVerCode, "ruStoreVerCode HTTP header value")
	statePath := fs.String("state", "", "optional JSON state file storing packageName -> versionCode")
	currentGeosite := fs.String("current-geosite", "", "optional path to current GeoSite DAT or text coverage list")
	maxApps := fs.Int("max-apps", discoverIpLeaksDefaultMaxApps, "maximum new/updated APKs to download per run (0 = unlimited)")
	maxApkMB := fs.Int("max-apk-mb", discoverIpLeaksDefaultMaxApkMB, "maximum APK size in MiB")
	requestDelayMs := fs.Int("request-delay-ms", discoverApkDefaultRequestDelayMS, "delay in milliseconds between consecutive RuStore API requests")
	budgetSeconds := fs.Int("budget-seconds", discoverIpLeaksDefaultBudgetSecs, "soft total time budget in seconds (0 = unlimited)")
	topN := fs.Int("top-n", discoverIpLeaksDefaultTopN, "maximum candidates to emit")
	verifyIPEcho := fs.Bool("verify-ip-echo", true, "actively HTTP GET candidate URLs to confirm external IP echo or GeoIP JSON")
	concurrency := fs.Int("concurrency", discoverIpLeaksDefaultConcurrency, "number of concurrent DNS/HTTP verification workers")
	timeout := fs.Duration("timeout", 20*time.Second, "RuStore API HTTP timeout")
	dnsTimeout := fs.Duration("dns-timeout", 4*time.Second, "per-domain DNS lookup timeout")
	outJSONL := fs.String("out-jsonl", "", "path to output candidate JSONL (importedCandidate schema)")
	reportMD := fs.String("report-md", "", "optional path to markdown summary report")

	if err := fs.Parse(args); err != nil {
		return err
	}

	var queries []string
	for _, q := range strings.Split(*rustoreQueriesRaw, ",") {
		q = strings.TrimSpace(q)
		if q != "" {
			queries = append(queries, q)
		}
	}

	if fs.NArg() != 0 || (*packagesPath == "" && len(queries) == 0 && *apkDir == "") || *outJSONL == "" {
		return fmt.Errorf("usage: discover-ip-leaks [--packages FILE] [--rustore-queries LIST] [--apk-dir DIR] --out-jsonl FILE.jsonl [options]")
	}
	if *maxPerQuery < 1 {
		return fmt.Errorf("max-per-query must be >= 1")
	}
	if *maxApps < 0 {
		return fmt.Errorf("max-apps must be >= 0")
	}
	if *maxApkMB < 1 {
		return fmt.Errorf("max-apk-mb must be >= 1")
	}
	if *concurrency < 1 || *concurrency > 512 {
		return fmt.Errorf("concurrency must be between 1 and 512")
	}
	if *timeout < 500*time.Millisecond || *timeout > 5*time.Minute {
		return fmt.Errorf("timeout must be between 500ms and 5m")
	}
	if *requestDelayMs < 0 {
		return fmt.Errorf("request-delay-ms must be >= 0")
	}
	if *dnsTimeout < 200*time.Millisecond || *dnsTimeout > 60*time.Second {
		return fmt.Errorf("dns-timeout must be between 200ms and 60s")
	}
	if *budgetSeconds < 0 {
		return fmt.Errorf("budget-seconds must be >= 0")
	}
	if *topN < 1 {
		return fmt.Errorf("top-n must be >= 1")
	}

	inputs := []string{*packagesPath, *apkDir, *currentGeosite}
	if err := ensureOutputsDistinct([]string{*outJSONL, *reportMD, *statePath}, inputs); err != nil {
		return err
	}

	opts := discoverIpLeaksOptions{
		PackagesPath:   *packagesPath,
		RustoreQueries: queries,
		MaxPerQuery:    *maxPerQuery,
		ApkDir:         *apkDir,
		RustoreBaseURL: *rustoreBaseURL,
		RustoreVerCode: *rustoreVerCode,
		StatePath:      *statePath,
		CurrentGeosite: *currentGeosite,
		MaxApps:        *maxApps,
		MaxApkMB:       *maxApkMB,
		RequestDelay:   time.Duration(*requestDelayMs) * time.Millisecond,
		BudgetSeconds:  *budgetSeconds,
		TopN:           *topN,
		VerifyIPEcho:   *verifyIPEcho,
		Concurrency:    *concurrency,
		APITimeout:     *timeout,
		DNSTimeout:     *dnsTimeout,
		OutJSONL:       *outJSONL,
		ReportMD:       *reportMD,
	}

	client := newRustoreClient(opts.RustoreBaseURL, opts.RustoreVerCode, opts.APITimeout, nil)
	resolver := newNetDepsDNSResolver()

	summary, err := runDiscoverIpLeaks(deps, context.Background(), client, resolver, opts)
	if err != nil {
		return err
	}

	fmt.Printf("DISCOVER_IP_LEAKS packages=%d rustore_parsed=%d local_parsed=%d pre_dns=%d dns_ok=%d confirmed_echo=%d confirmed_geo=%d selected=%d circuit_breaker=%v out_jsonl=%s auto_direct=NO\n",
		summary.TargetPackages, summary.RustoreAPKsParsed, summary.LocalAPKsParsed, summary.UniquePreDNS, summary.DNSResolved, summary.ConfirmedIPEchoCount, summary.ConfirmedGeoJSONCount, summary.FinalSelected, summary.CircuitBreakerHit, *outJSONL)
	return nil
}

// --- Active IP-Echo Detection ---

func detectExternalIPForIpLeaks(ctx context.Context, client *http.Client, endpoints []string) string {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	if len(endpoints) == 0 {
		endpoints = []string{discoverIpLeaksDefaultExternalIPv4, "https://ifconfig.me/ip"}
	}
	for _, rawURL := range endpoints {
		pCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		req, err := http.NewRequestWithContext(pCtx, http.MethodGet, rawURL, nil)
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("User-Agent", discoverApkDefaultUserAgent)
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		resp.Body.Close()
		cancel()
		ipStr := strings.TrimSpace(string(b))
		if addr, err := netip.ParseAddr(ipStr); err == nil && common.PublicASNIP(addr.Unmap()) {
			return addr.Unmap().String()
		}
	}
	return ""
}

func probeIpLeakURL(ctx context.Context, client *http.Client, rawURL, myIP string) (confirmedEcho bool, confirmedGeo bool) {
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		return false, false
	}
	pCtx, cancel := context.WithTimeout(ctx, discoverIpLeaksProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return false, false
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14)")
	probeClient := *client
	probeClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	resp, err := probeClient.Do(req)
	if err != nil {
		return false, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > discoverIpLeaksMaxProbeBodyBytes {
		return false, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, discoverIpLeaksMaxProbeBodyBytes+1))
	if err != nil || len(body) > discoverIpLeaksMaxProbeBodyBytes {
		return false, false
	}

	text := string(body)
	if myIP != "" && strings.Contains(text, myIP) {
		confirmedEcho = true
	}
	low := strings.ToLower(text)
	if strings.Contains(low, `"country"`) &&
		(strings.Contains(low, `"ip"`) || strings.Contains(low, `"asn"`) || strings.Contains(low, `"proxy"`) || strings.Contains(low, `"vpn"`)) {
		confirmedGeo = true
	}
	return confirmedEcho, confirmedGeo
}

// --- Core Runner ---

func runDiscoverIpLeaks(deps Deps, ctx context.Context, rsClient *rustoreClient, resolver depsDNSResolver, opts discoverIpLeaksOptions) (discoverIpLeaksSummary, error) {
	var ru, block rules
	if opts.CurrentGeosite != "" {
		var err error
		ru, block, err = loadCurrentCoverage(opts.CurrentGeosite)
		if err != nil {
			return discoverIpLeaksSummary{}, err
		}
	}

	state, err := loadApkScanState(opts.StatePath)
	if err != nil {
		return discoverIpLeaksSummary{}, err
	}
	pendingVersions := make(map[string]int64)

	summary := discoverIpLeaksSummary{
		VerifyIPEcho:            opts.VerifyIPEcho,
		RustoreHTTPStatusCounts: make(map[int]int),
	}
	if rsClient != nil && opts.RequestDelay > 0 {
		rsClient.requestDelay = opts.RequestDelay
	}

	budgetCtx := ctx
	var cancelBudget context.CancelFunc
	if opts.BudgetSeconds > 0 {
		budgetCtx, cancelBudget = context.WithTimeout(ctx, time.Duration(opts.BudgetSeconds)*time.Second)
		defer cancelBudget()
	}

	// Reserve 75% of budget for RuStore API + APK downloads so DNS + HTTP probes have room.
	apkBudgetCtx := budgetCtx
	var cancelApkBudget context.CancelFunc
	if opts.BudgetSeconds > 0 {
		apkSeconds := (opts.BudgetSeconds * 3) / 4
		if apkSeconds < 1 {
			apkSeconds = 1
		}
		apkBudgetCtx, cancelApkBudget = context.WithTimeout(budgetCtx, time.Duration(apkSeconds)*time.Second)
		defer cancelApkBudget()
	}

	candidates := make(map[string]*ipLeakPreCandidate)
	recordArchive := func(appID string, verCode int64, res ipLeakArchiveResult) {
		if len(res.VPNMarkers) > 0 {
			summary.VPNMarkerApps = append(summary.VPNMarkerApps, ipLeakVPNApp{
				Package:     appID,
				VersionCode: verCode,
				Markers:     res.VPNMarkers,
			})
		}
		for _, item := range res.Hits {
			summary.RawExtractions++
			host := item.Host
			if compactDiscoveryTarget(host) {
				summary.Filtered18TLD++
				continue
			}
			if deps.Excluded(host) {
				summary.FilteredExcluded++
				continue
			}
			if geosite.Covered(ru, host, false) || geosite.Covered(block, host, false) {
				summary.FilteredCovered++
				continue
			}
			if isIpLeakArtifact(host) {
				summary.FilteredArtifact++
				continue
			}
			rec, exists := candidates[host]
			if !exists {
				rec = &ipLeakPreCandidate{
					Domain:      host,
					Categories:  make(map[string]bool),
					Apps:        make(map[string]bool),
					SourceKinds: make(map[string]bool),
					SampleURLs:  make(map[string]bool),
				}
				candidates[host] = rec
			}
			rec.Categories[item.Category] = true
			if appID != "" {
				rec.Apps[appID] = true
			}
			rec.SourceKinds[item.SourceKind] = true
			if item.SampleURL != "" && len(rec.SampleURLs) < discoverIpLeaksMaxSampleURLs {
				rec.SampleURLs[item.SampleURL] = true
			}
		}
	}

	// Phase 1a: Local --apk-dir offline scan.
	if opts.ApkDir != "" {
		entries, err := os.ReadDir(opts.ApkDir)
		if err != nil {
			return discoverIpLeaksSummary{}, err
		}
		var files []string
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			ext := strings.ToLower(filepath.Ext(e.Name()))
			if ext == ".apk" || ext == ".xapk" || ext == ".apks" {
				files = append(files, filepath.Join(opts.ApkDir, e.Name()))
			}
		}
		sort.Strings(files)
		for _, fpath := range files {
			res, err := parseAPKForIpLeaks(fpath)
			if err != nil {
				summary.LocalAPKErrors++
				continue
			}
			summary.LocalAPKsParsed++
			base := filepath.Base(fpath)
			appID := strings.TrimSuffix(base, filepath.Ext(base))
			recordArchive(appID, 0, res)
		}
	}

	// Phase 1b: RuStore packages file first, then --rustore-queries.
	seenPkg := make(map[string]bool)
	var filePackages []string
	if opts.PackagesPath != "" {
		pkgs, err := loadApkPackagesFile(opts.PackagesPath)
		if err != nil {
			return discoverIpLeaksSummary{}, err
		}
		for _, p := range pkgs {
			p = strings.TrimSpace(p)
			if p == "" || seenPkg[p] {
				continue
			}
			seenPkg[p] = true
			filePackages = append(filePackages, p)
			summary.PackagesLoaded++
		}
	}

	type httpErrKey struct {
		endpoint   string
		statusCode int
	}
	httpErrAgg := make(map[httpErrKey]*rustoreHTTPErrorSummary)
	recordHTTPError := func(err error) {
		var se *rustoreHTTPStatusError
		if !errors.As(err, &se) {
			return
		}
		summary.RustoreHTTPStatusCounts[se.StatusCode]++
		k := httpErrKey{endpoint: se.Endpoint, statusCode: se.StatusCode}
		rec, ok := httpErrAgg[k]
		if !ok {
			rec = &rustoreHTTPErrorSummary{
				Endpoint:   se.Endpoint,
				StatusCode: se.StatusCode,
			}
			httpErrAgg[k] = rec
		}
		rec.Count++
		rec.Retries += se.Retries
	}

	consecutiveBlocks := 0
	recordAPIResult := func(err error) bool {
		if err == nil {
			consecutiveBlocks = 0
			return false
		}
		recordHTTPError(err)
		if isRustoreRateLimitOrForbidden(err) {
			consecutiveBlocks++
			if consecutiveBlocks >= discoverApkCircuitBreakerLimit {
				summary.CircuitBreakerHit = true
				var se *rustoreHTTPStatusError
				lastDetail := ""
				if errors.As(err, &se) {
					lastDetail = fmt.Sprintf(" (last: HTTP %d on %s)", se.StatusCode, se.Endpoint)
				}
				summary.CircuitBreakerNote = fmt.Sprintf("RuStore API circuit breaker tripped after %d consecutive HTTP 403/429 responses%s; remaining packages skipped cleanly.", consecutiveBlocks, lastDetail)
				return true
			}
		} else {
			consecutiveBlocks = 0
		}
		return false
	}

	maxApkBytes := int64(opts.MaxApkMB) * 1024 * 1024
	processedNew := 0

	processPackages := func(pkgs []string) {
		if rsClient == nil || len(pkgs) == 0 || summary.CircuitBreakerHit {
			return
		}
		for _, pkg := range pkgs {
			if apkBudgetCtx.Err() != nil {
				summary.BudgetExceeded = true
				break
			}
			if summary.CircuitBreakerHit {
				break
			}
			if opts.MaxApps > 0 && processedNew >= opts.MaxApps {
				summary.SkippedMaxApps++
				continue
			}

			info, err := rsClient.overallInfo(apkBudgetCtx, pkg)
			if err != nil {
				summary.RustoreAPIErrors++
				if recordAPIResult(err) {
					break
				}
				continue
			}
			recordAPIResult(nil)

			if prevVer, ok := state[pkg]; ok && info.VersionCode > 0 && prevVer == info.VersionCode {
				summary.SkippedAlreadyScan++
				continue
			}

			dl, err := rsClient.getDownloadLinkV2(apkBudgetCtx, info.AppID)
			if err != nil {
				if recordAPIResult(err) {
					summary.RustoreAPIErrors++
					break
				}
				dl, err = rsClient.getDownloadLinkV1(apkBudgetCtx, info.AppID)
				if err != nil {
					summary.RustoreAPIErrors++
					if recordAPIResult(err) {
						break
					}
					continue
				}
				recordAPIResult(nil)
			} else {
				recordAPIResult(nil)
			}

			if dl.URL == "" {
				summary.SkippedExternalLink++
				if info.VersionCode > 0 {
					pendingVersions[pkg] = info.VersionCode
				}
				continue
			}

			if maxApkBytes > 0 && dl.Size > 0 && dl.Size > maxApkBytes {
				summary.SkippedTooLarge++
				continue
			}

			res, dlErr := downloadAndParseAPKForIpLeaks(apkBudgetCtx, rsClient, dl.URL, maxApkBytes)
			if dlErr != nil {
				if errors.Is(dlErr, errApkTooLarge) {
					summary.SkippedTooLarge++
				} else {
					summary.RustoreAPIErrors++
					recordHTTPError(dlErr)
				}
				continue
			}

			processedNew++
			summary.RustoreAPKsParsed++
			recordArchive(pkg, info.VersionCode, res)
			if info.VersionCode > 0 {
				pendingVersions[pkg] = info.VersionCode
			}
		}
	}

	processPackages(filePackages)

	var queryPackages []string
	if rsClient != nil && len(opts.RustoreQueries) > 0 && !summary.CircuitBreakerHit && apkBudgetCtx.Err() == nil && (opts.MaxApps == 0 || processedNew < opts.MaxApps) {
		maxPerQ := opts.MaxPerQuery
		if maxPerQ < 1 {
			maxPerQ = 1
		}
		for _, q := range opts.RustoreQueries {
			if apkBudgetCtx.Err() != nil {
				summary.BudgetExceeded = true
				break
			}
			summary.QueriesRun++
			pkgs, err := rsClient.searchApps(apkBudgetCtx, q, maxPerQ)
			if err != nil {
				summary.RustoreAPIErrors++
				recordHTTPError(err)
				if isRustoreRateLimitOrForbidden(err) {
					summary.QueriesRateLimited = true
					break
				}
				continue
			}
			for _, p := range pkgs {
				p = strings.TrimSpace(p)
				if p == "" || seenPkg[p] {
					continue
				}
				seenPkg[p] = true
				queryPackages = append(queryPackages, p)
				summary.PackagesFromQueries++
			}
		}
	}

	consecutiveBlocks = 0
	processPackages(queryPackages)

	summary.TargetPackages = summary.PackagesLoaded + summary.PackagesFromQueries
	if rsClient != nil {
		summary.Rustore429Retries = rsClient.total429Retries()
	}
	if len(httpErrAgg) > 0 {
		summary.RustoreHTTPErrors = make([]rustoreHTTPErrorSummary, 0, len(httpErrAgg))
		for _, rec := range httpErrAgg {
			summary.RustoreHTTPErrors = append(summary.RustoreHTTPErrors, *rec)
		}
		sort.Slice(summary.RustoreHTTPErrors, func(i, j int) bool {
			if summary.RustoreHTTPErrors[i].StatusCode != summary.RustoreHTTPErrors[j].StatusCode {
				return summary.RustoreHTTPErrors[i].StatusCode < summary.RustoreHTTPErrors[j].StatusCode
			}
			if summary.RustoreHTTPErrors[i].Count != summary.RustoreHTTPErrors[j].Count {
				return summary.RustoreHTTPErrors[i].Count > summary.RustoreHTTPErrors[j].Count
			}
			return summary.RustoreHTTPErrors[i].Endpoint < summary.RustoreHTTPErrors[j].Endpoint
		})
	}

	// Build pre-DNS queue.
	queue := make([]*ipLeakPreCandidate, 0, len(candidates))
	for _, c := range candidates {
		queue = append(queue, c)
	}
	sort.Slice(queue, func(i, j int) bool {
		if len(queue[i].Apps) != len(queue[j].Apps) {
			return len(queue[i].Apps) > len(queue[j].Apps)
		}
		return queue[i].Domain < queue[j].Domain
	})
	summary.UniquePreDNS = len(queue)
	pkgDNSTotal := make(map[string]int)
	pkgDNSFailed := make(map[string]int)
	for _, item := range queue {
		for pkg := range item.Apps {
			pkgDNSTotal[pkg]++
		}
	}

	// Phase 2: Detect external IP (if active verification enabled), then parallel DNS + HTTP probe.
	probeClient := opts.ProbeClient
	if probeClient == nil {
		probeClient = &http.Client{Timeout: discoverIpLeaksProbeTimeout}
	}
	var myIP string
	if opts.VerifyIPEcho && len(queue) > 0 && budgetCtx.Err() == nil {
		myIP = detectExternalIPForIpLeaks(budgetCtx, probeClient, opts.ExternalIPURLs)
		summary.ExternalIP = myIP
	}

	workers := opts.Concurrency
	if workers < 1 {
		workers = discoverIpLeaksDefaultConcurrency
	}
	if len(queue) > 0 && workers > len(queue) {
		workers = len(queue)
	}
	dnsTimeout := opts.DNSTimeout
	if dnsTimeout <= 0 {
		dnsTimeout = 4 * time.Second
	}

	jobs := make(chan *ipLeakPreCandidate)
	var verified []ipLeakVerifiedCandidate
	var mu sync.Mutex
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range jobs {
				if budgetCtx.Err() != nil {
					mu.Lock()
					summary.DNSBudgetSkipped++
					summary.BudgetExceeded = true
					for pkg := range item.Apps {
						pkgDNSFailed[pkg]++
					}
					mu.Unlock()
					continue
				}
				dnsCtx, cancel := context.WithTimeout(budgetCtx, dnsTimeout)
				res := resolver.Resolve(dnsCtx, item.Domain)
				cancel()
				if res.Err != nil && !common.IsConfirmedDNSNotFound(res.Err) {
					mu.Lock()
					for pkg := range item.Apps {
						pkgDNSFailed[pkg]++
					}
					mu.Unlock()
				}

				seenIP := make(map[netip.Addr]bool, len(res.IPs))
				publicIPs := make([]string, 0, len(res.IPs))
				for _, ip := range res.IPs {
					u := ip.Unmap()
					if common.PublicASNIP(u) && !seenIP[u] {
						seenIP[u] = true
						publicIPs = append(publicIPs, u.String())
					}
				}

				if len(publicIPs) == 0 {
					mu.Lock()
					if res.Err != nil && budgetCtx.Err() != nil {
						summary.DNSBudgetSkipped++
						summary.BudgetExceeded = true
					} else if res.Err != nil {
						summary.DNSErrors++
					} else {
						summary.DNSNoPublicIP++
					}
					mu.Unlock()
					continue
				}
				sort.Strings(publicIPs)

				sampleURLs := sortedCandidateSet(item.SampleURLs)
				confirmedEcho := false
				confirmedGeo := false
				if opts.VerifyIPEcho && budgetCtx.Err() == nil {
					for _, rawURL := range sampleURLs {
						echoHit, geoHit := probeIpLeakURL(budgetCtx, probeClient, rawURL, myIP)
						if echoHit {
							confirmedEcho = true
						}
						if geoHit {
							confirmedGeo = true
						}
						if confirmedEcho {
							break
						}
					}
				}

				allApps := sortedCandidateSet(item.Apps)
				appCount := len(allApps)
				primaryApp := ""
				if len(allApps) > 0 {
					primaryApp = allApps[0]
				}
				evidenceApps := allApps
				if len(evidenceApps) > discoverIpLeaksMaxAppsInEvidence {
					evidenceApps = evidenceApps[:discoverIpLeaksMaxAppsInEvidence]
				}

				mu.Lock()
				summary.DNSResolved++
				if confirmedEcho {
					summary.ConfirmedIPEchoCount++
				}
				if confirmedGeo {
					summary.ConfirmedGeoJSONCount++
				}
				verified = append(verified, ipLeakVerifiedCandidate{
					Domain:           item.Domain,
					Categories:       sortedCandidateSet(item.Categories),
					Apps:             evidenceApps,
					AppCount:         appCount,
					PrimaryApp:       primaryApp,
					SourceKinds:      sortedCandidateSet(item.SourceKinds),
					SampleURLs:       sampleURLs,
					ResolvedIPs:      publicIPs,
					ConfirmedIPEcho:  confirmedEcho,
					ConfirmedGeoJSON: confirmedGeo,
				})
				mu.Unlock()
			}
		}()
	}

	for idx, item := range queue {
		if budgetCtx.Err() != nil {
			mu.Lock()
			summary.DNSBudgetSkipped += len(queue) - idx
			summary.BudgetExceeded = true
			for _, skipped := range queue[idx:] {
				for pkg := range skipped.Apps {
					pkgDNSFailed[pkg]++
				}
			}
			mu.Unlock()
			break
		}
		select {
		case jobs <- item:
		case <-budgetCtx.Done():
			mu.Lock()
			summary.DNSBudgetSkipped += len(queue) - idx
			summary.BudgetExceeded = true
			for _, skipped := range queue[idx:] {
				for pkg := range skipped.Apps {
					pkgDNSFailed[pkg]++
				}
			}
			mu.Unlock()
			goto doneIpLeakDispatch
		}
	}
doneIpLeakDispatch:
	close(jobs)
	wg.Wait()
	for pkg, failed := range pkgDNSFailed {
		if total := pkgDNSTotal[pkg]; total > 0 && failed*2 > total {
			delete(pendingVersions, pkg)
		}
	}

	// Sort: confirmed_ip_echo DESC, confirmed_geo_json DESC, app_count DESC, domain ASC.
	sort.Slice(verified, func(i, j int) bool {
		if verified[i].ConfirmedIPEcho != verified[j].ConfirmedIPEcho {
			return verified[i].ConfirmedIPEcho
		}
		if verified[i].ConfirmedGeoJSON != verified[j].ConfirmedGeoJSON {
			return verified[i].ConfirmedGeoJSON
		}
		if verified[i].AppCount != verified[j].AppCount {
			return verified[i].AppCount > verified[j].AppCount
		}
		return verified[i].Domain < verified[j].Domain
	})

	if opts.TopN > 0 && len(verified) > opts.TopN {
		verified = verified[:opts.TopN]
	}
	summary.FinalSelected = len(verified)
	summary.Candidates = verified

	sort.Slice(summary.VPNMarkerApps, func(i, j int) bool {
		return summary.VPNMarkerApps[i].Package < summary.VPNMarkerApps[j].Package
	})

	if err := finalizeApkScanState(func() error {
		return writeDiscoverIpLeaksJSONL(opts.OutJSONL, verified)
	}, opts.StatePath, state, pendingVersions, true); err != nil {
		return summary, err
	}
	if opts.ReportMD != "" {
		if err := writeDiscoverIpLeaksReport(opts.ReportMD, summary); err != nil {
			return summary, err
		}
	}
	return summary, nil
}

// --- Output Writers ---

func formatIpLeakEvidence(c ipLeakVerifiedCandidate) string {
	catsStr := strings.Join(c.Categories, ",")
	if catsStr == "" {
		catsStr = "unknown"
	}
	srcsStr := strings.Join(c.SourceKinds, ",")
	if srcsStr == "" {
		srcsStr = "unknown"
	}
	appsStr := strings.Join(c.Apps, ",")
	if appsStr == "" {
		appsStr = "none"
	}
	return fmt.Sprintf("rule_hint=full ip_leak_cats=%s confirmed_ip_echo=%t confirmed_geo_json=%t sources=%s app_count=%d apps=%s",
		catsStr, c.ConfirmedIPEcho, c.ConfirmedGeoJSON, srcsStr, c.AppCount, appsStr)
}

// DedicatedIPEchoHost identifies hosts eligible for automatic block review.
// Generic echo paths and subdomain names are only discovery signals.
func DedicatedIPEchoHost(host string) bool {
	return ipLeakEchoHostRe.MatchString(host)
}

func writeDiscoverIpLeaksJSONL(path string, candidates []ipLeakVerifiedCandidate) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".discover-ip-leaks-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)

	bw := bufio.NewWriter(f)
	for _, c := range candidates {
		rec := struct {
			importedCandidate
			ConfirmedIPEcho bool `json:"confirmed_ip_echo"`
		}{
			importedCandidate: importedCandidate{
				Domain:   c.Domain,
				Source:   "discover-ip-leaks",
				AppID:    c.PrimaryApp,
				Evidence: formatIpLeakEvidence(c),
			},
			ConfirmedIPEcho: c.ConfirmedIPEcho,
		}
		line, err := json.Marshal(rec)
		if err != nil {
			f.Close()
			return err
		}
		if _, err := bw.Write(line); err != nil {
			f.Close()
			return err
		}
		if err := bw.WriteByte('\n'); err != nil {
			f.Close()
			return err
		}
	}
	if err := bw.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			if rmErr := os.Remove(path); rmErr != nil {
				return err
			}
			return os.Rename(tmp, path)
		}
		return err
	}
	return nil
}

func writeDiscoverIpLeaksReport(path string, summary discoverIpLeaksSummary) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintln(&b, "# APK IP-Leak, STUN/TURN & Anti-Fraud Discovery Report (for `geosite:ru`)")
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "Audit-only output compatible with `geosite-delta import-candidates` (`rule_hint=full`). No rules or DAT files were modified.")
	fmt.Fprintln(&b, "")
	if summary.CircuitBreakerHit {
		fmt.Fprintf(&b, "> **WARNING:** %s\n\n", summary.CircuitBreakerNote)
	}
	if summary.QueriesRateLimited {
		fmt.Fprintln(&b, "> **NOTE:** `--rustore-queries` stopped early due to RuStore HTTP 429/403 rate-limit; already collected packages were still processed.")
		fmt.Fprintln(&b, "")
	}
	fmt.Fprintln(&b, "## Totals")
	fmt.Fprintln(&b, "")
	fmt.Fprintf(&b, "- Target packages: **%d** (from `--packages`: **%d**, from `--rustore-queries`: **%d**, queries run: **%d**)\n",
		summary.TargetPackages, summary.PackagesLoaded, summary.PackagesFromQueries, summary.QueriesRun)
	fmt.Fprintf(&b, "- RuStore APKs downloaded & parsed: **%d** (skipped already scanned: **%d**, skipped external link: **%d**, skipped too large: **%d**, skipped max-apps: **%d**, API/download errors: **%d**, HTTP 429 retries: **%d**)\n",
		summary.RustoreAPKsParsed, summary.SkippedAlreadyScan, summary.SkippedExternalLink, summary.SkippedTooLarge, summary.SkippedMaxApps, summary.RustoreAPIErrors, summary.Rustore429Retries)
	if summary.LocalAPKsParsed > 0 || summary.LocalAPKErrors > 0 {
		fmt.Fprintf(&b, "- Local APKs parsed: **%d** (errors: **%d**)\n", summary.LocalAPKsParsed, summary.LocalAPKErrors)
	}
	fmt.Fprintf(&b, "- Raw endpoint extractions: **%d**\n", summary.RawExtractions)
	fmt.Fprintf(&b, "- Filtered by 18 compact RU-family TLDs: **%d**\n", summary.Filtered18TLD)
	fmt.Fprintf(&b, "- Filtered by project exclusions: **%d**\n", summary.FilteredExcluded)
	fmt.Fprintf(&b, "- Already covered by current geosite: **%d**\n", summary.FilteredCovered)
	fmt.Fprintf(&b, "- Filtered Java/Android artifacts: **%d**\n", summary.FilteredArtifact)
	fmt.Fprintf(&b, "- Unique hosts queued for DNS: **%d**\n", summary.UniquePreDNS)
	fmt.Fprintf(&b, "- DNS resolved (public A/AAAA): **%d** (no public IP: **%d**, errors: **%d**)\n",
		summary.DNSResolved, summary.DNSNoPublicIP, summary.DNSErrors)
	fmt.Fprintf(&b, "- Active IP-echo verification: **%t** (confirmed IP-echo: **%d**, confirmed GeoIP JSON: **%d**)\n",
		summary.VerifyIPEcho, summary.ConfirmedIPEchoCount, summary.ConfirmedGeoJSONCount)
	if summary.BudgetExceeded {
		fmt.Fprintf(&b, "- Soft time budget reached (DNS skipped: **%d**)\n", summary.DNSBudgetSkipped)
	}
	fmt.Fprintf(&b, "- Final selected top-N candidates: **%d**\n", summary.FinalSelected)

	if len(summary.Candidates) > 0 {
		fmt.Fprintln(&b, "")
		fmt.Fprintf(&b, "## Candidates for `geosite:ru` (%d)\n\n", len(summary.Candidates))
		fmt.Fprintln(&b, "| Domain | Categories | Confirmed IP-echo | Apps | Sources |")
		fmt.Fprintln(&b, "|---|---|---|---:|---|")
		for _, c := range summary.Candidates {
			appPreview := c.Apps
			if len(appPreview) > 3 {
				appPreview = appPreview[:3]
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | `%t` (geo:`%t`) | %d (`%s`) | `%s` |\n",
				safeMarkdown(c.Domain),
				safeMarkdown(strings.Join(c.Categories, ",")),
				c.ConfirmedIPEcho,
				c.ConfirmedGeoJSON,
				c.AppCount,
				safeMarkdown(strings.Join(appPreview, ",")),
				safeMarkdown(strings.Join(c.SourceKinds, ",")),
			)
		}
	}

	if len(summary.VPNMarkerApps) > 0 {
		fmt.Fprintln(&b, "")
		fmt.Fprintf(&b, "## Apps with Android VPN-detection markers in DEX (%d)\n\n", len(summary.VPNMarkerApps))
		for _, app := range summary.VPNMarkerApps {
			fmt.Fprintf(&b, "- `%s` (ver `%d`, markers: `%s`)\n",
				safeMarkdown(app.Package), app.VersionCode, safeMarkdown(strings.Join(app.Markers, ",")))
		}
	}

	return os.WriteFile(path, []byte(b.String()), 0644)
}
