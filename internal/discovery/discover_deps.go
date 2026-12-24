package discovery

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/geosite"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

const (
	discoverDepsMaxBodyBytes = 1 << 20 // 1 MiB
	discoverDepsMaxRedirects = 3
	discoverDepsMaxHARBytes  = 64 << 20
	discoverDepsMaxParents   = 5
)

// Additional global trackers, web standards, JS CDNs, analytics, and ad-tech
// domains filtered out on top of cruxGlobalGiants.
var depsExtraTrackersAndCDNs = strings.Fields(
	"jsdelivr.net unpkg.com cdnjs.com sentry.io facebook.net w3.org schema.org ogp.me purl.org creativecommons.org xmlns.com whatwg.org ietf.org iana.org " +
		"bootstrapcdn.com jquery.com fontawesome.com hotjar.com hotjar.io amplitude.com mixpanel.com segment.io segment.com clarity.ms bing.net " +
		"adnxs.com criteo.com criteo.net taboola.com outbrain.com pubmatic.com rubiconproject.com openx.net adsrvr.org casalemedia.com quantserve.com scorecardresearch.com " +
		"newrelic.com nr-data.net datadoghq.com bugsnag.com rollbar.com recaptcha.net hcaptcha.com gravatar.com vimeocdn.com stripe.network paypalobjects.com " +
		"telegram.org t.me telegram.me wa.me bsky.app gmpg.org w.org wordpress.org slideshare.net slidesharecdn.com gtranslate.net " +
		"gstatic.cn google.co.uk google.de google.fr google.ru doubleclick.com googletagservices.com",
)

func isDepsGlobalTrackerOrCDN(host string) bool {
	return isCruxGlobalGiant(host) || candidateSuffix(host, depsExtraTrackersAndCDNs)
}

// --- HTTP Fetcher & DNS Resolver Interfaces ---

type depsHTTPResponse struct {
	FinalURL   string
	CSPHeaders []string
	Body       []byte
}

type depsHTTPFetcher interface {
	Fetch(ctx context.Context, rawURL string) (depsHTTPResponse, error)
}

type netDepsHTTPFetcher struct {
	client *http.Client
}

func newNetDepsHTTPFetcher(timeout time.Duration, transport http.RoundTripper) *netDepsHTTPFetcher {
	tr := transport
	if tr == nil {
		tr = &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   timeout,
				KeepAlive: 15 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          128,
			MaxIdleConnsPerHost:   4,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   timeout,
			ResponseHeaderTimeout: timeout,
			TLSClientConfig: &tls.Config{
				// Many RU domains present certificates signed by Russian Trusted Root CA
				// which is absent from standard Linux trust stores; we only read public
				// CSP headers and HTML links, and validate discovered hosts via DNS/GeoIP.
				InsecureSkipVerify: true, //nolint:gosec
			},
		}
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) > discoverDepsMaxRedirects {
				return fmt.Errorf("stopped after %d redirects", discoverDepsMaxRedirects)
			}
			return nil
		},
	}
	return &netDepsHTTPFetcher{client: client}
}

func (f *netDepsHTTPFetcher) Fetch(ctx context.Context, rawURL string) (depsHTTPResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return depsHTTPResponse{}, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; geosite-delta/1.0; +https://github.com/SpeedeMiner/Geosite-ru-light)")
	req.Header.Set("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1")

	resp, err := f.client.Do(req)
	if err != nil {
		return depsHTTPResponse{}, err
	}
	defer resp.Body.Close()

	var csp []string
	csp = append(csp, resp.Header.Values("Content-Security-Policy")...)
	csp = append(csp, resp.Header.Values("Content-Security-Policy-Report-Only")...)

	body, err := io.ReadAll(io.LimitReader(resp.Body, discoverDepsMaxBodyBytes))
	if err != nil && len(body) == 0 {
		return depsHTTPResponse{}, err
	}

	finalURL := rawURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	return depsHTTPResponse{
		FinalURL:   finalURL,
		CSPHeaders: csp,
		Body:       body,
	}, nil
}

type depsDNSResult struct {
	IPs    []netip.Addr
	CNAMEs []string
	Err    error
}

type depsDNSResolver interface {
	Resolve(ctx context.Context, host string) depsDNSResult
}

type netDepsDNSResolver struct {
	resolver *net.Resolver
}

func newNetDepsDNSResolver() *netDepsDNSResolver {
	return &netDepsDNSResolver{
		resolver: &net.Resolver{PreferGo: true},
	}
}

func (r *netDepsDNSResolver) Resolve(ctx context.Context, host string) depsDNSResult {
	var res depsDNSResult
	ips, ipErr := r.resolver.LookupNetIP(ctx, "ip", host+".")
	if ipErr != nil {
		res.Err = ipErr
	} else {
		seen := make(map[netip.Addr]bool, len(ips))
		for _, ip := range ips {
			u := ip.Unmap()
			if common.PublicASNIP(u) && !seen[u] {
				seen[u] = true
				res.IPs = append(res.IPs, u)
			}
		}
	}

	cname, cnameErr := r.resolver.LookupCNAME(ctx, host+".")
	if cnameErr == nil {
		c := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cname)), ".")
		if c != "" && c != host {
			res.CNAMEs = append(res.CNAMEs, c)
		}
	}
	return res
}

// --- Seed Loading ---

type depsSeed struct {
	Host string
	URL  string
}

func parseDepsSeedLine(raw string) (depsSeed, bool) {
	line := strings.TrimPrefix(raw, "\uFEFF")
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		line = line[:idx]
	}
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "!") {
		return depsSeed{}, false
	}
	if idx := strings.Index(line, " @"); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
	}

	lower := strings.ToLower(line)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		u, err := url.Parse(line)
		if err != nil || u.Host == "" || u.User != nil {
			return depsSeed{}, false
		}
		host, ok := normalizeFeedHost(u.Hostname())
		if !ok {
			return depsSeed{}, false
		}
		return depsSeed{Host: host, URL: u.String()}, true
	}

	host, ok := normalizeFeedHost(line)
	if !ok {
		return depsSeed{}, false
	}
	return depsSeed{Host: host, URL: "https://" + host + "/"}, true
}

func loadDepsSeeds(path string) ([]depsSeed, error) {
	return loadDepsSeedsFiles([]string{path})
}

func loadDepsSeedsFiles(paths []string) ([]depsSeed, error) {
	byHost := make(map[string]depsSeed)
	for _, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 65536), 4<<20)
		for sc.Scan() {
			seed, ok := parseDepsSeedLine(sc.Text())
			if !ok {
				continue
			}
			if _, exists := byHost[seed.Host]; !exists {
				byHost[seed.Host] = seed
			}
		}
		scanErr := sc.Err()
		_ = f.Close()
		if scanErr != nil {
			return nil, scanErr
		}
	}
	out := make([]depsSeed, 0, len(byHost))
	for _, s := range byHost {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Host < out[j].Host
	})
	return out, nil
}

func selectDepsSeeds(all []depsSeed, maxSeeds, seedOffset int, now time.Time) ([]depsSeed, int) {
	hosts := make([]string, len(all))
	byHost := make(map[string]depsSeed, len(all))
	for i, s := range all {
		hosts[i] = s.Host
		byHost[s.Host] = s
	}
	selectedHosts, offset := selectSanSeeds(hosts, maxSeeds, seedOffset, now)
	out := make([]depsSeed, 0, len(selectedHosts))
	for _, h := range selectedHosts {
		out = append(out, byHost[h])
	}
	return out, offset
}

// --- CSP, HTML & HAR Extraction (pure Go stdlib) ---

func extractHostFromRawRef(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	// Strip surrounding quotes if any.
	s = strings.Trim(s, `"'`)
	if s == "" {
		return "", false
	}
	lower := strings.ToLower(s)
	// Ignore non-network schemes and fragments.
	if strings.HasPrefix(s, "#") ||
		strings.HasPrefix(lower, "data:") ||
		strings.HasPrefix(lower, "blob:") ||
		strings.HasPrefix(lower, "javascript:") ||
		strings.HasPrefix(lower, "mailto:") ||
		strings.HasPrefix(lower, "tel:") ||
		strings.HasPrefix(lower, "about:") ||
		strings.HasPrefix(lower, "filesystem:") ||
		strings.HasPrefix(lower, "mediastream:") {
		return "", false
	}

	if strings.HasPrefix(s, "//") {
		s = "https:" + s
	}

	if strings.Contains(s, "://") {
		// Handle wildcard host inside URL, e.g. https://*.cdn.example.net/path
		schemeIdx := strings.Index(s, "://")
		scheme := strings.ToLower(s[:schemeIdx])
		switch scheme {
		case "http", "https", "ws", "wss":
		default:
			return "", false
		}
		rest := s[schemeIdx+3:]
		if strings.HasPrefix(rest, "*.") {
			s = scheme + "://" + strings.TrimPrefix(rest, "*.")
		}
		u, err := url.Parse(s)
		if err != nil || u.Host == "" || u.User != nil {
			return "", false
		}
		return normalizeFeedHost(u.Hostname())
	}

	return "", false
}

func extractCSPHosts(headers []string) []string {
	seen := make(map[string]bool)
	for _, header := range headers {
		// Multiple CSP policies may be comma-separated in a single header.
		for _, policy := range strings.Split(header, ",") {
			for _, directive := range strings.Split(policy, ";") {
				tokens := strings.Fields(directive)
				if len(tokens) < 2 {
					continue
				}
				// tokens[0] is the directive name (e.g., default-src, script-src, connect-src).
				for _, tok := range tokens[1:] {
					t := strings.TrimSpace(tok)
					if t == "" || t == "*" {
						continue
					}
					if strings.HasPrefix(t, "'") && strings.HasSuffix(t, "'") {
						continue
					}
					// Skip bare scheme sources like "https:", "data:", "blob:", "wss:".
					if strings.HasSuffix(t, ":") && !strings.Contains(t, "://") {
						continue
					}
					var host string
					var ok bool
					if strings.Contains(t, "://") || strings.HasPrefix(t, "//") {
						host, ok = extractHostFromRawRef(t)
					} else {
						// Bare host or wildcard host expression, e.g. "*.cdn.example.net", "api.example.com:8443/v1".
						cand := strings.TrimPrefix(t, "*.")
						if idx := strings.IndexAny(cand, "/?#"); idx >= 0 {
							cand = cand[:idx]
						}
						if cand != "" && !strings.Contains(cand, "*") {
							host, ok = normalizeFeedHost(cand)
						}
					}
					if ok {
						seen[host] = true
					}
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// extractHTMLHosts scans HTML tags using pure stdlib byte scanning and extracts
// external hosts from src, href, and action attributes (including <link
// rel="preconnect|dns-prefetch|preload" href="...">).
func extractHTMLHosts(body []byte) []string {
	seen := make(map[string]bool)
	n := len(body)
	i := 0
	for i < n {
		// Find next '<'.
		lt := indexByteFrom(body, '<', i)
		if lt < 0 {
			break
		}
		i = lt + 1
		if i >= n {
			break
		}

		// Skip HTML comments <!-- ... -->.
		if i+2 < n && body[i] == '!' && body[i+1] == '-' && body[i+2] == '-' {
			end := indexSubsliceFrom(body, []byte("-->"), i+3)
			if end < 0 {
				break
			}
			i = end + 3
			continue
		}

		// Skip closing tags, declarations, processing instructions.
		if body[i] == '/' || body[i] == '!' || body[i] == '?' {
			gt := indexByteFrom(body, '>', i)
			if gt < 0 {
				break
			}
			i = gt + 1
			continue
		}

		// Read tag name.
		nameStart := i
		for i < n && isASCIIIdentChar(body[i]) {
			i++
		}
		if i == nameStart {
			continue
		}
		tagName := strings.ToLower(string(body[nameStart:i]))

		// Parse attributes until '>'.
		for i < n {
			for i < n && isHTMLSpace(body[i]) {
				i++
			}
			if i >= n {
				break
			}
			if body[i] == '>' {
				i++
				break
			}
			if body[i] == '/' {
				i++
				continue
			}

			// Read attribute name.
			attrStart := i
			for i < n && !isHTMLSpace(body[i]) && body[i] != '=' && body[i] != '>' && body[i] != '/' {
				i++
			}
			attrName := strings.ToLower(string(body[attrStart:i]))

			for i < n && isHTMLSpace(body[i]) {
				i++
			}
			if i >= n || body[i] != '=' {
				continue
			}
			i++ // consume '='
			for i < n && isHTMLSpace(body[i]) {
				i++
			}
			if i >= n {
				break
			}

			var val string
			if body[i] == '"' || body[i] == '\'' {
				quote := body[i]
				i++
				valStart := i
				for i < n && body[i] != quote {
					i++
				}
				val = string(body[valStart:i])
				if i < n && body[i] == quote {
					i++
				}
			} else {
				valStart := i
				for i < n && !isHTMLSpace(body[i]) && body[i] != '>' {
					i++
				}
				val = string(body[valStart:i])
			}

			switch attrName {
			case "src", "href", "action":
				if host, ok := extractHostFromRawRef(val); ok {
					seen[host] = true
				}
			}
		}

		// Skip raw text content inside <script> and <style> blocks.
		if tagName == "script" || tagName == "style" {
			closeTag := "</" + tagName
			end := indexCaseInsensitiveFrom(body, closeTag, i)
			if end < 0 {
				break
			}
			gt := indexByteFrom(body, '>', end+len(closeTag))
			if gt < 0 {
				break
			}
			i = gt + 1
		}
	}

	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func indexByteFrom(b []byte, c byte, from int) int {
	for i := from; i < len(b); i++ {
		if b[i] == c {
			return i
		}
	}
	return -1
}

func indexSubsliceFrom(b, sub []byte, from int) int {
	if len(sub) == 0 {
		return from
	}
	limit := len(b) - len(sub)
	for i := from; i <= limit; i++ {
		match := true
		for j := 0; j < len(sub); j++ {
			if b[i+j] != sub[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func indexCaseInsensitiveFrom(b []byte, lowerSub string, from int) int {
	m := len(lowerSub)
	if m == 0 {
		return from
	}
	limit := len(b) - m
	for i := from; i <= limit; i++ {
		match := true
		for j := 0; j < m; j++ {
			ch := b[i+j]
			if ch >= 'A' && ch <= 'Z' {
				ch += 'a' - 'A'
			}
			if ch != lowerSub[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
}

func isASCIIIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == ':'
}

type harDocument struct {
	Log struct {
		Entries []struct {
			Request struct {
				URL string `json:"url"`
			} `json:"request"`
		} `json:"entries"`
	} `json:"log"`
}

func parseHARFile(path string) (parent string, hosts []string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, discoverDepsMaxHARBytes+1))
	if err != nil {
		return "", nil, err
	}
	if len(raw) > discoverDepsMaxHARBytes {
		return "", nil, fmt.Errorf("HAR file %s exceeds %d bytes", path, discoverDepsMaxHARBytes)
	}

	var doc harDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", nil, fmt.Errorf("parse HAR %s: %w", path, err)
	}

	base := filepath.Base(path)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	if h, ok := normalizeFeedHost(stem); ok {
		parent = h
	} else {
		parent = "har:" + base
	}

	seen := make(map[string]bool)
	for _, entry := range doc.Log.Entries {
		if host, ok := extractHostFromRawRef(entry.Request.URL); ok {
			seen[host] = true
		}
	}
	hosts = make([]string, 0, len(seen))
	for h := range seen {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	return parent, hosts, nil
}

// --- Options, Candidate & Summary Types ---

type discoverDepsOptions struct {
	SeedsPath      string
	SeedsPaths     []string
	HARDir         string
	GeoIPPath      string
	CurrentGeosite string
	MaxSeeds       int
	SeedOffset     int
	Concurrency    int
	Timeout        time.Duration
	BudgetSeconds  int
	TopN           int
	OutJSONL       string
	ReportMD       string
	Now            func() time.Time
}

type depsPreCandidate struct {
	Domain      string
	Parents     map[string]bool
	SourceKinds map[string]bool
}

type depsVerifiedCandidate struct {
	Domain      string
	ParentCount int
	Parents     []string
	SourceKinds []string
	HasGeoIP    bool
	RUIPRatio   float64
	RUIPCount   int
	TotalIPs    int
	RUCDNCNAME  bool
	CNAME       string
}

type discoverDepsSummary struct {
	SeedsPath        string
	SeedsPaths       []string
	HARDir           string
	TotalUniqueSeeds int
	SeedOffset       int
	SelectedSeeds    int
	HARFilesLoaded   int
	HARErrors        int
	GeoIPPrefixes    int
	HasGeoIP         bool
	HTTPAttempted    int
	HTTPSucceeded    int
	HTTPErrors       int
	HTTPBudgetSkip   int
	RawExtractions   int
	FilteredSelf     int
	Filtered18TLD    int
	FilteredExcluded int
	FilteredCovered  int
	FilteredTracker  int
	UniquePreDNS     int
	DNSResolved      int
	DNSNoPublicIP    int
	DNSErrors        int
	DNSBudgetSkipped int
	FilteredCriteria int
	BudgetExceeded   bool
	FinalSelected    int
	TopCandidates    []depsVerifiedCandidate
}

// --- CLI Entry Point ---

func DiscoverDepsCommand(args []string, deps Deps) error {
	fs := flag.NewFlagSet("discover-deps", flag.ContinueOnError)
	var seedsPaths seedFileFlag
	fs.Var(&seedsPaths, "seeds", "repeatable path to seed sites file (local/ru.txt format or plain list of domains/URLs)")
	harDir := fs.String("har-dir", "", "optional directory containing .har files for local/manual import")
	geoipPath := fs.String("geoip", "", "optional path to geoip_RU.dat for ru_ip_ratio calculation")
	currentGeosite := fs.String("current-geosite", "", "optional path to current GeoSite DAT or text coverage list")
	maxSeeds := fs.Int("max-seeds", 400, "maximum number of unique seed sites to crawl (0 = unlimited)")
	seedOffset := fs.Int("seed-offset", -1, "explicit starting offset in sorted seeds (-1 = automatic weekly rotation)")
	concurrency := fs.Int("concurrency", 32, "number of concurrent HTTP/DNS workers")
	timeout := fs.Duration("timeout", 5*time.Second, "per-seed HTTP and per-domain DNS timeout")
	budgetSeconds := fs.Int("budget-seconds", 240, "soft total time budget in seconds (0 = unlimited)")
	topN := fs.Int("top-n", 200, "maximum candidates to emit")
	outJSONL := fs.String("out-jsonl", "", "path to output candidate JSONL (importedCandidate schema)")
	reportMD := fs.String("report-md", "", "optional path to markdown summary report")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || (len(seedsPaths) == 0 && *harDir == "") || *outJSONL == "" {
		return fmt.Errorf("usage: discover-deps [--seeds FILE ...] [--har-dir DIR] [--geoip PATH] [--current-geosite PATH] --out-jsonl FILE.jsonl [--report-md FILE.md] [options]")
	}
	if *maxSeeds < 0 {
		return fmt.Errorf("max-seeds must be >= 0")
	}
	if *concurrency < 1 || *concurrency > 512 {
		return fmt.Errorf("concurrency must be between 1 and 512")
	}
	if *timeout < 100*time.Millisecond || *timeout > 60*time.Second {
		return fmt.Errorf("timeout must be between 100ms and 60s")
	}
	if *budgetSeconds < 0 {
		return fmt.Errorf("budget-seconds must be >= 0")
	}
	if *topN < 1 {
		return fmt.Errorf("top-n must be >= 1")
	}

	inputs := append(append([]string(nil), seedsPaths...), *harDir, *geoipPath, *currentGeosite)
	if err := ensureOutputsDistinct([]string{*outJSONL, *reportMD}, inputs); err != nil {
		return err
	}

	var geoIP geoIPMatcher
	if *geoipPath != "" {
		loaded, err := loadGeoIPDAT(*geoipPath, "RU")
		if err != nil {
			return err
		}
		geoIP = loaded
	}

	opts := discoverDepsOptions{
		SeedsPaths:     append([]string(nil), seedsPaths...),
		HARDir:         *harDir,
		GeoIPPath:      *geoipPath,
		CurrentGeosite: *currentGeosite,
		MaxSeeds:       *maxSeeds,
		SeedOffset:     *seedOffset,
		Concurrency:    *concurrency,
		Timeout:        *timeout,
		BudgetSeconds:  *budgetSeconds,
		TopN:           *topN,
		OutJSONL:       *outJSONL,
		ReportMD:       *reportMD,
		Now:            time.Now,
	}

	fetcher := newNetDepsHTTPFetcher(*timeout, nil)
	resolver := newNetDepsDNSResolver()

	summary, err := runDiscoverDeps(deps, context.Background(), fetcher, resolver, geoIP, opts)
	if err != nil {
		return err
	}

	fmt.Printf("DISCOVER_DEPS seeds=%d http_ok=%d har_files=%d pre_dns=%d dns_ok=%d selected=%d out_jsonl=%s auto_direct=NO\n",
		summary.SelectedSeeds, summary.HTTPSucceeded, summary.HARFilesLoaded, summary.UniquePreDNS, summary.DNSResolved, summary.FinalSelected, *outJSONL)
	return nil
}

// --- Core Runner ---

func isSameSite(host, parentHost string) bool {
	if host == parentHost {
		return true
	}
	if parentHost == "" || strings.HasPrefix(parentHost, "har:") {
		return false
	}
	b1, err1 := publicsuffix.EffectiveTLDPlusOne(host)
	b2, err2 := publicsuffix.EffectiveTLDPlusOne(parentHost)
	return err1 == nil && err2 == nil && b1 != "" && b1 == b2
}

func runDiscoverDeps(deps Deps, ctx context.Context, fetcher depsHTTPFetcher, resolver depsDNSResolver, geoIP geoIPMatcher, opts discoverDepsOptions) (discoverDepsSummary, error) {
	seedPaths := effectiveSeedPaths(opts.SeedsPath, opts.SeedsPaths)
	var allSeeds []depsSeed
	if len(seedPaths) > 0 {
		var err error
		allSeeds, err = loadDepsSeedsFiles(seedPaths)
		if err != nil {
			return discoverDepsSummary{}, err
		}
	}

	var ru, block rules
	if opts.CurrentGeosite != "" {
		var err error
		ru, block, err = loadCurrentCoverage(opts.CurrentGeosite)
		if err != nil {
			return discoverDepsSummary{}, err
		}
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	selectedSeeds, offset := selectDepsSeeds(allSeeds, opts.MaxSeeds, opts.SeedOffset, nowFn())

	summary := discoverDepsSummary{
		SeedsPath:        strings.Join(seedPaths, ", "),
		SeedsPaths:       seedPaths,
		HARDir:           opts.HARDir,
		TotalUniqueSeeds: len(allSeeds),
		SeedOffset:       offset,
		SelectedSeeds:    len(selectedSeeds),
		HasGeoIP:         geoIP != nil,
	}
	if geoIP != nil {
		summary.GeoIPPrefixes = geoIP.PrefixCount()
	}

	budgetCtx := ctx
	var cancelBudget context.CancelFunc
	if opts.BudgetSeconds > 0 {
		budgetCtx, cancelBudget = context.WithTimeout(ctx, time.Duration(opts.BudgetSeconds)*time.Second)
		defer cancelBudget()
	}

	// Reserve up to 70% of budget for Phase 1 (HTTP crawling) so Phase 2 (DNS) has room.
	httpBudgetCtx := budgetCtx
	var cancelHTTPBudget context.CancelFunc
	if opts.BudgetSeconds > 0 {
		httpSeconds := (opts.BudgetSeconds * 7) / 10
		if httpSeconds < 1 {
			httpSeconds = 1
		}
		httpBudgetCtx, cancelHTTPBudget = context.WithTimeout(budgetCtx, time.Duration(httpSeconds)*time.Second)
		defer cancelHTTPBudget()
	}

	candidates := make(map[string]*depsPreCandidate)
	var mu sync.Mutex

	recordHostLocked := func(host, parent, sourceKind string) {
		summary.RawExtractions++
		if isSameSite(host, parent) {
			summary.FilteredSelf++
			return
		}
		if compactDiscoveryTarget(host) {
			summary.Filtered18TLD++
			return
		}
		if deps.Excluded(host) {
			summary.FilteredExcluded++
			return
		}
		if geosite.Covered(ru, host, false) || geosite.Covered(block, host, false) {
			summary.FilteredCovered++
			return
		}
		if isDepsGlobalTrackerOrCDN(host) {
			summary.FilteredTracker++
			return
		}
		rec, exists := candidates[host]
		if !exists {
			rec = &depsPreCandidate{
				Domain:      host,
				Parents:     make(map[string]bool),
				SourceKinds: make(map[string]bool),
			}
			candidates[host] = rec
		}
		if parent != "" {
			rec.Parents[parent] = true
		}
		rec.SourceKinds[sourceKind] = true
	}

	// Phase 1a: Parallel HTTP GET crawling of seed sites.
	if len(selectedSeeds) > 0 && fetcher != nil {
		workers := opts.Concurrency
		if workers < 1 {
			workers = 1
		}
		if workers > len(selectedSeeds) {
			workers = len(selectedSeeds)
		}
		jobs := make(chan depsSeed)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for seed := range jobs {
					if httpBudgetCtx.Err() != nil {
						mu.Lock()
						summary.HTTPBudgetSkip++
						summary.BudgetExceeded = true
						mu.Unlock()
						continue
					}
					reqCtx, cancel := context.WithTimeout(httpBudgetCtx, opts.Timeout)
					resp, err := fetcher.Fetch(reqCtx, seed.URL)
					cancel()

					if err != nil {
						mu.Lock()
						if httpBudgetCtx.Err() != nil {
							summary.HTTPBudgetSkip++
							summary.BudgetExceeded = true
						} else {
							summary.HTTPAttempted++
							summary.HTTPErrors++
						}
						mu.Unlock()
						continue
					}

					cspHosts := extractCSPHosts(resp.CSPHeaders)
					htmlHosts := extractHTMLHosts(resp.Body)

					mu.Lock()
					summary.HTTPAttempted++
					summary.HTTPSucceeded++
					for _, h := range cspHosts {
						recordHostLocked(h, seed.Host, "csp")
					}
					for _, h := range htmlHosts {
						recordHostLocked(h, seed.Host, "html")
					}
					mu.Unlock()
				}
			}()
		}

		for idx, seed := range selectedSeeds {
			if httpBudgetCtx.Err() != nil {
				mu.Lock()
				summary.HTTPBudgetSkip += len(selectedSeeds) - idx
				summary.BudgetExceeded = true
				mu.Unlock()
				break
			}
			select {
			case jobs <- seed:
			case <-httpBudgetCtx.Done():
				mu.Lock()
				summary.HTTPBudgetSkip += len(selectedSeeds) - idx
				summary.BudgetExceeded = true
				mu.Unlock()
				goto doneHTTPDispatch
			}
		}
	doneHTTPDispatch:
		close(jobs)
		wg.Wait()
	}

	// Phase 1b: Optional local .har directory import.
	if opts.HARDir != "" {
		entries, err := os.ReadDir(opts.HARDir)
		if err != nil {
			return discoverDepsSummary{}, err
		}
		var harFiles []string
		for _, e := range entries {
			if !e.IsDir() && strings.EqualFold(filepath.Ext(e.Name()), ".har") {
				harFiles = append(harFiles, filepath.Join(opts.HARDir, e.Name()))
			}
		}
		sort.Strings(harFiles)
		for _, hf := range harFiles {
			parent, hosts, err := parseHARFile(hf)
			if err != nil {
				summary.HARErrors++
				continue
			}
			summary.HARFilesLoaded++
			for _, h := range hosts {
				recordHostLocked(h, parent, "har")
			}
		}
	}

	// Sort pre-DNS queue so multi-parent hosts are prioritized first.
	queue := make([]*depsPreCandidate, 0, len(candidates))
	for _, c := range candidates {
		queue = append(queue, c)
	}
	sort.Slice(queue, func(i, j int) bool {
		if len(queue[i].Parents) != len(queue[j].Parents) {
			return len(queue[i].Parents) > len(queue[j].Parents)
		}
		return queue[i].Domain < queue[j].Domain
	})
	summary.UniquePreDNS = len(queue)

	// Phase 2: Parallel DNS + GeoIP + RU CDN CNAME verification.
	dnsWorkers := opts.Concurrency
	if dnsWorkers < 1 {
		dnsWorkers = 1
	}
	if len(queue) > 0 && dnsWorkers > len(queue) {
		dnsWorkers = len(queue)
	}
	dnsJobs := make(chan *depsPreCandidate)
	var verified []depsVerifiedCandidate
	var dnsWG sync.WaitGroup
	for i := 0; i < dnsWorkers; i++ {
		dnsWG.Add(1)
		go func() {
			defer dnsWG.Done()
			for item := range dnsJobs {
				if budgetCtx.Err() != nil {
					mu.Lock()
					summary.DNSBudgetSkipped++
					summary.BudgetExceeded = true
					mu.Unlock()
					continue
				}
				dnsCtx, cancel := context.WithTimeout(budgetCtx, opts.Timeout)
				res := resolver.Resolve(dnsCtx, item.Domain)
				cancel()

				// Filter bogons defensively.
				seenIP := make(map[netip.Addr]bool, len(res.IPs))
				publicIPs := make([]netip.Addr, 0, len(res.IPs))
				for _, ip := range res.IPs {
					u := ip.Unmap()
					if common.PublicASNIP(u) && !seenIP[u] {
						seenIP[u] = true
						publicIPs = append(publicIPs, u)
					}
				}

				ruCDN := false
				matchedCNAME := ""
				for _, cn := range res.CNAMEs {
					if isCruxRUCDN(cn) {
						ruCDN = true
						if matchedCNAME == "" {
							matchedCNAME = cn
						}
					}
				}

				if len(publicIPs) == 0 && !ruCDN {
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

				ruCount := 0
				ruRatio := 0.0
				if geoIP != nil && len(publicIPs) > 0 {
					for _, ip := range publicIPs {
						if geoIP.Contains(ip) {
							ruCount++
						}
					}
					ruRatio = float64(ruCount) / float64(len(publicIPs))
				}

				parentList := sortedCandidateSet(item.Parents)
				parentCount := len(parentList)
				if len(parentList) > discoverDepsMaxParents {
					parentList = parentList[:discoverDepsMaxParents]
				}
				sourceKinds := sortedCandidateSet(item.SourceKinds)

				// Keep only hosts where ru_ip_ratio > 0 OR ru_cdn_cname == true.
				if !(ruRatio > 0 || ruCDN) {
					mu.Lock()
					summary.DNSResolved++
					summary.FilteredCriteria++
					mu.Unlock()
					continue
				}

				mu.Lock()
				summary.DNSResolved++
				verified = append(verified, depsVerifiedCandidate{
					Domain:      item.Domain,
					ParentCount: parentCount,
					Parents:     parentList,
					SourceKinds: sourceKinds,
					HasGeoIP:    geoIP != nil,
					RUIPRatio:   ruRatio,
					RUIPCount:   ruCount,
					TotalIPs:    len(publicIPs),
					RUCDNCNAME:  ruCDN,
					CNAME:       matchedCNAME,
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
			mu.Unlock()
			break
		}
		select {
		case dnsJobs <- item:
		case <-budgetCtx.Done():
			mu.Lock()
			summary.DNSBudgetSkipped += len(queue) - idx
			summary.BudgetExceeded = true
			mu.Unlock()
			goto doneDepsDNSDispatch
		}
	}
doneDepsDNSDispatch:
	close(dnsJobs)
	dnsWG.Wait()

	// Sort by ru_ip_ratio DESC, parent_count DESC, domain ASC.
	sort.Slice(verified, func(i, j int) bool {
		if verified[i].RUIPRatio != verified[j].RUIPRatio {
			return verified[i].RUIPRatio > verified[j].RUIPRatio
		}
		if verified[i].ParentCount != verified[j].ParentCount {
			return verified[i].ParentCount > verified[j].ParentCount
		}
		return verified[i].Domain < verified[j].Domain
	})

	if opts.TopN > 0 && len(verified) > opts.TopN {
		verified = verified[:opts.TopN]
	}
	summary.FinalSelected = len(verified)
	summary.TopCandidates = verified

	if err := writeDiscoverDepsJSONL(opts.OutJSONL, verified); err != nil {
		return summary, err
	}
	if opts.ReportMD != "" {
		if err := writeDiscoverDepsReport(opts.ReportMD, summary); err != nil {
			return summary, err
		}
	}
	return summary, nil
}

// --- Output Writers ---

func formatDepsEvidence(c depsVerifiedCandidate) string {
	ratioStr := "n/a"
	if c.HasGeoIP {
		ratioStr = fmt.Sprintf("%.2f", c.RUIPRatio)
	}
	parentsStr := strings.Join(c.Parents, ",")
	if parentsStr == "" {
		parentsStr = "none"
	}
	kindStr := strings.Join(c.SourceKinds, ",")
	if kindStr == "" {
		kindStr = "unknown"
	}
	ev := fmt.Sprintf("rule_hint=full parent_count=%d parents=%s source_kind=%s ru_ip_ratio=%s",
		c.ParentCount, parentsStr, kindStr, ratioStr)
	if c.RUCDNCNAME {
		ev += fmt.Sprintf(" ru_cdn_cname=true cname=%s", c.CNAME)
	}
	return ev
}

func writeDiscoverDepsJSONL(path string, candidates []depsVerifiedCandidate) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".discover-deps-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)

	bw := bufio.NewWriter(f)
	for _, c := range candidates {
		rec := importedCandidate{
			Domain:   c.Domain,
			Source:   "discover-deps",
			AppID:    "",
			Evidence: formatDepsEvidence(c),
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

func writeDiscoverDepsReport(path string, summary discoverDepsSummary) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintln(&b, "# CSP / HTML / HAR Dependency Discovery Report")
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "Audit-only output compatible with `geosite-delta import-candidates` (`rule_hint=full`). No rules or DAT files were modified.")
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "## Totals")
	fmt.Fprintln(&b, "")
	seedPaths := summary.SeedsPaths
	if len(seedPaths) == 0 && summary.SeedsPath != "" {
		seedPaths = []string{summary.SeedsPath}
	}
	if len(seedPaths) > 1 {
		fmt.Fprintf(&b, "- Seed files (%d): %s\n", len(seedPaths), formatSeedPathsMarkdown(seedPaths))
		fmt.Fprintf(&b, "- Unique seeds loaded from all files: **%d** (selected: **%d**, offset: **%d**)\n",
			summary.TotalUniqueSeeds, summary.SelectedSeeds, summary.SeedOffset)
	} else if len(seedPaths) == 1 {
		fmt.Fprintf(&b, "- Seed file: `%s` (unique loaded from all files: **%d**, selected: **%d**, offset: **%d**)\n",
			safeMarkdown(seedPaths[0]), summary.TotalUniqueSeeds, summary.SelectedSeeds, summary.SeedOffset)
	}
	if summary.HARDir != "" {
		fmt.Fprintf(&b, "- HAR directory: `%s` (loaded: **%d**, errors: **%d**)\n",
			safeMarkdown(summary.HARDir), summary.HARFilesLoaded, summary.HARErrors)
	}
	if summary.HasGeoIP {
		fmt.Fprintf(&b, "- GeoIP RU prefixes loaded: **%d**\n", summary.GeoIPPrefixes)
	} else {
		fmt.Fprintln(&b, "- GeoIP RU prefixes loaded: **0** (not provided)")
	}
	fmt.Fprintf(&b, "- HTTP GET probes attempted: **%d** (succeeded: **%d**, errors: **%d**)\n",
		summary.HTTPAttempted, summary.HTTPSucceeded, summary.HTTPErrors)
	fmt.Fprintf(&b, "- Raw external host extractions: **%d**\n", summary.RawExtractions)
	fmt.Fprintf(&b, "- Filtered same-site/self: **%d**\n", summary.FilteredSelf)
	fmt.Fprintf(&b, "- Filtered by 18 compact RU-family TLDs: **%d**\n", summary.Filtered18TLD)
	fmt.Fprintf(&b, "- Filtered by project exclusions: **%d**\n", summary.FilteredExcluded)
	fmt.Fprintf(&b, "- Already covered by current geosite: **%d**\n", summary.FilteredCovered)
	fmt.Fprintf(&b, "- Filtered global trackers/CDNs: **%d**\n", summary.FilteredTracker)
	fmt.Fprintf(&b, "- Unique hosts queued for DNS: **%d**\n", summary.UniquePreDNS)
	fmt.Fprintf(&b, "- DNS resolved: **%d** (no public IP: **%d**, errors: **%d**, dropped by RU IP/CDN criteria: **%d**)\n",
		summary.DNSResolved, summary.DNSNoPublicIP, summary.DNSErrors, summary.FilteredCriteria)
	if summary.BudgetExceeded {
		fmt.Fprintf(&b, "- Soft time budget reached (HTTP skipped: **%d**, DNS skipped: **%d**)\n",
			summary.HTTPBudgetSkip, summary.DNSBudgetSkipped)
	}
	fmt.Fprintf(&b, "- Final selected top-N candidates: **%d**\n", summary.FinalSelected)

	if len(summary.TopCandidates) > 0 {
		limit := len(summary.TopCandidates)
		if limit > 30 {
			limit = 30
		}
		fmt.Fprintln(&b, "")
		fmt.Fprintf(&b, "## Top %d candidates preview\n\n", limit)
		fmt.Fprintln(&b, "| Domain | Parents | Source | RU IP ratio | RU CDN CNAME |")
		fmt.Fprintln(&b, "|---|---:|---|---:|---|")
		for _, c := range summary.TopCandidates[:limit] {
			ratioStr := "n/a"
			if c.HasGeoIP {
				ratioStr = fmt.Sprintf("%.2f (%d/%d)", c.RUIPRatio, c.RUIPCount, c.TotalIPs)
			}
			cdnStr := "no"
			if c.RUCDNCNAME {
				cdnStr = fmt.Sprintf("yes (`%s`)", safeMarkdown(c.CNAME))
			}
			fmt.Fprintf(&b, "| `%s` | %d (`%s`) | `%s` | %s | %s |\n",
				safeMarkdown(c.Domain), c.ParentCount, safeMarkdown(strings.Join(c.Parents, ",")),
				safeMarkdown(strings.Join(c.SourceKinds, ",")), ratioStr, cdnStr)
		}
	}

	return os.WriteFile(path, []byte(b.String()), 0644)
}
