package discovery

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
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
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"golang.org/x/net/publicsuffix"
)

const (
	discoverApkDefaultBaseURL        = "https://backapi.rustore.ru"
	discoverApkDefaultVerCode        = "110802"
	discoverApkDefaultUserAgent      = "RuStore/1.108.0.2 (Android 14; arm64-v8a)"
	discoverApkDefaultRequestDelayMS = 500
	discoverApkMaxEntryBytes         = 32 << 20 // 32 MiB per file inside ZIP
	discoverApkCircuitBreakerLimit   = 5
	discoverApkMaxAppsInEvidence     = 5
)

var discoverApkDefault429Backoffs = []time.Duration{
	2 * time.Second,
	5 * time.Second,
}

var (
	apkURLRegex = regexp.MustCompile(`https?://([a-zA-Z0-9][a-zA-Z0-9.-]{1,251}\.[a-zA-Z]{2,63})(?:[:/\s"'<>?#\\]|$)`)
)

// Artifact domains and file-extension-like suffixes that appear in Android
// manifests, XML schemas, and DEX string pools.
var apkArtifactDomains = strings.Fields(
	"android.com schemas.android.com w3.org apache.org ietf.org example.com " +
		"xml.org xmlpull.org schema.org purl.org iana.org oasis-open.org",
)

var apkArtifactExtensions = map[string]bool{
	"java":   true,
	"class":  true,
	"xml":    true,
	"png":    true,
	"so":     true,
	"kt":     true,
	"dex":    true,
	"apk":    true,
	"jar":    true,
	"json":   true,
	"txt":    true,
	"jpg":    true,
	"jpeg":   true,
	"gif":    true,
	"webp":   true,
	"svg":    true,
	"css":    true,
	"js":     true,
	"html":   true,
	"htm":    true,
	"ttf":    true,
	"otf":    true,
	"woff":   true,
	"mp3":    true,
	"mp4":    true,
	"wav":    true,
	"gradle": true,
	"pro":    true,
	"zip":    true,
}

// Mobile SDK and third-party global infrastructure stop-list.
var apkMobileSDKStopList = strings.Fields(
	"googleapis.com google.com gstatic.com firebaseio.com firebase.com " +
		"crashlytics.com app-measurement.com appsflyer.com adjust.com amplitude.com " +
		"facebook.com fbcdn.net sentry.io onesignal.com branch.io " +
		"huawei.com hicloud.com unity3d.com applovin.com vungle.com ironsrc.com " +
		"cloudflare.com amazonaws.com akamaized.net fastly.net",
)

func isApkArtifactOrSDK(host string) bool {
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
	if candidateSuffix(host, apkMobileSDKStopList) {
		return true
	}
	return false
}

// --- Package List & State Persistence ---

func loadApkPackagesFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var pkgs []string
	seen := make(map[string]bool)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 65536), 4<<20)
	for sc.Scan() {
		line := strings.TrimPrefix(sc.Text(), "\uFEFF")
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		pkg := strings.TrimSpace(line)
		if pkg == "" || seen[pkg] {
			continue
		}
		seen[pkg] = true
		pkgs = append(pkgs, pkg)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return pkgs, nil
}

func loadApkScanState(path string) (map[string]int64, error) {
	state := make(map[string]int64)
	if path == "" {
		return state, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return state, nil
		}
		return nil, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return state, nil
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, fmt.Errorf("parse state %s: %w", path, err)
	}
	if state == nil {
		state = make(map[string]int64)
	}
	return state, nil
}

// Publish state only after the result file is committed and verification completed.
func finalizeApkScanState(writeResults func() error, path string, state, pending map[string]int64, complete bool) error {
	if err := writeResults(); err != nil {
		return err
	}
	if path == "" || !complete || len(pending) == 0 {
		return nil
	}
	next := make(map[string]int64, len(state)+len(pending))
	for pkg, version := range state {
		next[pkg] = version
	}
	for pkg, version := range pending {
		next[pkg] = version
	}
	if err := saveApkScanState(path, next); err != nil {
		return err
	}
	for pkg, version := range pending {
		state[pkg] = version
	}
	return nil
}

func saveApkScanState(path string, state map[string]int64) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	f, err := os.CreateTemp(filepath.Dir(path), ".rustore-state-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)

	if _, err := f.Write(data); err != nil {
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

// --- RuStore API Client ---

type rustoreHTTPStatusError struct {
	StatusCode int
	Endpoint   string
	Retries    int
}

func (e *rustoreHTTPStatusError) Error() string {
	if e.Retries > 0 {
		return fmt.Sprintf("RuStore API %s returned HTTP %d (after %d retries)", e.Endpoint, e.StatusCode, e.Retries)
	}
	return fmt.Sprintf("RuStore API %s returned HTTP %d", e.Endpoint, e.StatusCode)
}

func isRustoreRateLimitOrForbidden(err error) bool {
	var se *rustoreHTTPStatusError
	if errors.As(err, &se) {
		return se.StatusCode == http.StatusForbidden || se.StatusCode == http.StatusTooManyRequests
	}
	return false
}

type rustoreClient struct {
	baseURL       string
	verCode       string
	userAgent     string
	requestDelay  time.Duration
	retryBackoffs []time.Duration
	sleepFn       func(ctx context.Context, d time.Duration) error
	client        *http.Client
	dlClient      *http.Client

	mu           sync.Mutex
	lastRequest  time.Time
	totalRetries int
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func parseRetryAfterHeader(val string, now time.Time) (time.Duration, bool) {
	val = strings.TrimSpace(val)
	if val == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(val); err == nil {
		if secs > 0 {
			return time.Duration(secs) * time.Second, true
		}
		return 0, false
	}
	if ts, err := http.ParseTime(val); err == nil {
		if d := ts.Sub(now); d > 0 {
			return d, true
		}
	}
	return 0, false
}

func newRustoreClient(baseURL, verCode string, apiTimeout time.Duration, transport http.RoundTripper) *rustoreClient {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = discoverApkDefaultBaseURL
	}
	vc := strings.TrimSpace(verCode)
	if vc == "" {
		vc = discoverApkDefaultVerCode
	}
	apiClient := &http.Client{
		Timeout:   apiTimeout,
		Transport: transport,
	}
	// APK downloads can take longer than an API call; rely on request context deadline.
	dlClient := &http.Client{
		Transport: transport,
	}
	backoffs := append([]time.Duration(nil), discoverApkDefault429Backoffs...)
	return &rustoreClient{
		baseURL:       base,
		verCode:       vc,
		userAgent:     discoverApkDefaultUserAgent,
		retryBackoffs: backoffs,
		sleepFn:       sleepWithContext,
		client:        apiClient,
		dlClient:      dlClient,
	}
}

func (c *rustoreClient) sleep(ctx context.Context, d time.Duration) error {
	if c.sleepFn != nil {
		return c.sleepFn(ctx, d)
	}
	return sleepWithContext(ctx, d)
}

func (c *rustoreClient) pace(ctx context.Context) error {
	c.mu.Lock()
	delay := c.requestDelay
	last := c.lastRequest
	c.mu.Unlock()

	if delay > 0 && !last.IsZero() {
		if wait := delay - time.Since(last); wait > 0 {
			if err := c.sleep(ctx, wait); err != nil {
				return err
			}
		}
	}

	c.mu.Lock()
	c.lastRequest = time.Now()
	c.mu.Unlock()
	return nil
}

func (c *rustoreClient) total429Retries() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.totalRetries
}

func (c *rustoreClient) setHeaders(req *http.Request) {
	ua := c.userAgent
	if ua == "" {
		ua = discoverApkDefaultUserAgent
	}
	req.Header.Set("ruStoreVerCode", c.verCode)
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", ua)
}

func (c *rustoreClient) doJSON(ctx context.Context, method, endpoint string, body any) ([]byte, error) {
	var bodyBytes []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		bodyBytes = b
	}

	backoffs := c.retryBackoffs
	retries := 0
	for attempt := 0; ; attempt++ {
		if err := c.pace(ctx); err != nil {
			return nil, err
		}

		var reqBody io.Reader
		if bodyBytes != nil {
			reqBody = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.baseURL+endpoint, reqBody)
		if err != nil {
			return nil, err
		}
		c.setHeaders(req)

		resp, err := c.client.Do(req)
		if err != nil {
			return nil, err
		}

		if resp.StatusCode == http.StatusOK {
			data, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
			resp.Body.Close()
			return data, readErr
		}

		statusCode := resp.StatusCode
		retryAfterHeader := resp.Header.Get("Retry-After")
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()

		if statusCode == http.StatusTooManyRequests && attempt < len(backoffs) {
			wait := backoffs[attempt]
			if ra, ok := parseRetryAfterHeader(retryAfterHeader, time.Now()); ok {
				wait = ra
			}
			retries++
			c.mu.Lock()
			c.totalRetries++
			c.mu.Unlock()
			if err := c.sleep(ctx, wait); err != nil {
				return nil, err
			}
			continue
		}

		return nil, &rustoreHTTPStatusError{
			StatusCode: statusCode,
			Endpoint:   endpoint,
			Retries:    retries,
		}
	}
}

func (c *rustoreClient) searchApps(ctx context.Context, query string, maxResults int) ([]string, error) {
	endpoint := fmt.Sprintf("/applicationData/apps?pageSize=5&pageNumber=0&query=%s", url.QueryEscape(query))
	raw, err := c.doJSON(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}

	var resp struct {
		Code string `json:"code"`
		Body struct {
			Content []struct {
				PackageName string `json:"packageName"`
			} `json:"content"`
		} `json:"body"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("parse RuStore search response: %w", err)
	}

	var out []string
	seen := make(map[string]bool)
	for _, item := range resp.Body.Content {
		pkg := strings.TrimSpace(item.PackageName)
		if pkg == "" || seen[pkg] {
			continue
		}
		seen[pkg] = true
		out = append(out, pkg)
		if maxResults > 0 && len(out) >= maxResults {
			break
		}
	}
	return out, nil
}

type rustoreAppInfo struct {
	AppID       int64
	VersionCode int64
	PackageName string
}

func (c *rustoreClient) overallInfo(ctx context.Context, pkg string) (rustoreAppInfo, error) {
	endpoint := "/applicationData/overallInfo/" + url.PathEscape(pkg)
	raw, err := c.doJSON(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return rustoreAppInfo{}, err
	}

	var resp struct {
		Code string `json:"code"`
		Body struct {
			AppID       int64  `json:"appId"`
			VersionCode int64  `json:"versionCode"`
			PackageName string `json:"packageName"`
		} `json:"body"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return rustoreAppInfo{}, fmt.Errorf("parse RuStore overallInfo for %s: %w", pkg, err)
	}
	if resp.Body.AppID <= 0 {
		return rustoreAppInfo{}, fmt.Errorf("RuStore overallInfo for %s returned empty appId", pkg)
	}
	return rustoreAppInfo{
		AppID:       resp.Body.AppID,
		VersionCode: resp.Body.VersionCode,
		PackageName: resp.Body.PackageName,
	}, nil
}

type rustoreDownloadLink struct {
	URL  string
	Size int64
}

func (c *rustoreClient) getDownloadLinkV2(ctx context.Context, appID int64) (rustoreDownloadLink, error) {
	payload := map[string]any{
		"appId":         appID,
		"firstInstall":  true,
		"screenDensity": 480,
		"sdkVersion":    34,
		"withoutSplits": true,
		"supportedAbis": []string{"arm64-v8a"},
	}
	raw, err := c.doJSON(ctx, http.MethodPost, "/applicationData/v2/download-link", payload)
	if err != nil {
		return rustoreDownloadLink{}, err
	}

	var resp struct {
		Code string `json:"code"`
		Body struct {
			ApkURL       string `json:"apkUrl"`
			FileSize     int64  `json:"fileSize"`
			Size         int64  `json:"size"`
			DownloadURLs []struct {
				URL  string `json:"url"`
				Size int64  `json:"size"`
			} `json:"downloadUrls"`
		} `json:"body"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return rustoreDownloadLink{}, fmt.Errorf("parse RuStore v2 download-link: %w", err)
	}
	for _, entry := range resp.Body.DownloadURLs {
		u := strings.TrimSpace(entry.URL)
		if u != "" {
			return rustoreDownloadLink{URL: u, Size: entry.Size}, nil
		}
	}
	if u := strings.TrimSpace(resp.Body.ApkURL); u != "" {
		sz := resp.Body.Size
		if sz <= 0 {
			sz = resp.Body.FileSize
		}
		return rustoreDownloadLink{URL: u, Size: sz}, nil
	}
	return rustoreDownloadLink{}, nil
}

func (c *rustoreClient) getDownloadLinkV1(ctx context.Context, appID int64) (rustoreDownloadLink, error) {
	payload := map[string]any{
		"appId":        appID,
		"firstInstall": true,
	}
	raw, err := c.doJSON(ctx, http.MethodPost, "/applicationData/download-link", payload)
	if err != nil {
		return rustoreDownloadLink{}, err
	}

	var resp struct {
		Code string `json:"code"`
		Body struct {
			ApkURL       string `json:"apkUrl"`
			FileSize     int64  `json:"fileSize"`
			Size         int64  `json:"size"`
			DownloadURLs []struct {
				URL  string `json:"url"`
				Size int64  `json:"size"`
			} `json:"downloadUrls"`
		} `json:"body"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return rustoreDownloadLink{}, fmt.Errorf("parse RuStore v1 download-link: %w", err)
	}
	if u := strings.TrimSpace(resp.Body.ApkURL); u != "" {
		sz := resp.Body.Size
		if sz <= 0 {
			sz = resp.Body.FileSize
		}
		return rustoreDownloadLink{URL: u, Size: sz}, nil
	}
	for _, entry := range resp.Body.DownloadURLs {
		u := strings.TrimSpace(entry.URL)
		if u != "" {
			return rustoreDownloadLink{URL: u, Size: entry.Size}, nil
		}
	}
	return rustoreDownloadLink{}, nil
}

var errApkTooLarge = errors.New("apk exceeds max-apk-mb limit")

func (c *rustoreClient) downloadAPKToTemp(ctx context.Context, dlURL string, maxBytes int64) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return "", err
	}
	ua := c.userAgent
	if ua == "" {
		ua = discoverApkDefaultUserAgent
	}
	req.Header.Set("User-Agent", ua)

	resp, err := c.dlClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", &rustoreHTTPStatusError{StatusCode: resp.StatusCode, Endpoint: "apk-download"}
	}
	if maxBytes > 0 && resp.ContentLength > maxBytes {
		return "", errApkTooLarge
	}

	f, err := os.CreateTemp("", "geosite-discover-apk-*.apk")
	if err != nil {
		return "", err
	}
	tmpPath := f.Name()

	var r io.Reader = resp.Body
	if maxBytes > 0 {
		r = io.LimitReader(resp.Body, maxBytes+1)
	}
	n, copyErr := io.Copy(f, r)
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return "", copyErr
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return "", closeErr
	}
	if maxBytes > 0 && n > maxBytes {
		_ = os.Remove(tmpPath)
		return "", errApkTooLarge
	}
	return tmpPath, nil
}

// --- Pure-Go APK / XAPK / APKS Parser ---

type apkExtractedHost struct {
	Host       string
	SourceKind string // "nsc", "dex", "asset"
}

func parseAPKArchiveFile(path string) ([]apkExtractedHost, error) {
	return parseAPKArchiveFileDepth(path, 0)
}

func parseAPKArchiveFileDepth(path string, depth int) ([]apkExtractedHost, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer zr.Close()

	seen := make(map[string]map[string]bool) // host -> set of source kinds
	addHost := func(host, kind string) {
		if host == "" {
			return
		}
		if seen[host] == nil {
			seen[host] = make(map[string]bool)
		}
		seen[host][kind] = true
	}

	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		lowerName := strings.ToLower(strings.ReplaceAll(f.Name, "\\", "/"))

		// Nested .apk inside .xapk / .apks bundles (max 1 level deep).
		if depth == 0 && strings.HasSuffix(lowerName, ".apk") {
			if err := scanNestedAPK(f, addHost); err != nil {
				continue
			}
			continue
		}

		switch {
		case isNetworkSecurityConfigPath(lowerName):
			data, err := readZipEntryLimited(f, discoverApkMaxEntryBytes)
			if err != nil {
				continue
			}
			for _, h := range extractHostsFromNetworkSecurityConfig(data) {
				addHost(h, "nsc")
			}

		case isDexPath(lowerName):
			data, err := readZipEntryLimited(f, discoverApkMaxEntryBytes)
			if err != nil {
				continue
			}
			for _, h := range extractHostsFromURLBytes(data) {
				addHost(h, "dex")
			}

		case isAssetJSONPath(lowerName):
			data, err := readZipEntryLimited(f, discoverApkMaxEntryBytes)
			if err != nil {
				continue
			}
			for _, h := range extractHostsFromURLBytes(data) {
				addHost(h, "asset")
			}
		}
	}

	var out []apkExtractedHost
	for host, kinds := range seen {
		for _, k := range sortedCandidateSet(kinds) {
			out = append(out, apkExtractedHost{Host: host, SourceKind: k})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].SourceKind < out[j].SourceKind
	})
	return out, nil
}

func scanNestedAPK(f *zip.File, addHost func(host, kind string)) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	tmp, err := os.CreateTemp("", "geosite-nested-apk-*.apk")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	// Cap nested APK extraction at 300 MiB defensively.
	const maxNestedBytes = 300 << 20
	if _, err := io.Copy(tmp, io.LimitReader(rc, maxNestedBytes)); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	extracted, err := parseAPKArchiveFileDepth(tmpPath, 1)
	if err != nil {
		return err
	}
	for _, item := range extracted {
		addHost(item.Host, item.SourceKind)
	}
	return nil
}

func isNetworkSecurityConfigPath(lowerName string) bool {
	return strings.HasPrefix(lowerName, "res/xml/network_security_config") && strings.HasSuffix(lowerName, ".xml")
}

func isDexPath(lowerName string) bool {
	if strings.Contains(lowerName, "/") {
		return false
	}
	return strings.HasPrefix(lowerName, "classes") && strings.HasSuffix(lowerName, ".dex")
}

func isAssetJSONPath(lowerName string) bool {
	return strings.HasPrefix(lowerName, "assets/") && strings.HasSuffix(lowerName, ".json")
}

func readZipEntryLimited(f *zip.File, limit int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, limit))
}

func extractHostsFromNetworkSecurityConfig(data []byte) []string {
	seen := make(map[string]bool)
	addCandidate := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if host, ok := normalizeFeedHost(raw); ok {
			seen[host] = true
		}
	}

	// 1. Try standard plaintext XML parsing (<domain>...</domain>).
	dec := xml.NewDecoder(bytes.NewReader(data))
	inDomain := false
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if strings.EqualFold(t.Name.Local, "domain") {
				inDomain = true
			}
		case xml.EndElement:
			if strings.EqualFold(t.Name.Local, "domain") {
				inDomain = false
			}
		case xml.CharData:
			if inDomain {
				addCandidate(string(t))
			}
		}
	}

	// 2. Binary Android AXML (or fallback): extract ASCII and UTF-16LE host strings.
	for _, s := range extractASCIIHostTokens(data) {
		addCandidate(s)
	}
	for _, s := range extractUTF16LEHostTokens(data) {
		addCandidate(s)
	}
	// Also extract any URLs embedded in XML/AXML.
	for _, h := range extractHostsFromURLBytes(data) {
		seen[h] = true
	}

	return sortedCandidateSet(seen)
}

func isDomainTokenByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '-'
}

func extractASCIIHostTokens(data []byte) []string {
	var out []string
	n := len(data)
	i := 0
	for i < n {
		if !isDomainTokenByte(data[i]) {
			i++
			continue
		}
		start := i
		hasDot := false
		for i < n && isDomainTokenByte(data[i]) {
			if data[i] == '.' {
				hasDot = true
			}
			i++
		}
		length := i - start
		if hasDot && length >= 4 && length <= 253 {
			tok := strings.Trim(string(data[start:i]), ".-")
			if strings.Contains(tok, ".") {
				out = append(out, tok)
			}
		}
	}
	return out
}

func extractUTF16LEHostTokens(data []byte) []string {
	var out []string
	// Scan both even and odd alignments since AXML string pools may be 2-byte aligned at any offset.
	for align := 0; align <= 1; align++ {
		var u16 []uint16
		flush := func() {
			if len(u16) >= 4 && len(u16) <= 253 {
				s := string(utf16.Decode(u16))
				tok := strings.Trim(s, ".-")
				if strings.Contains(tok, ".") {
					out = append(out, tok)
				}
			}
			u16 = u16[:0]
		}
		for i := align; i+1 < len(data); i += 2 {
			lo, hi := data[i], data[i+1]
			if hi == 0 && isDomainTokenByte(lo) {
				u16 = append(u16, uint16(lo))
			} else {
				flush()
			}
		}
		flush()
	}
	return out
}

func extractHostsFromURLBytes(data []byte) []string {
	seen := make(map[string]bool)
	matches := apkURLRegex.FindAllSubmatch(data, -1)
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		rawHost := string(m[1])
		if host, ok := normalizeFeedHost(rawHost); ok {
			seen[host] = true
		}
	}
	return sortedCandidateSet(seen)
}

// --- Options, Candidate & Summary Types ---

type discoverApkOptions struct {
	PackagesPath   string
	RustoreQueries []string
	MaxPerQuery    int
	ApkDir         string
	RustoreBaseURL string
	RustoreVerCode string
	StatePath      string
	MaxApps        int
	MaxApkMB       int
	GeoIPPath      string
	CurrentGeosite string
	Concurrency    int
	APITimeout     time.Duration
	RequestDelay   time.Duration
	DNSTimeout     time.Duration
	BudgetSeconds  int
	TopN           int
	OutJSONL       string
	ReportMD       string
}

type apkPreCandidate struct {
	Domain      string
	Apps        map[string]bool
	SourceKinds map[string]bool
}

type apkVerifiedCandidate struct {
	Domain      string
	AppCount    int
	Apps        []string
	PrimaryApp  string
	SourceKinds []string
	HasNSC      bool
	HasGeoIP    bool
	RUIPRatio   float64
	RUIPCount   int
	TotalIPs    int
	RUCDNCNAME  bool
	CNAME       string
}

type rustoreHTTPErrorSummary struct {
	Endpoint   string
	StatusCode int
	Count      int
	Retries    int
}

type discoverApkSummary struct {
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
	GeoIPPrefixes           int
	HasGeoIP                bool
	RawExtractions          int
	Filtered18TLD           int
	FilteredExcluded        int
	FilteredCovered         int
	FilteredArtifactSDK     int
	UniquePreDNS            int
	DNSResolved             int
	DNSNoPublicIP           int
	DNSErrors               int
	DNSBudgetSkipped        int
	FilteredCriteria        int
	FinalSelected           int
	TopCandidates           []apkVerifiedCandidate
}

// --- CLI Entry Point ---

func DiscoverApkCommand(args []string, deps Deps) error {
	fs := flag.NewFlagSet("discover-apk", flag.ContinueOnError)
	packagesPath := fs.String("packages", "", "path to file with RuStore packageName list (one per line, # comments supported)")
	rustoreQueriesRaw := fs.String("rustore-queries", "", "optional comma-separated list of app names to query in RuStore")
	maxPerQuery := fs.Int("max-per-query", 1, "maximum apps to take per --rustore-queries entry")
	apkDir := fs.String("apk-dir", "", "optional directory with local .apk/.xapk/.apks files (offline mode)")
	rustoreBaseURL := fs.String("rustore-base-url", discoverApkDefaultBaseURL, "RuStore API base URL")
	rustoreVerCode := fs.String("rustore-ver-code", discoverApkDefaultVerCode, "ruStoreVerCode HTTP header value")
	statePath := fs.String("state", "", "optional JSON state file storing packageName -> versionCode")
	maxApps := fs.Int("max-apps", 25, "maximum new/updated APKs to download per run (0 = unlimited)")
	maxApkMB := fs.Int("max-apk-mb", 300, "maximum APK size in MiB")
	geoipPath := fs.String("geoip", "", "optional path to geoip_RU.dat for ru_ip_ratio calculation")
	currentGeosite := fs.String("current-geosite", "", "optional path to current GeoSite DAT or text coverage list")
	concurrency := fs.Int("concurrency", 32, "number of concurrent DNS workers")
	timeout := fs.Duration("timeout", 20*time.Second, "RuStore API HTTP timeout")
	requestDelayMs := fs.Int("request-delay-ms", discoverApkDefaultRequestDelayMS, "delay in milliseconds between consecutive RuStore API requests")
	dnsTimeout := fs.Duration("dns-timeout", 4*time.Second, "per-domain DNS lookup timeout")
	budgetSeconds := fs.Int("budget-seconds", 300, "soft total time budget in seconds (0 = unlimited)")
	topN := fs.Int("top-n", 200, "maximum candidates to emit")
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
		return fmt.Errorf("usage: discover-apk [--packages FILE] [--rustore-queries LIST] [--apk-dir DIR] --out-jsonl FILE.jsonl [options]")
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

	inputs := []string{*packagesPath, *apkDir, *geoipPath, *currentGeosite}
	if err := ensureOutputsDistinct([]string{*outJSONL, *reportMD, *statePath}, inputs); err != nil {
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

	opts := discoverApkOptions{
		PackagesPath:   *packagesPath,
		RustoreQueries: queries,
		MaxPerQuery:    *maxPerQuery,
		ApkDir:         *apkDir,
		RustoreBaseURL: *rustoreBaseURL,
		RustoreVerCode: *rustoreVerCode,
		StatePath:      *statePath,
		MaxApps:        *maxApps,
		MaxApkMB:       *maxApkMB,
		GeoIPPath:      *geoipPath,
		CurrentGeosite: *currentGeosite,
		Concurrency:    *concurrency,
		APITimeout:     *timeout,
		RequestDelay:   time.Duration(*requestDelayMs) * time.Millisecond,
		DNSTimeout:     *dnsTimeout,
		BudgetSeconds:  *budgetSeconds,
		TopN:           *topN,
		OutJSONL:       *outJSONL,
		ReportMD:       *reportMD,
	}

	client := newRustoreClient(opts.RustoreBaseURL, opts.RustoreVerCode, opts.APITimeout, nil)
	resolver := newNetDepsDNSResolver()

	summary, err := runDiscoverApk(deps, context.Background(), client, resolver, geoIP, opts)
	if err != nil {
		return err
	}

	fmt.Printf("DISCOVER_APK packages=%d rustore_parsed=%d local_parsed=%d pre_dns=%d dns_ok=%d selected=%d circuit_breaker=%v out_jsonl=%s auto_direct=NO\n",
		summary.TargetPackages, summary.RustoreAPKsParsed, summary.LocalAPKsParsed, summary.UniquePreDNS, summary.DNSResolved, summary.FinalSelected, summary.CircuitBreakerHit, *outJSONL)
	return nil
}

// --- Core Runner ---

func runDiscoverApk(deps Deps, ctx context.Context, rsClient *rustoreClient, resolver depsDNSResolver, geoIP geoIPMatcher, opts discoverApkOptions) (discoverApkSummary, error) {
	var ru, block rules
	if opts.CurrentGeosite != "" {
		var err error
		ru, block, err = loadCurrentCoverage(opts.CurrentGeosite)
		if err != nil {
			return discoverApkSummary{}, err
		}
	}

	state, err := loadApkScanState(opts.StatePath)
	if err != nil {
		return discoverApkSummary{}, err
	}
	pendingVersions := make(map[string]int64)

	summary := discoverApkSummary{
		HasGeoIP:                geoIP != nil,
		RustoreHTTPStatusCounts: make(map[int]int),
	}
	if rsClient != nil && opts.RequestDelay > 0 {
		rsClient.requestDelay = opts.RequestDelay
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

	// Reserve 75% of budget for RuStore API + APK downloads so DNS verification has room.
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

	candidates := make(map[string]*apkPreCandidate)
	recordExtracted := func(appID string, extracted []apkExtractedHost) {
		for _, item := range extracted {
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
			if isApkArtifactOrSDK(host) {
				summary.FilteredArtifactSDK++
				continue
			}
			rec, exists := candidates[host]
			if !exists {
				rec = &apkPreCandidate{
					Domain:      host,
					Apps:        make(map[string]bool),
					SourceKinds: make(map[string]bool),
				}
				candidates[host] = rec
			}
			if appID != "" {
				rec.Apps[appID] = true
			}
			rec.SourceKinds[item.SourceKind] = true
		}
	}

	// Phase 1a: Local --apk-dir offline scan.
	if opts.ApkDir != "" {
		entries, err := os.ReadDir(opts.ApkDir)
		if err != nil {
			return discoverApkSummary{}, err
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
			extracted, err := parseAPKArchiveFile(fpath)
			if err != nil {
				summary.LocalAPKErrors++
				continue
			}
			summary.LocalAPKsParsed++
			base := filepath.Base(fpath)
			appID := strings.TrimSuffix(base, filepath.Ext(base))
			recordExtracted(appID, extracted)
		}
	}

	// Phase 1b: RuStore targeted packages first, then --rustore-queries after.
	seenPkg := make(map[string]bool)
	var filePackages []string
	if opts.PackagesPath != "" {
		pkgs, err := loadApkPackagesFile(opts.PackagesPath)
		if err != nil {
			return discoverApkSummary{}, err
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
				// Fallback to v1 download-link.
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
				// External source / no direct APK link: record in state so we don't retry same version.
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

			extracted, dlErr := downloadAndParseAPK(apkBudgetCtx, rsClient, dl.URL, maxApkBytes)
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
			recordExtracted(pkg, extracted)
			if info.VersionCode > 0 {
				pendingVersions[pkg] = info.VersionCode
			}
		}
	}

	// Process --packages first so --rustore-queries rate limits cannot block them.
	processPackages(filePackages)

	// Then collect packages from --rustore-queries and process whatever was gathered.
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

	// Process packages already collected from --rustore-queries even if query collection hit rate-limit.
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

	// Build pre-DNS queue: NSC hosts first, then higher app count, then domain ASC.
	queue := make([]*apkPreCandidate, 0, len(candidates))
	for _, c := range candidates {
		queue = append(queue, c)
	}
	sort.Slice(queue, func(i, j int) bool {
		ni, nj := queue[i].SourceKinds["nsc"], queue[j].SourceKinds["nsc"]
		if ni != nj {
			return ni
		}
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

	// Phase 2: Parallel DNS + GeoIP + RU CDN CNAME verification.
	dnsWorkers := opts.Concurrency
	if dnsWorkers < 1 {
		dnsWorkers = 1
	}
	if len(queue) > 0 && dnsWorkers > len(queue) {
		dnsWorkers = len(queue)
	}
	dnsTimeout := opts.DNSTimeout
	if dnsTimeout <= 0 {
		dnsTimeout = 4 * time.Second
	}

	dnsJobs := make(chan *apkPreCandidate)
	var verified []apkVerifiedCandidate
	var mu sync.Mutex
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

				// When GeoIP is provided, strictly require ru_ip_ratio > 0 || ru_cdn_cname == true.
				if geoIP != nil && !(ruRatio > 0 || ruCDN) {
					mu.Lock()
					summary.DNSResolved++
					summary.FilteredCriteria++
					mu.Unlock()
					continue
				}

				appList := sortedCandidateSet(item.Apps)
				appCount := len(appList)
				primaryApp := ""
				if len(appList) > 0 {
					primaryApp = appList[0]
				}
				if len(appList) > discoverApkMaxAppsInEvidence {
					appList = appList[:discoverApkMaxAppsInEvidence]
				}
				sourceKinds := sortedCandidateSet(item.SourceKinds)

				mu.Lock()
				summary.DNSResolved++
				verified = append(verified, apkVerifiedCandidate{
					Domain:      item.Domain,
					AppCount:    appCount,
					Apps:        appList,
					PrimaryApp:  primaryApp,
					SourceKinds: sourceKinds,
					HasNSC:      item.SourceKinds["nsc"],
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
			for _, skipped := range queue[idx:] {
				for pkg := range skipped.Apps {
					pkgDNSFailed[pkg]++
				}
			}
			mu.Unlock()
			break
		}
		select {
		case dnsJobs <- item:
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
			goto doneApkDNSDispatch
		}
	}
doneApkDNSDispatch:
	close(dnsJobs)
	dnsWG.Wait()
	for pkg, failed := range pkgDNSFailed {
		if total := pkgDNSTotal[pkg]; total > 0 && failed*2 > total {
			delete(pendingVersions, pkg)
		}
	}

	// Sort: NSC first, then ru_ip_ratio DESC, app_count DESC, domain ASC.
	sort.Slice(verified, func(i, j int) bool {
		if verified[i].HasNSC != verified[j].HasNSC {
			return verified[i].HasNSC
		}
		if verified[i].RUIPRatio != verified[j].RUIPRatio {
			return verified[i].RUIPRatio > verified[j].RUIPRatio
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
	summary.TopCandidates = verified

	if err := finalizeApkScanState(func() error {
		return writeDiscoverApkJSONL(opts.OutJSONL, verified)
	}, opts.StatePath, state, pendingVersions, true); err != nil {
		return summary, err
	}
	if opts.ReportMD != "" {
		if err := writeDiscoverApkReport(opts.ReportMD, summary); err != nil {
			return summary, err
		}
	}
	return summary, nil
}

// downloadAndParseAPK downloads the APK to a temp file, parses it, and removes
// the temp file immediately on return via defer.
func downloadAndParseAPK(ctx context.Context, client *rustoreClient, dlURL string, maxBytes int64) ([]apkExtractedHost, error) {
	tmpPath, err := client.downloadAPKToTemp(ctx, dlURL, maxBytes)
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmpPath)
	return parseAPKArchiveFile(tmpPath)
}

// --- Output Writers ---

func formatApkEvidence(c apkVerifiedCandidate) string {
	ratioStr := "n/a"
	if c.HasGeoIP {
		ratioStr = fmt.Sprintf("%.2f", c.RUIPRatio)
	}
	kindStr := strings.Join(c.SourceKinds, ",")
	if kindStr == "" {
		kindStr = "unknown"
	}
	appsStr := strings.Join(c.Apps, ",")
	if appsStr == "" {
		appsStr = "none"
	}
	ev := fmt.Sprintf("rule_hint=full source_kind=%s ru_ip_ratio=%s apps=%s",
		kindStr, ratioStr, appsStr)
	if c.RUCDNCNAME {
		ev += fmt.Sprintf(" ru_cdn_cname=true cname=%s", c.CNAME)
	}
	return ev
}

func writeDiscoverApkJSONL(path string, candidates []apkVerifiedCandidate) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".discover-apk-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)

	bw := bufio.NewWriter(f)
	for _, c := range candidates {
		rec := importedCandidate{
			Domain:   c.Domain,
			Source:   "discover-apk",
			AppID:    c.PrimaryApp,
			Evidence: formatApkEvidence(c),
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

func writeDiscoverApkReport(path string, summary discoverApkSummary) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintln(&b, "# RuStore / APK Domain Discovery Report")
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
	if len(summary.RustoreHTTPStatusCounts) > 0 {
		codes := make([]int, 0, len(summary.RustoreHTTPStatusCounts))
		for code := range summary.RustoreHTTPStatusCounts {
			codes = append(codes, code)
		}
		sort.Ints(codes)
		parts := make([]string, 0, len(codes))
		for _, code := range codes {
			parts = append(parts, fmt.Sprintf("HTTP %d: **%d**", code, summary.RustoreHTTPStatusCounts[code]))
		}
		fmt.Fprintf(&b, "- RuStore HTTP error statuses: %s\n", strings.Join(parts, ", "))
	}
	if summary.LocalAPKsParsed > 0 || summary.LocalAPKErrors > 0 {
		fmt.Fprintf(&b, "- Local APKs parsed: **%d** (errors: **%d**)\n", summary.LocalAPKsParsed, summary.LocalAPKErrors)
	}
	if summary.HasGeoIP {
		fmt.Fprintf(&b, "- GeoIP RU prefixes loaded: **%d**\n", summary.GeoIPPrefixes)
	} else {
		fmt.Fprintln(&b, "- GeoIP RU prefixes loaded: **0** (not provided)")
	}
	fmt.Fprintf(&b, "- Raw domain extractions: **%d**\n", summary.RawExtractions)
	fmt.Fprintf(&b, "- Filtered by 18 compact RU-family TLDs: **%d**\n", summary.Filtered18TLD)
	fmt.Fprintf(&b, "- Filtered by project exclusions: **%d**\n", summary.FilteredExcluded)
	fmt.Fprintf(&b, "- Already covered by current geosite: **%d**\n", summary.FilteredCovered)
	fmt.Fprintf(&b, "- Filtered Java/Android artifacts & mobile SDKs: **%d**\n", summary.FilteredArtifactSDK)
	fmt.Fprintf(&b, "- Unique hosts queued for DNS: **%d**\n", summary.UniquePreDNS)
	fmt.Fprintf(&b, "- DNS resolved: **%d** (no public IP: **%d**, errors: **%d**, dropped by RU IP/CDN criteria: **%d**)\n",
		summary.DNSResolved, summary.DNSNoPublicIP, summary.DNSErrors, summary.FilteredCriteria)
	if summary.BudgetExceeded {
		fmt.Fprintf(&b, "- Soft time budget reached (DNS skipped: **%d**)\n", summary.DNSBudgetSkipped)
	}
	fmt.Fprintf(&b, "- Final selected top-N candidates: **%d**\n", summary.FinalSelected)

	if len(summary.RustoreHTTPErrors) > 0 {
		limit := len(summary.RustoreHTTPErrors)
		if limit > 50 {
			limit = 50
		}
		fmt.Fprintln(&b, "")
		fmt.Fprintf(&b, "## RuStore HTTP Errors (showing %d of %d)\n\n", limit, len(summary.RustoreHTTPErrors))
		fmt.Fprintln(&b, "| HTTP Status | Endpoint | Count | 429 Retries |")
		fmt.Fprintln(&b, "|---:|---|---:|---:|")
		for _, e := range summary.RustoreHTTPErrors[:limit] {
			fmt.Fprintf(&b, "| %d | `%s` | %d | %d |\n",
				e.StatusCode, safeMarkdown(e.Endpoint), e.Count, e.Retries)
		}
	}

	if len(summary.TopCandidates) > 0 {
		limit := len(summary.TopCandidates)
		if limit > 30 {
			limit = 30
		}
		fmt.Fprintln(&b, "")
		fmt.Fprintf(&b, "## Top %d candidates preview\n\n", limit)
		fmt.Fprintln(&b, "| Domain | Apps | Source | RU IP ratio | RU CDN CNAME |")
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
				safeMarkdown(c.Domain), c.AppCount, safeMarkdown(strings.Join(c.Apps, ",")),
				safeMarkdown(strings.Join(c.SourceKinds, ",")), ratioStr, cdnStr)
		}
	}

	return os.WriteFile(path, []byte(b.String()), 0644)
}
