package main

// Read-only, bounded first-party HTTPS discovery. Neither the transport nor
// declared document links authorize a rule or initiate requests to candidates.
import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const corporateUserAgent = "GeoSiteCorporateAudit/1.0 (review-only; no automatic routing)"
const corporateDocumentLimit = 65536
const corporatePageLimit = 96000
const corporateRootPin = "d26d2d0231b7c39f92cc738512ba54103519e4405d68b5bd703e9788ca8ecf31"
const corporateSubPin = "bbbde2103e790b999ec62bd03cf625a5a2e7c316e10afe6a490eedead8b3fd9b"

var corporateETag = regexp.MustCompile(`^(?:W/)?"[!#-~]{0,200}"$`)
var corporateNumeric = regexp.MustCompile(`^[0-9]+$`)

func corporateSeedHost(host string) bool {
	if ctNormalize(host) != host || host == "" {
		return false
	}
	labels := strings.Split(host, ".")
	last := labels[len(labels)-1]
	if corporateNumeric.MatchString(last) {
		return false
	}
	switch last {
	case "local", "localhost", "internal", "invalid", "test", "example", "onion", "arpa":
		return false
	}
	return !discoveryShared(host, []string{"habr.com", "4pda.to", "stream.kick.com"})
}
func corporateSafeURLText(s string) bool {
	if s == "" || len(s) > 2048 {
		return false
	}
	for _, c := range s {
		if c <= 32 || c >= 127 || c == '\\' {
			return false
		}
	}
	return true
}
func corporateURL(raw string) (*url.URL, error) {
	if !corporateSafeURLText(raw) {
		return nil, fmt.Errorf("unsafe redirect URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || strings.HasSuffix(u.Host, ":") || (u.Port() != "" && u.Port() != "443") || !corporateSeedHost(strings.ToLower(u.Hostname())) {
		return nil, fmt.Errorf("unsafe HTTPS redirect")
	}
	return u, nil
}
func corporateResolveURL(origin, raw string) (*url.URL, error) {
	if !corporateSafeURLText(raw) {
		return nil, fmt.Errorf("unsafe redirect URL")
	}
	u, err := corporateURL(origin)
	if err != nil {
		return nil, err
	}
	ref, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	return corporateURL(u.ResolveReference(ref).String())
}
func corporateHost(u *url.URL) string { return strings.ToLower(u.Hostname()) }

func corporatePinnedCertificate(path, pin string) (*x509.Certificate, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > 1<<20 {
		return nil, fmt.Errorf("certificate exceeds size limit")
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, fmt.Errorf("invalid pinned certificate PEM")
	}
	digest := sha256.Sum256(block.Bytes)
	if hex.EncodeToString(digest[:]) != pin {
		return nil, fmt.Errorf("pinned certificate digest mismatch")
	}
	return x509.ParseCertificate(block.Bytes)
}
func corporateTrust(dir string) (*x509.CertPool, *x509.Certificate, error) {
	root, err := corporatePinnedCertificate(filepath.Join(dir, "russian_trusted_root_ca.pem"), corporateRootPin)
	if err != nil {
		return nil, nil, err
	}
	sub, err := corporatePinnedCertificate(filepath.Join(dir, "russian_trusted_sub_ca.pem"), corporateSubPin)
	if err != nil {
		return nil, nil, err
	}
	if !root.IsCA || root.CheckSignatureFrom(root) != nil || !sub.IsCA || sub.CheckSignatureFrom(root) != nil || sub.CheckSignatureFrom(sub) == nil {
		return nil, nil, fmt.Errorf("invalid pinned CA chain")
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return roots, sub, nil
}

// The supplemental intermediate is never installed as a root. This callback
// fully verifies hostname, time, server-auth usage and the chain to the pinned root.
func corporateVerifyFallback(certs []*x509.Certificate, host string, roots *x509.CertPool, sub *x509.Certificate, now time.Time) error {
	if len(certs) == 0 || host == "" || roots == nil || sub == nil {
		return fmt.Errorf("missing certificate or trust anchor")
	}
	intermediates := x509.NewCertPool()
	intermediates.AddCert(sub)
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}

type corporateHop struct {
	SAN      []string
	Headers  map[string]string
	Body     []byte
	Location string
}
type corporateFetch func(context.Context, string, bool, string) (corporateHop, error)
type corporateLookup func(context.Context, string, string) ([]netip.Addr, error)
type corporateCounts map[string]int

func newCorporateCounts() corporateCounts {
	c := corporateCounts{}
	for _, key := range []string{"dns", "tcp", "tls", "http"} {
		c[key] = 0
	}
	return c
}
func (c corporateCounts) snapshot() map[string]int { return c }

func corporatePublicAddresses(ips []netip.Addr) ([]netip.Addr, error) {
	seen := map[netip.Addr]bool{}
	out := []netip.Addr{}
	for _, raw := range ips {
		ip := raw.Unmap()
		if ip.Zone() != "" || !publicASNIP(ip) {
			return nil, fmt.Errorf("seed does not resolve exclusively to public IP")
		}
		if !seen[ip] {
			out = append(out, ip)
			seen[ip] = true
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("seed does not resolve to public IP")
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Is4() != out[j].Is4() {
			return out[i].Is4()
		}
		return out[i].String() < out[j].String()
	})
	return out, nil
}

type corporateInvalidResponse string

func (e corporateInvalidResponse) Error() string { return string(e) }

func corporateReadResponse(resp *http.Response, ip netip.Addr, document bool) (corporateHop, error) {
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 || len(resp.TLS.PeerCertificates[0].DNSNames) == 0 {
		return corporateHop{}, fmt.Errorf("missing verified DNS SAN")
	}
	hop := corporateHop{SAN: resp.TLS.PeerCertificates[0].DNSNames, Headers: map[string]string{"x-geosite-connected-ip": ip.String()}, Body: []byte{}}
	switch resp.StatusCode {
	case 301, 302, 303, 307, 308:
		hop.Location = resp.Header.Get("Location")
		if hop.Location == "" {
			return corporateHop{}, corporateInvalidResponse("redirect without Location")
		}
		return hop, nil
	}
	encoding := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	if document {
		hop.Headers["status"] = fmt.Sprint(resp.StatusCode)
		if tag := resp.Header.Get("ETag"); corporateETag.MatchString(tag) {
			hop.Headers["etag"] = tag
		}
		ctype := strings.ToLower(strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0]))
		if resp.StatusCode != 200 || (ctype != "application/json" && ctype != "application/manifest+json") {
			return hop, nil
		}
		if encoding != "" && encoding != "identity" {
			return corporateHop{}, corporateInvalidResponse("unsupported document encoding")
		}
		body, err := officialBody(resp, corporateDocumentLimit)
		if err != nil {
			if errors.Is(err, officialFailure("size_cap")) {
				return corporateHop{}, corporateInvalidResponse(err.Error())
			}
			return corporateHop{}, err
		}
		hop.Body = body
		return hop, nil
	}
	for _, key := range []string{"content-security-policy", "content-security-policy-report-only"} {
		for _, v := range resp.Header.Values(key) {
			if len(v) > 16000 {
				v = v[:16000]
			}
			hop.Headers[key] += "\n" + v
		}
	}
	// Preserve verified certificate and headers if an encoded HTML page cannot
	// be inspected. Do not parse compressed bytes as visible HTML.
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "html") && (encoding == "" || encoding == "identity") {
		body, err := io.ReadAll(io.LimitReader(resp.Body, corporatePageLimit))
		if err != nil {
			return corporateHop{}, err
		}
		hop.Body = body
	}
	return hop, nil
}
func corporateFetchHTTPS(ctx context.Context, raw string, document bool, etag, caDir string, lookup corporateLookup, counts corporateCounts) (corporateHop, error) {
	d := net.Dialer{Timeout: 3 * time.Second}
	return corporateFetchWith(ctx, raw, document, etag, lookup, d.DialContext, nil, func() (*x509.CertPool, *x509.Certificate, error) { return corporateTrust(caDir) }, counts)
}
func corporateFetchWith(ctx context.Context, raw string, document bool, etag string, lookup corporateLookup, dial func(context.Context, string, string) (net.Conn, error), system *x509.CertPool, fallback func() (*x509.CertPool, *x509.Certificate, error), counts corporateCounts) (corporateHop, error) {
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	u, err := corporateURL(raw)
	if err != nil {
		return corporateHop{}, err
	}
	if etag != "" && !corporateETag.MatchString(etag) {
		return corporateHop{}, fmt.Errorf("invalid cached ETag")
	}
	host := corporateHost(u)
	counts["dns"]++
	q, cancel := context.WithTimeout(ctx, 3*time.Second)
	ips, err := lookup(q, "ip", host+".")
	cancel()
	if err != nil {
		return corporateHop{}, err
	}
	ips, err = corporatePublicAddresses(ips)
	if err != nil {
		return corporateHop{}, err
	}
	if len(ips) > 3 {
		ips = ips[:3]
	}
	diagnostics := []string{}
	for _, ip := range ips {
		for attempt := 0; attempt < 2; attempt++ {
			if ctx.Err() != nil {
				return corporateHop{}, fmt.Errorf("seed budget exhausted")
			}
			cfg := &tls.Config{ServerName: host, RootCAs: system}
			if attempt == 1 {
				roots, sub, err := fallback()
				if err != nil {
					return corporateHop{}, err
				}
				// Go's default verifier cannot add an unpresented intermediate.
				// Replace it only for the isolated, fully verified fallback.
				cfg.InsecureSkipVerify = true
				cfg.VerifyConnection = func(state tls.ConnectionState) error {
					return corporateVerifyFallback(state.PeerCertificates, host, roots, sub, time.Now())
				}
			}
			hop, err := corporateRequest(ctx, u, ip, document, etag, cfg, dial, counts)
			if err == nil {
				return hop, nil
			}
			var invalid corporateInvalidResponse
			if errors.As(err, &invalid) {
				return corporateHop{}, err
			}
			diagnostics = append(diagnostics, err.Error())
			var unknown x509.UnknownAuthorityError
			if attempt == 0 && errors.As(err, &unknown) {
				continue
			}
			break
		}
	}
	return corporateHop{}, fmt.Errorf("all HTTPS seed endpoints failed: %s", strings.Join(diagnostics, ","))
}

// Connect and verify synchronously under the caller deadline. net/http's
// transport may detach its own dial context from a cancelled request, so it
// receives only this already-authenticated connection and cannot open another.
func corporateRequest(ctx context.Context, u *url.URL, ip netip.Addr, document bool, etag string, cfg *tls.Config, dial func(context.Context, string, string) (net.Conn, error), counts corporateCounts) (corporateHop, error) {
	q, cancel := context.WithTimeout(ctx, 3*time.Second)
	counts["tcp"]++
	c, err := dial(q, "tcp", net.JoinHostPort(ip.String(), "443"))
	cancel()
	if err != nil {
		return corporateHop{}, err
	}
	defer c.Close()
	peer, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok || peer.AddrPort().Addr().Unmap() != ip || peer.Port != 443 {
		return corporateHop{}, fmt.Errorf("seed peer mismatch")
	}
	conn := tls.Client(c, cfg)
	counts["tls"]++
	q, cancel = context.WithTimeout(ctx, 3*time.Second)
	err = conn.HandshakeContext(q)
	cancel()
	if err != nil {
		return corporateHop{}, err
	}
	if len(conn.ConnectionState().PeerCertificates) == 0 || len(conn.ConnectionState().PeerCertificates[0].DNSNames) == 0 {
		return corporateHop{}, fmt.Errorf("missing DNS SAN")
	}
	deadline := time.Now().Add(3 * time.Second)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return corporateHop{}, err
	}
	var used atomic.Bool
	transport := &http.Transport{DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 1 << 20, ResponseHeaderTimeout: 3 * time.Second,
		DialTLSContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			if used.Swap(true) {
				return nil, fmt.Errorf("repeated corporate transport dial")
			}
			return conn, nil
		}}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return corporateHop{}, err
	}
	request.Header.Set("User-Agent", corporateUserAgent)
	request.Header.Set("Accept", "text/html")
	if document {
		request.Header.Set("Accept", "application/json, application/manifest+json")
	}
	if etag != "" {
		request.Header.Set("If-None-Match", etag)
	}
	counts["http"]++
	// RoundTrip never follows redirects and has neither a proxy nor a second dial.
	resp, err := transport.RoundTrip(request)
	if err != nil {
		return corporateHop{}, err
	}
	defer resp.Body.Close()
	return corporateReadResponse(resp, ip, document)
}

type corporateSeedResult struct {
	SAN     []string          `json:"sans"`
	Headers map[string]string `json:"headers"`
	Body    []byte            `json:"body"`
}

func corporateProbeSeed(ctx context.Context, host string, deny, excluded []string, fetch corporateFetch) (corporateSeedResult, error) {
	if !corporateSeedHost(host) {
		return corporateSeedResult{}, fmt.Errorf("invalid seed host")
	}
	raw := "https://" + host + "/"
	redirects := []string{}
	originalSAN := []string{}
	originalIP := ""
	result := func(headers map[string]string, body []byte, warning string) corporateSeedResult {
		if headers == nil {
			headers = map[string]string{}
		}
		if body == nil {
			body = []byte{}
		}
		if originalIP != "" {
			headers["x-geosite-seed-ip"] = originalIP
		}
		headers["x-geosite-verified-redirect"] = strings.Join(redirects, ",")
		headers["x-geosite-final-url"] = raw
		if warning != "" {
			headers["x-geosite-probe-warning"] = warning
		}
		return corporateSeedResult{originalSAN, headers, body}
	}
	for i := 0; i <= 2; i++ {
		hop, err := fetch(ctx, raw, false, "")
		if err != nil {
			if i == 0 {
				return corporateSeedResult{}, err
			}
			return result(nil, nil, fmt.Sprintf("redirect hop %d: OSError", i)), nil
		}
		current, _ := corporateURL(raw)
		currentHost := corporateHost(current)
		if i == 0 {
			originalSAN = hop.SAN
			originalIP = hop.Headers["x-geosite-connected-ip"]
		} else {
			redirects = append(redirects, currentHost)
		}
		if hop.Location == "" {
			return result(hop.Headers, hop.Body, ""), nil
		}
		if i == 2 {
			return result(nil, nil, "HTTPS redirect limit exceeded"), nil
		}
		if !corporateSafeURLText(hop.Location) {
			return result(nil, nil, "unsafe HTTPS redirect"), nil
		}
		ref, err := url.Parse(hop.Location)
		if err != nil {
			return result(nil, nil, "unsafe HTTPS redirect"), nil
		}
		// Keep the rejected Location as diagnostic metadata, like the old
		// reader; it is never used for a request or page evidence.
		raw = current.ResolveReference(ref).String()
		next, err := corporateURL(raw)
		if err != nil {
			return result(nil, nil, "unsafe HTTPS redirect"), nil
		}
		nextHost := corporateHost(next)
		if nextHost != currentHost && (discoveryShared(currentHost, deny) || compactDiscoveryTarget(nextHost) || discoveryShared(nextHost, deny) || excludedDiscoveryPolicy(nextHost) || discoveryShared(nextHost, excluded)) {
			return result(nil, nil, "redirect target excluded from traversal"), nil
		}
	}
	return corporateSeedResult{}, fmt.Errorf("unreachable redirect state")
}

func corporateDocumentHosts(body []byte, kind, origin string) ([]string, error) {
	var v any
	if !utf8.Valid(body) {
		return nil, fmt.Errorf("invalid document encoding")
	}
	body = []byte(strings.TrimPrefix(string(body), "\ufeff"))
	if err := json.Unmarshal(body, &v); err != nil {
		return nil, err
	}
	urls := []any{}
	switch kind {
	case "ASSETLINKS":
		rows, ok := v.([]any)
		if !ok {
			return nil, fmt.Errorf("assetlinks must be an array")
		}
		if len(rows) > 100 {
			rows = rows[:100]
		}
		for _, row := range rows {
			item, _ := row.(map[string]any)
			target, _ := item["target"].(map[string]any)
			if target["namespace"] == "web" {
				urls = append(urls, target["site"])
			}
		}
	case "MANIFEST":
		item, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("manifest must be an object")
		}
		for _, k := range []string{"id", "start_url", "scope"} {
			urls = append(urls, item[k])
		}
		for _, k := range []string{"icons", "screenshots", "shortcuts", "related_applications"} {
			rows, _ := item[k].([]any)
			if len(rows) > 100 {
				rows = rows[:100]
			}
			for _, row := range rows {
				entry, _ := row.(map[string]any)
				urls = append(urls, entry["src"], entry["url"])
			}
		}
	default:
		return nil, fmt.Errorf("unknown document kind")
	}
	found := map[string]bool{}
	for _, v := range urls {
		raw, ok := v.(string)
		if !ok {
			continue
		}
		if u, err := corporateResolveURL(origin, raw); err == nil {
			found[corporateHost(u)] = true
		}
	}
	names := ctSorted(found)
	if len(names) > 100 {
		names = names[:100]
	}
	return names, nil
}

type corporateDocumentResult struct {
	Items    [][3]string    `json:"items"`
	Warnings []string       `json:"warnings"`
	Updates  map[string]any `json:"updates"`
}

func corporateDocuments(ctx context.Context, seed string, timeout time.Duration, cache map[string]any, fetch corporateFetch) corporateDocumentResult {
	out := corporateDocumentResult{Items: [][3]string{}, Warnings: []string{}, Updates: map[string]any{}}
	for _, entry := range [][2]string{{"/.well-known/assetlinks.json", "ASSETLINKS"}, {"/manifest.json", "MANIFEST"}} {
		path, kind := entry[0], entry[1]
		key := seed + path
		previous, _ := cache[key].(map[string]any)
		etag, _ := previous["etag"].(string)
		if !corporateETag.MatchString(etag) {
			etag = ""
		}
		raw := "https://" + key
		q, cancel := context.WithTimeout(ctx, timeout)
		hop, err := fetch(q, raw, true, etag)
		cancel()
		warn := func() { out.Warnings = append(out.Warnings, kind+" unavailable") }
		if err != nil {
			warn()
			continue
		}
		if hop.Location != "" {
			continue
		}
		names := []string{}
		switch {
		case hop.Headers["status"] == "304" && etag != "":
			values, exists := previous["hosts"]
			if !exists {
				values = []any{}
			}
			rows, ok := values.([]any)
			if !ok || len(rows) > 100 {
				warn()
				continue
			}
			valid := true
			for _, v := range rows {
				h, ok := v.(string)
				if !ok || !corporateSeedHost(h) {
					valid = false
					break
				}
				names = append(names, h)
			}
			if !valid {
				warn()
				continue
			}
		case hop.Headers["status"] == "404" || hop.Headers["status"] == "410":
			out.Updates[key] = nil
			continue
		case len(hop.Body) > 0:
			names, err = corporateDocumentHosts(hop.Body, kind, raw)
			if err != nil {
				warn()
				continue
			}
			if tag := hop.Headers["etag"]; corporateETag.MatchString(tag) {
				out.Updates[key] = map[string]any{"etag": tag, "hosts": names}
			} else {
				out.Updates[key] = nil
			}
		default:
			continue
		}
		seen := map[string]bool{}
		for _, name := range names {
			if !seen[name] {
				out.Items = append(out.Items, [3]string{name, kind, kind + " document of " + seed})
				seen[name] = true
			}
		}
	}
	sort.Slice(out.Items, func(i, j int) bool {
		a, b := out.Items[i], out.Items[j]
		for k := range a {
			if a[k] != b[k] {
				return a[k] < b[k]
			}
		}
		return false
	})
	return out
}

func corporateSourceCommand(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: corporate-source seed|documents|observe|dependencies|resolve")
	}
	switch args[0] {
	case "observe", "dependencies", "resolve":
		return corporateObservationCommand(args[0])
	}
	var in struct {
		Host     string         `json:"host"`
		Timeout  float64        `json:"timeout"`
		CADir    string         `json:"ca_dir"`
		Deny     []string       `json:"denylist"`
		Excluded []string       `json:"excluded"`
		Cache    map[string]any `json:"cache"`
	}
	if err := ctDecode(io.LimitReader(os.Stdin, 2*1024*1024+1), &in); err != nil {
		return err
	}
	if !corporateSeedHost(in.Host) || in.Timeout < 1 || in.Timeout > 10 || in.CADir == "" {
		return fmt.Errorf("invalid corporate source request")
	}
	counts := newCorporateCounts()
	timeout := time.Duration(in.Timeout * float64(time.Second))
	fetch := func(ctx context.Context, raw string, doc bool, tag string) (corporateHop, error) {
		return corporateFetchHTTPS(ctx, raw, doc, tag, in.CADir, net.DefaultResolver.LookupNetIP, counts)
	}
	out := map[string]any{}
	switch args[0] {
	case "seed":
		ctx, cancel := context.WithTimeout(context.Background(), 3*timeout)
		defer cancel()
		result, err := corporateProbeSeed(ctx, in.Host, in.Deny, in.Excluded, fetch)
		if err != nil {
			out["error"] = err.Error()
		} else {
			out["result"] = result
		}
	case "documents":
		out["result"] = corporateDocuments(context.Background(), in.Host, timeout, in.Cache, fetch)
	default:
		return fmt.Errorf("unknown corporate source operation")
	}
	out["counts"] = counts.snapshot()
	return json.NewEncoder(os.Stdout).Encode(out)
}
