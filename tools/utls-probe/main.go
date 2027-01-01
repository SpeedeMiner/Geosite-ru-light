// Linux-only probe: ordinary system DNS configuration, optionally bound to
// the verified OpenVPN device for both DNS and HTTPS. Never uses proxies.
package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/html"
	"golang.org/x/net/http2"
	"golang.org/x/net/publicsuffix"
)

const bodyLimit = 65536

var label = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
var canaryHosts = map[string]bool{"www.cbr.ru": true, "www.rambler.ru": true, "lenta.ru": true, "www.interfax.ru": true, "www.nalog.gov.ru": true}

// Explicit same-site canonical aliases only; never another registrable domain.
var canaryAliases = map[string]bool{"cbr.ru": true, "rambler.ru": true, "www.lenta.ru": true, "interfax.ru": true, "nalog.gov.ru": true}
var healthHosts = map[string]bool{"ya.ru": true, "www.cbr.ru": true, "stat.ripe.net": true, "www.iana.org": true, "example.com": true}
var healthAliases = map[string]bool{"www.ya.ru": true, "cbr.ru": true, "iana.org": true, "www.example.com": true}
var compact = strings.Fields("ru su by kz xn--90ais xn--80ao21a xn--p1ai moscow tatar xn--80adxhks xn--p1acf xn--d1acj3b xn--c1avg xn--j1aef xn--80aswg xn--80asehdb yandex sber local localhost internal arpa")
var excluded = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("2002::/16")}

func validHost(s string) bool {
	p := strings.Split(s, ".")
	if len(p) < 2 || len(s) > 253 || net.ParseIP(s) != nil {
		return false
	}
	for _, v := range p {
		if !label.MatchString(v) {
			return false
		}
	}
	for _, v := range compact {
		if p[len(p)-1] == v {
			return false
		}
	}
	return strings.Trim(p[len(p)-1], "0123456789") != ""
}
func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range excluded {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

type prefix struct {
	p      netip.Prefix
	origin string
}

func readPrefixes(path string) ([]prefix, error) {
	if path == "" {
		return nil, nil
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	var out []prefix
	s := bufio.NewScanner(io.LimitReader(f, 2<<20))
	for s.Scan() {
		l := strings.TrimSpace(s.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		p, annotation, _ := strings.Cut(l, "#")
		n, e := netip.ParsePrefix(strings.TrimSpace(p))
		if e != nil {
			return nil, e
		}
		out = append(out, prefix{n.Masked(), strings.TrimSpace(annotation)})
	}
	if e := s.Err(); e != nil {
		return nil, e
	}
	if len(out) == 0 {
		return nil, errors.New("empty core prefix list")
	}
	return out, nil
}

type Hop struct {
	TLSOK            bool     `json:"tls_ok,omitempty"`
	TLSSANMatch      bool     `json:"tls_san_match,omitempty"`
	HTTPStatus       int      `json:"http_status,omitempty"`
	WAFSignature     string   `json:"waf_signature,omitempty"`
	DNSDiagnosticIPs []string `json:"dns_diagnostic_ips,omitempty"`
	DNSReason        string   `json:"dns_reason,omitempty"`
	DNSUpstream      string   `json:"dns_upstream,omitempty"`
	rawLocation      string
	locationInvalid  bool
	URL              string              `json:"url"`
	IPv4             []string            `json:"ipv4"`
	IPv6             []string            `json:"ipv6"`
	CNAME            []string            `json:"dns_cname,omitempty"`
	NS               []string            `json:"dns_ns,omitempty"`
	BodyEncoding     string              `json:"body_encoding,omitempty"`
	BodyCharset      string              `json:"body_charset,omitempty"`
	RUPrefixes       map[string][]string `json:"ru_prefixes"`
	IP               string              `json:"ip,omitempty"`
	TCP              bool                `json:"tcp"`
	TLS              bool                `json:"tls"`
	Verified         bool                `json:"tls_verified"`
	TrustStore       string              `json:"tls_trust_store,omitempty"`
	ALPN             string              `json:"alpn"`
	Protocol         string              `json:"protocol,omitempty"`
	SAN              []string            `json:"san,omitempty"`
	Subject          string              `json:"subject,omitempty"`
	Issuer           string              `json:"issuer,omitempty"`
	Status           int                 `json:"http,omitempty"`
	Headers          map[string]string   `json:"headers,omitempty"`
	Body             string              `json:"body_sample,omitempty"`
	Title            string              `json:"title,omitempty"`
	Truncated        bool                `json:"truncated"`
	Error            string              `json:"error,omitempty"`
}
type Result struct {
	DiscoveredSANs         []string        `json:"discovered_sans,omitempty"`
	DiscoveredCNAMEs       []string        `json:"discovered_cnames,omitempty"`
	DiscoveredRedirectHost string          `json:"discovered_redirect_host,omitempty"`
	Host                   string          `json:"host"`
	Hops                   []Hop           `json:"hops"`
	FinalURL               string          `json:"final_url"`
	Error                  string          `json:"error,omitempty"`
	HTTP80                 *HTTPDiagnostic `json:"http80,omitempty"`
	RedirectVerified       bool            `json:"redirect_verified,omitempty"`
	ObservedAt             string          `json:"observed_at"`
	OperationCounts        map[string]int  `json:"operation_counts,omitempty"`
}
type HTTPDiagnostic struct {
	Status   int    `json:"http,omitempty"`
	IP       string `json:"ip,omitempty"`
	Location string `json:"location,omitempty"`
	Error    string `json:"error,omitempty"`
}
type engine struct {
	discover            bool
	health              bool
	resolveDetailed     func(context.Context, string) ([]netip.Addr, string, string, []string, error)
	canary              bool
	redirectRules       map[string]bool
	resolveDNS          func(context.Context, string) ([]netip.Addr, string, string, error)
	resolve             func(context.Context, string) ([]netip.Addr, error)
	dnsRecords          func(context.Context, string) ([]string, []string)
	dial                func(context.Context, string) (net.Conn, error)
	roots               *x509.CertPool
	russianRoots        *x509.CertPool
	russianIntermediate *x509.Certificate
	prefixes            []prefix
}

func classifyError(stage string, err error) string {
	var dns *net.DNSError
	var ne net.Error
	timeout := errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout()
	if stage == "dns" {
		if timeout {
			return "dns_timeout"
		}
		if errors.Is(err, errNXDOMAIN) {
			return "dns_nxdomain"
		}
		if errors.As(err, &dns) && dns.IsNotFound {
			return "dns_no_answer"
		}
		return "dns_error"
	}
	if stage == "tls" {
		if timeout {
			return "tls_timeout"
		}
		var record utls.RecordHeaderError
		if errors.As(err, &record) {
			return "tls_not_tls"
		}
		var invalid x509.CertificateInvalidError
		var authority x509.UnknownAuthorityError
		var hostname x509.HostnameError
		if errors.As(err, &invalid) || errors.As(err, &authority) || errors.As(err, &hostname) {
			return "tls_cert_invalid"
		}
		return "tls_handshake_failed"
	}
	if timeout {
		return stage + "_timeout"
	}
	if stage == "tcp" && errors.Is(err, syscall.ECONNRESET) {
		return "tcp_reset"
	}
	if stage == "tcp" && errors.Is(err, syscall.ECONNREFUSED) {
		return "tcp_refused"
	}
	return stage + "_error"
}
func title(body string) string {
	z := html.NewTokenizer(strings.NewReader(body))
	for {
		t := z.Next()
		if t == html.ErrorToken {
			return ""
		}
		if t == html.StartTagToken {
			n, _ := z.TagName()
			if string(n) == "title" && z.Next() == html.TextToken {
				return strings.TrimSpace(string(z.Text()))
			}
		}
	}
}

type operationKey struct{}

func countOperation(ctx context.Context, name string) {
	if counts, ok := ctx.Value(operationKey{}).(map[string]int); ok {
		counts[name]++
	}
}
func (e engine) hop(ctx context.Context, u *url.URL) (h Hop) {
	h = Hop{URL: u.String(), IPv4: []string{}, IPv6: []string{}, RUPrefixes: map[string][]string{}}
	countOperation(ctx, "dns")
	var ips []netip.Addr
	var err error
	if e.resolveDetailed != nil {
		ips, h.DNSUpstream, h.DNSReason, h.DNSDiagnosticIPs, err = e.resolveDetailed(ctx, u.Hostname())
	} else if e.resolveDNS != nil {
		ips, h.DNSUpstream, h.DNSReason, err = e.resolveDNS(ctx, u.Hostname())
	} else {
		ips, err = e.resolve(ctx, u.Hostname())
	}
	if err == nil && len(ips) > 0 {
		allBogon := true
		for _, ip := range ips {
			if public(ip) {
				allBogon = false
			}
		}
		if allBogon {
			for _, ip := range ips {
				ip = ip.Unmap()
				if ip.Is4() {
					h.IPv4 = append(h.IPv4, ip.String())
				} else {
					h.IPv6 = append(h.IPv6, ip.String())
				}
			}
			h.DNSReason = "dns_bogon_ip"
			h.Error = "dns_no_public_address"
			return
		}
	}
	if e.dnsRecords != nil && ctx.Err() == nil {
		h.CNAME, h.NS = e.dnsRecords(ctx, u.Hostname())
	}
	if err != nil {
		h.Error = classifyError("dns", err)
		if h.DNSReason == "dns_nodata" {
			h.Error = "dns_no_answer"
		}
		return
	}
	sort.SliceStable(ips, func(i, j int) bool { return ips[i].Is4() && !ips[j].Is4() })
	for _, ip := range ips {
		ip = ip.Unmap()
		s := ip.String()
		if ip.Is4() {
			h.IPv4 = append(h.IPv4, s)
		} else {
			h.IPv6 = append(h.IPv6, s)
		}
		for _, p := range e.prefixes {
			if p.p.Contains(ip) {
				h.RUPrefixes[s] = append(h.RUPrefixes[s], p.p.String()+" "+p.origin)
			}
		}
	}
	var raw net.Conn
	tried := 0
	for _, ip := range ips {
		if !public(ip) || tried >= 4 {
			continue
		}
		tried++
		dialCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		countOperation(ctx, "tcp")
		raw, err = e.dial(dialCtx, net.JoinHostPort(ip.String(), "443"))
		cancel()
		if err == nil {
			h.IP = ip.String()
			break
		}
	}
	if raw == nil {
		if tried == 0 {
			h.Error = "dns_no_public_address"
		} else {
			h.Error = classifyError("tcp", err)
		}
		return
	}
	defer raw.Close()
	h.TCP = true
	if deadline, ok := ctx.Deadline(); ok {
		raw.SetDeadline(deadline)
	}
	// The mandatory callback replaces the default verifier for this connection
	// only. No HTTP is sent unless full chain verification succeeds.
	store := ""
	verificationFailed := false
	conn := utls.UClient(raw, &utls.Config{ServerName: u.Hostname(), MinVersion: utls.VersionTLS12,
		InsecureSkipVerify: true, // Required for the two isolated verification passes below.
		VerifyConnection: func(st utls.ConnectionState) error {
			if len(st.PeerCertificates) > 0 {
				h.TLSSANMatch = st.PeerCertificates[0].VerifyHostname(u.Hostname()) == nil
			}
			var verifyErr error
			store, verifyErr = verifyTLSChain(st.PeerCertificates, u.Hostname(), e.roots, e.russianRoots, time.Now(), e.russianIntermediate)
			verificationFailed = verifyErr != nil
			return verifyErr
		}}, utls.HelloChrome_Auto)
	countOperation(ctx, "tls")
	if err = conn.HandshakeContext(ctx); err != nil {
		if verificationFailed {
			h.Error = "tls_cert_invalid"
		} else {
			h.Error = classifyError("tls", err)
		}
		return
	}
	st := conn.ConnectionState()
	h.TLS = true
	h.TLSOK = true
	h.ALPN = st.NegotiatedProtocol
	if len(st.PeerCertificates) == 0 || store == "" {
		h.Error = "tls_cert_invalid"
		return
	}
	leaf := st.PeerCertificates[0]
	h.Verified = true
	h.TrustStore = store
	h.SAN = leaf.DNSNames
	h.Subject = leaf.Subject.String()
	h.Issuer = leaf.Issuer.String()
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		h.Error = "http_error"
		return
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	var resp *http.Response
	switch h.ALPN {
	case "h2":
		tr := &http2.Transport{DisableCompression: true, MaxHeaderListSize: 65536}
		cc, x := tr.NewClientConn(conn)
		if x != nil {
			h.Error = classifyError("http", x)
			return
		}
		defer cc.Close()
		countOperation(ctx, "http")
		resp, err = cc.RoundTrip(req)
	case "", "http/1.1":
		req.Close = true
		countOperation(ctx, "http")
		if err = req.Write(conn); err == nil {
			resp, err = http.ReadResponse(bufio.NewReader(io.LimitReader(conn, 128*1024)), req)
		}
	default:
		h.Error = "unsupported_alpn"
		return
	}
	if err != nil {
		h.Error = classifyError("http", err)
		return
	}
	defer resp.Body.Close()
	h.Status = resp.StatusCode
	h.HTTPStatus = resp.StatusCode
	h.Protocol = resp.Proto
	h.Headers = map[string]string{}
	locs := resp.Header.Values("Location")
	if len(locs) > 1 || (len(locs) == 1 && len(locs[0]) > 2048) {
		h.locationInvalid = true
	} else if len(locs) == 1 {
		h.rawLocation = locs[0]
	}
	for k, v := range resp.Header {
		key := strings.ToLower(k)
		switch {
		case key == "server" || key == "location" || key == "cf-ray" || key == "cf-mitigated" || key == "content-type" || key == "content-encoding" || key == "www-authenticate" || key == "grpc-status" || strings.HasPrefix(key, "x-qrator-") || strings.HasPrefix(key, "x-ddos-guard") || strings.HasPrefix(key, "x-stormwall"):
			val := strings.Join(v, ", ")
			if len(val) > 2048 {
				val = val[:2048]
			}
			h.Headers[key] = val
		}
	}
	h.Body, h.Truncated, h.BodyEncoding, h.BodyCharset, err = readSample(resp.Body, h.Headers["content-encoding"], h.Headers["content-type"])
	if err == nil {
		h.Title = title(h.Body)
	}
	h.WAFSignature = wafSignature(h.Status, h.Headers, h.Title+"\n"+h.Body)
	if v := resp.Trailer.Get("Grpc-Status"); v != "" {
		h.Headers["grpc-status"] = v
	}
	if err != nil {
		h.Error = classifyError("http", err)
	}
	return
}

// Diagnostic only: never follows plaintext redirects, never accepts HTTP as
// success. Uses the same resolved public address and bound dialer.
func (e engine) httpDiagnostic(ctx context.Context, host string, h Hop) *HTTPDiagnostic {
	d := &HTTPDiagnostic{}
	var ip netip.Addr
	for _, s := range append(append([]string{}, h.IPv4...), h.IPv6...) {
		x, err := netip.ParseAddr(s)
		if err == nil && public(x) {
			ip = x
			break
		}
	}
	if !ip.IsValid() {
		d.Error = "dns_no_public_address"
		return d
	}
	if x, err := netip.ParseAddr(h.IP); err == nil && public(x) {
		ip = x
	}
	d.IP = ip.String()
	countOperation(ctx, "tcp")
	c, err := e.dial(ctx, net.JoinHostPort(d.IP, "80"))
	if err != nil {
		d.Error = classifyError("tcp", err)
		return d
	}
	defer c.Close()
	if deadline, ok := ctx.Deadline(); ok {
		c.SetDeadline(deadline)
	}
	req, err := http.NewRequestWithContext(ctx, "HEAD", "http://"+host+"/", nil)
	if err != nil {
		d.Error = "http_error"
		return d
	}
	req.Close = true
	countOperation(ctx, "http")
	if err = req.Write(c); err != nil {
		d.Error = classifyError("http", err)
		return d
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(c, 65536)), req)
	if err != nil {
		d.Error = classifyError("http", err)
		return d
	}
	defer resp.Body.Close()
	d.Status = resp.StatusCode
	d.Location = resp.Header.Get("Location")
	if len(d.Location) > 2048 {
		d.Location = d.Location[:2048]
	}
	return d
}

func (e engine) probe(ctx context.Context, host string) Result {
	if e.discover {
		ctx = context.WithValue(ctx, passiveKey{}, &passiveDNS{})
	}
	counts := map[string]int{"dns": 0, "tcp": 0, "tls": 0, "http": 0, "ct": 0, "shodan": 0, "rdap": 0, "whois": 0, "canary": 0, "cache_hits": 0, "cache_lookups": 0}
	if e.canary {
		counts["canary"] = 1
	}
	ctx = context.WithValue(ctx, operationKey{}, counts)
	// Reserve a small independent deadline for plaintext diagnostics, without
	// reducing the existing 12-second HTTPS timeout in production.
	deadline, hasDeadline := ctx.Deadline()
	httpsCtx := ctx
	if !e.canary && hasDeadline && time.Until(deadline) > 13*time.Second {
		var cancel context.CancelFunc
		httpsCtx, cancel = context.WithDeadline(ctx, deadline.Add(-3*time.Second))
		defer cancel()
	}
	r := e.probeHTTPS(httpsCtx, host)
	if !e.canary && len(r.Hops) == 1 && !r.Hops[0].Verified && (strings.HasPrefix(r.Error, "tcp_") || strings.HasPrefix(r.Error, "tls_")) && ctx.Err() == nil {
		dc, cancel := context.WithTimeout(ctx, 3*time.Second)
		r.HTTP80 = e.httpDiagnostic(dc, host, r.Hops[0])
		cancel()
	}
	if e.discover {
		dns, _ := ctx.Value(passiveKey{}).(*passiveDNS)
		collectPassive(&r, dns)
	}
	r.OperationCounts = counts
	return r
}
func redirectCovered(host string, rules map[string]bool) bool {
	if rules["full:"+host] {
		return true
	}
	for h := host; h != ""; {
		if rules["domain:"+h] {
			return true
		}
		_, tail, ok := strings.Cut(h, ".")
		if !ok {
			break
		}
		h = tail
	}
	return false
}
func readRedirectRules(path string) (map[string]bool, error) {
	out := map[string]bool{}
	if path == "" {
		return out, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s := bufio.NewScanner(io.LimitReader(f, 2<<20))
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		kind, host, ok := strings.Cut(line, ":")
		if !ok || (kind != "full" && kind != "domain") || host == "" || len(host) > 253 {
			return nil, errors.New("invalid approved redirect rule")
		}
		for _, p := range strings.Split(host, ".") {
			if !label.MatchString(p) {
				return nil, errors.New("invalid redirect host")
			}
		}
		out[line] = true
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
func (e engine) probeHTTPS(ctx context.Context, host string) Result {
	r := Result{Host: host, ObservedAt: time.Now().UTC().Format(time.RFC3339), Hops: []Hop{}}
	u := &url.URL{Scheme: "https", Host: host, Path: "/"}
	root, err := publicsuffix.EffectiveTLDPlusOne(host)
	if (!validHost(host) && !(e.canary && canaryHosts[host]) && !(e.health && healthHosts[host])) || err != nil {
		r.Error = "invalid_target"
		return r
	}
	seen := map[string]bool{}
	// Permit at most two extra hops only after crossing into the approved RU
	// redirect scope. The original per-domain HTTPS deadline is unchanged.
	for i := 0; i < 6; i++ {
		if i >= 4 && !r.RedirectVerified {
			r.Error = "redirect_limit"
			return r
		}
		r.FinalURL = u.String()
		if seen[r.FinalURL] {
			r.Error = "redirect_loop"
			return r
		}
		seen[r.FinalURL] = true
		h := e.hop(ctx, u)
		r.Hops = append(r.Hops, h)
		if h.Error != "" {
			r.Error = h.Error
			return r
		}
		if h.Status >= 300 && h.Status < 400 && h.locationInvalid {
			r.Error = "redirect_invalid"
			return r
		}
		loc := h.rawLocation
		if h.Status < 300 || h.Status >= 400 || loc == "" {
			return r
		}
		next, err := u.Parse(loc)
		if err != nil {
			r.Error = "redirect_invalid"
			return r
		}
		next.Fragment = ""
		other, x := publicsuffix.EffectiveTLDPlusOne(next.Hostname())
		if next.Scheme == "http" {
			r.Error = "https_to_http_downgrade"
			return r
		}
		if next.Scheme != "https" || next.User != nil || (next.Port() != "" && next.Port() != "443") || x != nil {
			r.Error = "redirect_unverified"
			return r
		}
		target := next.Hostname()
		// Cross-site probes are only following an explicit HTTPS Location to a
		// host covered by the approved RU snapshot. No candidate discovery.
		cross := other != root
		approved := redirectCovered(target, e.redirectRules)
		if e.health {
			if cross || (!healthHosts[target] && !healthAliases[target]) {
				r.Error = "redirect_unverified"
				return r
			}
		} else if e.canary {
			if cross || (!canaryHosts[target] && !canaryAliases[target]) {
				r.Error = "redirect_unverified"
				return r
			}
		} else {
			if (!validHost(target) && !approved) || (cross && !approved) {
				r.Error = "redirect_unverified"
				return r
			}
			if cross {
				r.RedirectVerified = true
			}
		}
		u = next
	}
	r.Error = "redirect_limit"
	return r
}
func run() error {
	discover := flag.Bool("discover-passive", false, "include audit-only domains from existing probe responses")
	health := flag.Bool("canary-health", false, "check RU HTTPS, global HTTPS and DoH before a VPN shard")
	prefilter := flag.Bool("dns-prefilter", false, "emit conservative DNS-only screening results")
	input := flag.String("input", "-", "JSON array of DNS names, or stdin")
	timeout := flag.Duration("timeout", 12*time.Second, "total deadline per domain")
	workers := flag.Int("concurrency", 20, "parallel probes")
	path := flag.String("ru-prefixes", "", "validated corporate core prefixes")
	redirectFile := flag.String("redirect-rules", "", "approved RU full/domain rules for redirect targets only")
	control := flag.Bool("canary", false, "only allow fixed positive controls")
	iface := flag.String("interface", "", "bind DNS and TCP to this network interface")
	profileDefault := os.Getenv("UTLS_DNS_PROFILE")
	if profileDefault == "" {
		profileDefault = "ru"
	}
	modeDefault := os.Getenv("UTLS_DNS_MODE")
	if modeDefault == "" {
		modeDefault = "doh"
	}
	profile := flag.String("dns-profile", profileDefault, "DNS profile: ru or global")
	mode := flag.String("dns-mode", modeDefault, "DNS mode: doh or system")
	flag.Parse()
	if *workers < 1 || *workers > 24 || *timeout < time.Second || *timeout > 25*time.Second {
		return errors.New("invalid concurrency or timeout")
	}
	if *health && (*mode != "doh" || *control || *prefilter) {
		return errors.New("canary-health requires DoH and cannot be combined with other modes")
	}
	if *prefilter && (*mode != "doh" || *profile != "global" || *control) {
		return errors.New("dns-prefilter requires global DoH")
	}
	var rd io.Reader = os.Stdin
	if !*health && *input != "-" {
		f, e := os.Open(*input)
		if e != nil {
			return e
		}
		defer f.Close()
		rd = f
	}
	var names []string
	if !*health {
		dec := json.NewDecoder(io.LimitReader(rd, 65536))
		if e := dec.Decode(&names); e != nil {
			return e
		}
	}
	if *health {
		names = append(append([]string(nil), healthRUHosts...), healthGlobalHosts...)
	}
	limit := 20
	if *prefilter {
		limit = 160
	}
	if len(names) < 1 || len(names) > limit {
		return errors.New("invalid number of names")
	}
	seen := map[string]bool{}
	for _, h := range names {
		allowed := validHost(h)
		if *prefilter {
			allowed = screenHost(h)
		}
		if *control {
			allowed = canaryHosts[h]
		}
		if (!*health && !allowed) || seen[h] {
			return errors.New("invalid or duplicate target")
		}
		seen[h] = true
	}
	prefixes, e := readPrefixes(*path)
	if e != nil {
		return e
	}
	redirects, e := readRedirectRules(*redirectFile)
	if e != nil {
		return e
	}
	d := &net.Dialer{}
	if *iface != "" {
		if _, e := net.InterfaceByName(*iface); e != nil {
			return e
		}
		d.Control = bindInterface(*iface)
	}
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		return d.DialContext(ctx, network, address)
	}}
	endpoints, e := dohProfile(*profile)
	if e != nil {
		return e
	}
	if *mode != "doh" && *mode != "system" {
		return errors.New("invalid DNS mode")
	}
	var doh *dohResolver
	if *mode == "doh" {
		doh = newDoH(context.Background(), endpoints, *profile == "ru", d, resolver)
		defer doh.transport.CloseIdleConnections()
		for _, ep := range endpoints {
			state := "circuit_open"
			for _, healthy := range doh.endpoints {
				if ep.name == healthy.name {
					state = "healthy"
				}
			}
			fmt.Fprintln(os.Stderr, "dns_preflight", state, ep.name)
		}
		if len(doh.endpoints) == 0 {
			fmt.Fprintln(os.Stderr, "dns_preflight system_fallback")
		}
	}
	russianRoots, e := loadRussianRoots()
	if e != nil {
		return e
	}
	russianIntermediate, e := loadRussianIntermediate()
	if e != nil {
		return e
	}
	en := engine{discover: *discover, dnsRecords: func(ctx context.Context, h string) ([]string, []string) { return lookupDNSRecords(ctx, d, h) }, russianRoots: russianRoots, russianIntermediate: russianIntermediate, canary: *control, redirectRules: redirects, resolve: func(ctx context.Context, h string) ([]netip.Addr, error) {
		ips, err := resolver.LookupNetIP(ctx, "ip", h+".")
		if isNotFound(err) && confirmNXDOMAIN(ctx, d, h) {
			return nil, errNXDOMAIN
		}
		return ips, err
	}, dial: func(ctx context.Context, a string) (net.Conn, error) { return d.DialContext(ctx, "tcp", a) }, prefixes: prefixes}
	if doh != nil {
		en.resolveDetailed = doh.addressesDetailed
		en.dnsRecords = doh.records
	} else {
		en.resolveDNS = func(ctx context.Context, h string) ([]netip.Addr, string, string, error) {
			ips, err := resolver.LookupNetIP(ctx, "ip", h+".")
			if isNotFound(err) && confirmNXDOMAIN(ctx, d, h) {
				return nil, "system_fallback", "dns_nxdomain_confirmed", errNXDOMAIN
			}
			return ips, "system_fallback", "", err
		}
	}
	if *health {
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		defer cancel()
		en.resolveDetailed = doh.addressesDetailed
		en.health = true
		en.dnsRecords = nil
		checks := canaryHealth(ctx, en.probeHTTPS, doh)
		if err := json.NewEncoder(os.Stdout).Encode(checks); err != nil {
			return err
		}
		if !checks.Healthy {
			os.Exit(42)
		}
		return nil
	}
	if *prefilter {
		return runDNSPrefilter(names, doh, *workers, os.Stdout)
	}
	jobs := make(chan string, len(names))
	for _, h := range names {
		jobs <- h
	}
	close(jobs)
	results := make(chan Result, len(names))
	var wg sync.WaitGroup
	for i := 0; i < *workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range jobs {
				ctx, cancel := context.WithTimeout(context.Background(), *timeout)
				results <- en.probe(ctx, h)
				cancel()
			}
		}()
	}
	wg.Wait()
	close(results)
	enc := json.NewEncoder(os.Stdout)
	for r := range results {
		if e := enc.Encode(r); e != nil {
			return e
		}
	}
	return nil
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
