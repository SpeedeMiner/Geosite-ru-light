package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/net/html"
	"golang.org/x/net/html/charset"
	"golang.org/x/net/publicsuffix"
)

type ruBlockedResolver interface {
	LookupNS(context.Context, string) ([]*net.NS, error)
	LookupCNAME(context.Context, string) (string, error)
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

type ruBlockedDNSResult struct {
	FallbackWWW bool
	host        string
	cname       string
	ips         []netip.Addr
	reason      string
}

func ruBlockedDNS(ctx context.Context, resolver ruBlockedResolver, host string, parking *parkingRegistry, shared map[string]bool, ru, private, excluded ruBlockedIndex) ruBlockedDNSResult {
	probe := func(name string) ruBlockedDNSResult {
		ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		out := ruBlockedDNSResult{host: name}
		if ruBlockedMatch(shared, name) {
			out.reason = "shared_cdn_cname"
			return out
		}
		// NS records normally exist at the zone apex, not at www.
		zone := name
		var ns []*net.NS
		var errNS error
		for {
			ns, errNS = resolver.LookupNS(ctx, zone)
			if errNS == nil {
				break
			}
			d, ok := errNS.(*net.DNSError)
			if !ok || !d.IsNotFound {
				break
			}
			i := strings.IndexByte(zone, '.')
			if i < 0 {
				break
			}
			zone = zone[i+1:]
			if !strings.Contains(zone, ".") {
				break
			}
		}
		if errNS != nil {
			out.reason = "dns_error"
			return out
		}
		for _, n := range ns {
			if n != nil && len(parking.matches("dns_ns", []any{n.Host})) > 0 {
				out.reason = "parked_dns"
				return out
			}
		}
		cname, err := resolver.LookupCNAME(ctx, name)
		if d, ok := err.(*net.DNSError); err != nil && (!ok || !d.IsNotFound) {
			out.reason = "dns_error"
			return out
		}
		cname = strings.TrimSuffix(strings.ToLower(cname), ".")
		out.cname = cname
		if len(parking.matches("dns_cname", []any{cname})) > 0 {
			out.reason = "parked_dns"
			return out
		}
		for suffix := cname; suffix != ""; {
			if shared[suffix] {
				out.reason = "shared_cdn_cname"
				return out
			}
			i := strings.IndexByte(suffix, '.')
			if i < 0 {
				break
			}
			suffix = suffix[i+1:]
		}
		ips, err := resolver.LookupNetIP(ctx, "ip", name)
		if err != nil {
			if dns, ok := err.(*net.DNSError); !ok || !dns.IsNotFound {
				out.reason = "dns_error"
			}
			return out
		}
		out.ips = ips
		sort.Slice(out.ips, func(i, j int) bool { return out.ips[i].Less(out.ips[j]) })
		if len(ips) > 0 {
			out.reason = ruBlockedCheckIPs(ips, ru, private, excluded)
		}
		return out
	}
	result := probe(host)
	if result.reason == "" && len(result.ips) == 0 {
		result = probe("www." + host)
		result.FallbackWWW = result.reason == "" && len(result.ips) > 0
	}
	if result.reason == "" && len(result.ips) == 0 {
		result.reason = "no_ip"
	}
	return result
}

type ruBlockedPage struct {
	Status  int
	Header  http.Header
	Body    []byte
	Primary netip.Addr
}
type ruBlockedFetch func(context.Context, *url.URL, []netip.Addr) (ruBlockedPage, error)

func ruBlockedHTTPS(ctx context.Context, u *url.URL, ips []netip.Addr) (ruBlockedPage, error) {
	var result ruBlockedPage
	if len(ips) == 0 {
		return result, fmt.Errorf("no verified IP")
	}
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	var primary netip.Addr
	var primaryMu sync.Mutex
	tr := &http.Transport{
		Proxy: nil, DisableCompression: true,
		TLSClientConfig: &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var err error
			for _, ip := range ips {
				var conn net.Conn
				conn, err = dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), "443"))
				if err == nil {
					primaryMu.Lock()
					primary = ip
					primaryMu.Unlock()
					return conn, nil
				}
			}
			return nil, err
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return result, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept-Language", "ru-RU,ru;q=0.9,en;q=0.5")
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	resp, err := client.Do(req)
	if err != nil {
		return result, err
	}
	defer resp.Body.Close()
	body, err := ruBlockedReadBody(resp.Body, resp.Header.Get("Content-Encoding"))
	if err != nil {
		return result, err
	}
	primaryMu.Lock()
	pinned := primary
	primaryMu.Unlock()
	return ruBlockedPage{Status: resp.StatusCode, Header: resp.Header.Clone(), Body: body, Primary: pinned}, nil
}

func ruBlockedReadBody(input io.Reader, encoding string) ([]byte, error) {
	var reader io.Reader = input
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "identity":
	case "gzip":
		z, e := gzip.NewReader(reader)
		if e != nil {
			return nil, e
		}
		defer z.Close()
		reader = z
	case "deflate":
		raw, e := io.ReadAll(io.LimitReader(input, 256*1024))
		if e != nil {
			return nil, e
		}
		z, e := zlib.NewReader(bytes.NewReader(raw))
		if e == nil {
			defer z.Close()
			reader = z
		} else {
			f := flate.NewReader(bytes.NewReader(raw))
			defer f.Close()
			reader = f
		}
	default:
		return nil, fmt.Errorf("unsupported content encoding")
	}
	body, err := io.ReadAll(io.LimitReader(reader, 128*1024+1))
	if err != nil {
		return nil, err
	}
	if len(body) > 128*1024 {
		body = body[:128*1024]
	}
	return body, nil
}

type ruBlockedObservation struct {
	FallbackWWW bool
	Host        string
	IPs         []netip.Addr
	Reason      string
	Title       string
	Cluster     string
	Primary     netip.Addr
}

var ruBlockedJS = regexp.MustCompile("(?i)(?:window\\.)?location(?:\\.replace\\s*\\(\\s*|(?:\\.href)?\\s*=\\s*)[\"']([^\"']+)[\"']")
var ruBlockedRefresh = regexp.MustCompile("(?i)^\\s*[0-9.]+\\s*;\\s*url\\s*=\\s*['\"]?([^'\"]+)")
var ruBlocked404 = regexp.MustCompile(`\b404\b`)

func ruBlockedPageText(page ruBlockedPage) (title, visible, redirect, headings, body string) {
	reader, err := charset.NewReader(bytes.NewReader(page.Body), page.Header.Get("Content-Type"))
	if err != nil {
		reader = bytes.NewReader(page.Body)
	}
	raw, _ := io.ReadAll(io.LimitReader(reader, 512*1024))
	body = string(raw)
	z := html.NewTokenizer(bytes.NewReader(raw))
	hidden := 0
	tag := ""
	var words, titles, heads strings.Builder
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		switch tt {
		case html.StartTagToken, html.SelfClosingTagToken:
			t := z.Token()
			if t.Data == "meta" {
				var equiv, content string
				for _, a := range t.Attr {
					if a.Key == "http-equiv" {
						equiv = a.Val
					}
					if a.Key == "content" {
						content = a.Val
					}
				}
				if strings.EqualFold(equiv, "refresh") {
					if m := ruBlockedRefresh.FindStringSubmatch(content); len(m) > 1 {
						redirect = strings.TrimSpace(m[1])
					}
				}
			}
			if tt == html.StartTagToken && parkingHidden(t.Data) {
				hidden++
			}
			if t.Data == "title" || t.Data == "h1" {
				tag = t.Data
			}
		case html.EndTagToken:
			t := z.Token().Data
			if parkingHidden(t) && hidden > 0 {
				hidden--
			}
			if t == tag {
				tag = ""
			}
		case html.TextToken:
			s := string(z.Text())
			if hidden == 0 {
				words.WriteString(" ")
				words.WriteString(s)
			}
			if tag == "title" {
				titles.WriteString(s)
			}
			if tag == "h1" {
				heads.WriteString(s)
			}
		}
	}
	visible = strings.Join(strings.Fields(words.String()), " ")
	if redirect == "" && ruBlockedTextCount(visible) < 80 {
		if m := ruBlockedJS.FindStringSubmatch(body); len(m) > 1 {
			redirect = m[1]
		}
	}
	return strings.TrimSpace(titles.String()), visible, redirect, heads.String(), body
}

func ruBlockedTextCount(text string) int {
	n := 0
	for _, r := range text {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			n++
		}
	}
	return n
}

func ruBlockedContent(page ruBlockedPage, registry *parkingRegistry) (title, key, redirect, reason string) {
	title, visible, redirect, head, body := ruBlockedPageText(page)
	lower := strings.ToLower(body + " " + fmt.Sprint(page.Header))
	for _, s := range []string{"welcome to nginx", "apache2 debian default page", "test page for the http server", "index of /", "аккаунт заблокирован", "сайт временно недоступен", "хостинг не оплачен", "домен не привязан"} {
		if strings.Contains(lower, s) {
			return title, "", "", "parked_or_stub"
		}
	}
	h := strings.ToLower(title + " " + head)
	for _, s := range []string{"ispmanager", "plesk", "directadmin", "fastpanel", "cpanel"} {
		if strings.Contains(h, s) {
			return title, "", "", "parked_or_stub"
		}
	}
	if len(registry.matches("html_content", []any{body, title, fmt.Sprint(page.Header)})) > 0 || len(registry.matches("http_redirect", []any{redirect, fmt.Sprint(page.Header)})) > 0 {
		return title, "", "", "parked_or_stub"
	}
	if page.Status == 200 && redirect == "" {
		if ruBlocked404.MatchString(h) {
			return title, "", "", "soft_404_or_closed"
		}
		for _, s := range []string{"not found", "403 forbidden", "502 bad gateway", "503 service unavailable", "страница не найдена", "сайт закрыт"} {
			if strings.Contains(h, s) {
				return title, "", "", "soft_404_or_closed"
			}
		}
		if strings.Contains(strings.ToLower(page.Header.Get("Content-Type")), "application/json") {
			var v any
			if json.Unmarshal(page.Body, &v) != nil || v == nil || fmt.Sprint(v) == "map[]" || fmt.Sprint(v) == "[]" || fmt.Sprint(v) == "" {
				return title, "", "", "empty_or_trivial"
			}
		} else {
			if ruBlockedTextCount(visible) < 80 {
				return title, "", "", "empty_or_trivial"
			}
		}
	}
	prefix := []rune(strings.ToLower(visible))
	if len(prefix) > 512 {
		prefix = prefix[:512]
	}
	key = fmt.Sprintf("%x", sha256.Sum256([]byte(strings.ToLower(strings.Join(strings.Fields(title), " "))+"|"+string(prefix))))
	return title, key, redirect, ""
}

func ruBlockedProbe(ctx context.Context, host string, resolve ruBlockedResolver, fetch ruBlockedFetch, registry *parkingRegistry, shared map[string]bool, ru, private, excluded ruBlockedIndex, threat map[string]bool) ruBlockedObservation {
	out := ruBlockedObservation{Host: host}
	dns := ruBlockedDNS(ctx, resolve, host, registry, shared, ru, private, excluded)
	out.FallbackWWW = dns.FallbackWWW
	out.Host = dns.host
	out.IPs = dns.ips
	if dns.reason != "" {
		out.Reason = dns.reason
		return out
	}
	if ruBlockedMatch(threat, dns.host) || ruBlockedMatch(threat, dns.cname) {
		out.Reason = "phishing_or_scam"
		return out
	}
	initial, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		out.Reason = "invalid_domain"
		return out
	}
	u := &url.URL{Scheme: "https", Host: dns.host, Path: "/"}
	seen := map[string]bool{}
	for step := 0; step <= 5; step++ {
		if seen[u.String()] {
			out.Reason = "redirect_limit"
			return out
		}
		seen[u.String()] = true
		page, e := fetch(ctx, u, dns.ips)
		if e != nil {
			out.Reason = "https_error"
			if strings.Contains(strings.ToLower(e.Error()), "certificate") || strings.Contains(strings.ToLower(e.Error()), "x509") {
				out.Reason = "tls_cert_invalid"
			}
			return out
		}
		var target string
		if page.Status >= 300 && page.Status < 400 {
			target = page.Header.Get("Location")
			if target == "" {
				out.Reason = "http_status_rejected"
				return out
			}
		} else {
			if !(page.Status >= 200 && page.Status < 300) && page.Status != 401 {
				out.Reason = "http_status_rejected"
				return out
			}
			var reason string
			out.Title, out.Cluster, target, reason = ruBlockedContent(page, registry)
			if reason != "" {
				out.Reason = reason
				return out
			}
			if target == "" {
				out.Reason = "https_ok"
				out.Host = dns.host
				out.IPs = dns.ips
				out.Primary = page.Primary
				return out
			}
		}
		if step == 5 {
			out.Reason = "redirect_limit"
			return out
		}
		ref, e := url.Parse(target)
		if e != nil {
			out.Reason = "redirect_not_direct"
			return out
		}
		next := u.ResolveReference(ref)
		if next.Scheme == "http" {
			out.Reason = "https_to_http_redirect"
			return out
		}
		if next.Scheme != "https" || next.User != nil || (next.Port() != "" && next.Port() != "443") {
			out.Reason = "redirect_not_direct"
			return out
		}
		name := strings.TrimSuffix(strings.ToLower(next.Hostname()), ".")
		root, e := publicsuffix.EffectiveTLDPlusOne(name)
		if e != nil || root != initial {
			out.Reason = "cross_domain_redirect"
			return out
		}
		if ruBlockedMatch(threat, name) || ruBlockedMatch(shared, name) {
			out.Reason = "redirect_not_direct"
			return out
		}
		dns = ruBlockedDNS(ctx, resolve, name, registry, shared, ru, private, excluded)
		if dns.reason != "" || dns.host != name || ruBlockedMatch(threat, dns.cname) {
			out.Reason = "redirect_not_direct"
			return out
		}
		next.Fragment = ""
		u = next
	}
	out.Reason = "redirect_limit"
	return out
}
