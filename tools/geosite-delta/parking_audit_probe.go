package main

// The parking audit uses the existing system curl for the actual page request
// to retain its TLS/transport exit codes and diagnostic receipt. Go owns the
// URL policy, pinned IP selection, redirect traversal, decoding and verdict.
import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/html"
	"golang.org/x/text/encoding/charmap"
)

var parkingAuditCharset = regexp.MustCompile(`(?i)charset\s*=\s*['"]?([a-zA-Z0-9_-]+)`)
var parkingAuditWAF = regexp.MustCompile(`(?i)just a moment|attention required|checking your browser|verify you are human|access denied`)
var parkingAuditLander = regexp.MustCompile(`(?i)/lander(?:/|$)`)

type parkingAuditPageResult struct {
	Status  string          `json:"status"`
	Title   string          `json:"title"`
	Markers []parkingSignal `json:"markers"`
}
type parkingAuditResolveFunc func(context.Context, string, bool) parkingAuditDNSResult
type parkingAuditFetchFunc func(context.Context, string, string, string) (parkingAuditDNSRow, []byte, error)

func parkingAuditURL(raw, scheme string) (*url.URL, string, error) {
	fail := func() (*url.URL, string, error) {
		return nil, "", fmt.Errorf("unsupported, non-public or compacted redirect")
	}
	if scheme != "https" && scheme != "http" {
		return fail()
	}
	for _, c := range raw {
		if c < 32 || c == '\\' || c == 127 {
			return fail()
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != scheme || u.User != nil || u.Opaque != "" {
		return fail()
	}
	if strings.HasPrefix(u.Hostname(), ".") {
		return fail()
	}
	host := ctNormalize(u.Hostname())
	if !parkingAuditHost(host) {
		return fail()
	}
	port := "443"
	if scheme == "http" {
		port = "80"
	}
	if p := u.Port(); p != "" && p != port {
		return fail()
	}
	// Match the exact pinned host in curl even for a U-label, mixed-case or
	// trailing-dot redirect. The original textual URL stays in the receipt.
	explicit := u.Port() != ""
	u.Host = host
	if explicit {
		u.Host = host + ":" + port
	}
	return u, host, nil
}

func parkingAuditDecode(body []byte, ctype string) string {
	raw := strings.ToValidUTF8(string(body), "\uFFFD")
	if match := parkingAuditCharset.FindStringSubmatch(ctype + " " + vpnLimitRunes(raw, 4096)); match != nil {
		var charset *charmap.Charmap
		switch strings.ToLower(match[1]) {
		case "windows-1251", "cp1251":
			charset = charmap.Windows1251
		case "koi8-r":
			charset = charmap.KOI8R
		case "iso-8859-5":
			charset = charmap.ISO8859_5
		}
		if charset != nil {
			if decoded, err := charset.NewDecoder().Bytes(body); err == nil {
				return string(decoded)
			}
		}
	}
	return raw
}
func parkingAuditText(raw string) (string, string) {
	z := html.NewTokenizer(strings.NewReader(raw))
	stack := []string{}
	titles, visible := []string{}, []string{}
	has := func(tag string) bool {
		for _, s := range stack {
			if s == tag {
				return true
			}
		}
		return false
	}
	for {
		switch tt := z.Next(); tt {
		case html.ErrorToken:
			return vpnLimitRunes(strings.Join(strings.FieldsFunc(strings.Join(titles, " "), vpnPythonSpace), " "), 300), strings.Join(strings.FieldsFunc(strings.Join(visible, " "), vpnPythonSpace), " ")
		case html.StartTagToken, html.SelfClosingTagToken:
			typ := z.Token()
			tag := typ.Data
			if tag != "script" && tag != "style" {
				z.NextIsNotRawText()
			}
			if tag == "title" || tag == "script" || tag == "style" || tag == "template" {
				if tt == html.StartTagToken {
					stack = append(stack, tag)
				}
			}
		case html.EndTagToken:
			tag := z.Token().Data
			for i := len(stack) - 1; i >= 0; i-- {
				if stack[i] == tag {
					stack = append(stack[:i], stack[i+1:]...)
					break
				}
			}
		case html.TextToken:
			text := string(z.Text())
			if has("title") {
				titles = append(titles, text)
			}
			if !has("script") && !has("style") && !has("template") {
				visible = append(visible, text)
			}
		}
	}
}
func (r *parkingRegistry) parkingAuditPage(body []byte, headers parkingAuditDNSRow, rawURL string, code int) parkingAuditPageResult {
	title, visible := parkingAuditText(parkingAuditDecode(body, vpnText(headers, "content-type")))
	markers := r.matches("html_content", []any{visible})
	if u, err := url.Parse(rawURL); err == nil {
		host := strings.ToLower(u.Hostname())
		matched := false
		for _, strength := range []string{"strong", "supporting"} {
			for _, p := range r.Categories["http_redirect"][strength] {
				if p.Match == "suffix" && (host == p.Value || strings.HasSuffix(host, "."+p.Value)) {
					matched = true
				}
			}
		}
		if matched {
			markers = append(markers, r.redirect(rawURL)...)
		}
		path := u.EscapedPath()
		if parkingAuditLander.MatchString(path) {
			markers = append(markers, r.matches("http_redirect", []any{path})...)
		}
	}
	ids := map[string]bool{}
	for _, m := range markers {
		ids[m.ID] = true
	}
	status := "RESPONDED"
	switch {
	case code == 401 || code == 403 || code == 429 || code == 451 || code == 503 || parkingAuditWAF.MatchString(title):
		status = "WAF_OR_RESTRICTED"
	case code < 200 || code >= 300:
		status = "HTTP_NON_SUCCESS"
	case ids["icq_shutdown"]:
		status = "SERVICE_CLOSED_SIGNAL"
	case ids["expired_ru"] || ids["expired_en"]:
		status = "EXPIRED_SIGNAL"
	case ids["for_sale_en"] || ids["for_sale_ru"] || ids["parked_en"] || ids["parked_ru"] || ids["parking_host"]:
		status = "PARKING_SIGNAL"
	case ids["shutdown_ru"] || ids["default_hosting"] || ids["lander_path"]:
		status = "WEAK_SIGNAL"
	case len(body) == 0 || visible == "":
		status = "EMPTY_OR_NON_HTML"
	}
	return parkingAuditPageResult{status, title, markers}
}

func parkingAuditReadFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return []byte{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("parking transfer exceeds size limit")
	}
	return body, nil
}
func parkingAuditHeaders(raw []byte) parkingAuditDNSRow {
	headers := parkingAuditDNSRow{}
	// Match the legacy ISO-8859-1 header decoding and retain only five keys.
	text, _ := charmap.ISO8859_1.NewDecoder().Bytes(raw)
	for _, line := range strings.Split(string(text), "\n") {
		if strings.HasPrefix(line, "HTTP/") {
			headers = parkingAuditDNSRow{}
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(key)
		switch key {
		case "location", "content-type", "server", "content-length", "cf-mitigated":
			headers[key] = vpnLimitRunes(vpnTrim(value), 2000)
		}
	}
	return headers
}
func parkingAuditFetch(ctx context.Context, raw, host, ip string) (parkingAuditDNSRow, []byte, error) {
	scheme := "https"
	if strings.HasPrefix(raw, "http://") {
		scheme = "http"
	}
	u, target, err := parkingAuditURL(raw, scheme)
	if err != nil || target != host || !parkingAuditPublic(ip) {
		return nil, nil, fmt.Errorf("invalid pinned parking endpoint")
	}
	directory, err := os.MkdirTemp("", "geosite-parking-")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(directory)
	bodyPath, headersPath := filepath.Join(directory, "body"), filepath.Join(directory, "headers")
	addr := ip
	if strings.Contains(ip, ":") {
		addr = "[" + ip + "]"
	}
	port := "443"
	if scheme == "http" {
		port = "80"
	}
	attempt, cancel := context.WithTimeout(ctx, 13*time.Second)
	defer cancel()
	cmd := exec.CommandContext(attempt, "curl", "--disable", "--globoff", "--noproxy", "*", "--proto", "="+scheme, "--connect-timeout", "4", "--max-time", "10", "--max-filesize", "1048576", "--resolve", host+":"+port+":"+addr, "-sS", "-A", "GeoSite-read-only-audit/1.0", "-H", "Accept: text/html,*/*;q=0.5", "-D", headersPath, "-o", bodyPath, "-w", "%{http_code}", "--", u.String())
	stdout, stderr := &parkingAuditBuffer{limit: 8192}, &parkingAuditBuffer{limit: 8192}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	exit := 0
	err = cmd.Run()
	if attempt.Err() != nil {
		return nil, nil, attempt.Err()
	}
	if stdout.overflow || stderr.overflow {
		return nil, nil, fmt.Errorf("parking transfer diagnostics exceed size limit")
	}
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return nil, nil, err
		}
		exit = ee.ExitCode()
	}
	code, _ := strconv.Atoi(stdout.buf.String())
	headers, err := parkingAuditReadFile(headersPath, 1048576)
	if err != nil {
		return nil, nil, err
	}
	body, err := parkingAuditReadFile(bodyPath, 1048576)
	if err != nil {
		return nil, nil, err
	}
	hop := parkingAuditDNSRow{"url": raw, "ip": ip, "http": code, "curl_exit": exit, "error": vpnLimitRunes(strings.ToValidUTF8(stderr.buf.String(), "\uFFFD"), 500), "headers": parkingAuditHeaders(headers), "body_bytes": len(body), "body_sha256": fmt.Sprintf("%x", sha256.Sum256(body))}
	return hop, body, nil
}

func parkingAuditStamp(now time.Time) string {
	now = now.UTC().Truncate(time.Microsecond)
	if now.Nanosecond() == 0 {
		return now.Format("2006-01-02T15:04:05-07:00")
	}
	return now.Format("2006-01-02T15:04:05.000000-07:00")
}
func parkingAuditInt(v any) int {
	if n, ok := v.(int); ok {
		return n
	}
	n, _ := vpnEvidenceInt(v)
	return int(n)
}
func (r *parkingRegistry) parkingAuditProbe(ctx context.Context, host string, retry, diagnostic bool, previous parkingAuditDNSRow, resolve parkingAuditResolveFunc, fetch parkingAuditFetchFunc, now func() time.Time) parkingAuditDNSRow {
	scheme := "https"
	if diagnostic {
		scheme = "http"
	}
	unicodeHost, e := ctIDNA.ToUnicode(host)
	if e != nil {
		unicodeHost = host
	}
	hops := []parkingAuditDNSRow{}
	row := parkingAuditDNSRow{"domain": host, "unicode": unicodeHost, "checked_at": parkingAuditStamp(now()), "confirmed_parked": false, "final_url": nil}
	if diagnostic {
		row["diagnostic_only"], row["authenticated_transport"] = true, false
	}
	seen := map[string]bool{}
	raw := scheme + "://" + host + "/"
	allSignals := []parkingSignal{}
	fail := func(err error) { row["status"], row["error"] = "UNCONFIRMED", vpnLimitRunes(err.Error(), 500) }
	for range 5 {
		parsed, target, err := parkingAuditURL(raw, scheme)
		if err != nil {
			fail(err)
			break
		}
		// Only default ports are accepted, so omit them from the loop key.
		parsed.Host = target
		key := parsed.String()
		if seen[key] {
			row["status"] = "REDIRECT_LOOP"
			break
		}
		seen[key] = true
		resolved := resolve(ctx, target, retry)
		ips, evidence := resolved.IPs, resolved.Evidence
		if len(ips) == 0 && diagnostic && retry && target == host {
			reuse := parkingAuditReuse(host, previous, evidence, now())
			ips = reuse.IPs
			if len(reuse.Evidence) > 0 {
				row["reused_same_pass_dns"] = parkingAuditDNSRow{"checked_at": previous["checked_at"], "records": reuse.Evidence}
			}
		}
		signals := r.parkingAuditDNSSignals(ips, evidence, target)
		allSignals = append(allSignals, signals...)
		if len(ips) == 0 {
			hops = append(hops, parkingAuditDNSRow{"url": raw, "dns": evidence})
			row["status"] = "DNS_UNCONFIRMED"
			break
		}
		var hop parkingAuditDNSRow
		var body []byte
		for _, ip := range ips[:min(2, len(ips))] {
			hop, body, err = fetch(ctx, raw, target, ip)
			if err != nil {
				break
			}
			hop["dns"] = evidence
			hops = append(hops, hop)
			if parkingAuditInt(hop["http"]) != 0 || parkingAuditInt(hop["curl_exit"]) == 0 {
				break
			}
		}
		if err != nil {
			fail(err)
			break
		}
		code, exit := parkingAuditInt(hop["http"]), parkingAuditInt(hop["curl_exit"])
		if exit != 0 {
			row["status"] = "TRANSFER_ERROR"
			if exit == 35 || exit == 51 || exit == 60 {
				row["status"] = "TLS_ERROR"
			}
			break
		}
		headers := vpnAdmissionMap(hop["headers"])
		location := vpnText(headers, "location")
		if location != "" && (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
			base, e := url.Parse(raw)
			next, e2 := url.Parse(location)
			if e != nil || e2 != nil {
				fail(fmt.Errorf("invalid redirect"))
				break
			}
			raw = base.ResolveReference(next).String()
			row["redirect_target"] = raw
			if diagnostic {
				row["status"] = "HTTP_REDIRECT"
				break
			}
			continue
		}
		page := r.parkingAuditPage(body, headers, raw, code)
		row["status"], row["title"], row["markers"] = page.Status, page.Title, page.Markers
		// Only the final hop's exact DNS and strong independent categories.
		if !diagnostic && code >= 200 && code < 300 && page.Status != "WAF_OR_RESTRICTED" && page.Status != "RESPONDED" {
			independent := append([]parkingSignal{}, signals...)
			for _, m := range page.Markers {
				if m.Category != "http_redirect" || target != host {
					independent = append(independent, m)
				}
			}
			row["confirmed_parked"] = parkingConfirmed(independent)
		}
		break
	}
	if row["status"] == nil {
		row["status"] = "REDIRECT_LIMIT"
	}
	row["hops"] = hops
	if len(hops) > 0 {
		row["final_url"] = hops[len(hops)-1]["url"]
	}
	if len(allSignals) > 0 {
		row["dns_parking_signals"] = allSignals
	}
	return row
}
func (r *parkingRegistry) parkingAuditLiveProbe(ctx context.Context, host string, retry, diagnostic bool, previous parkingAuditDNSRow) parkingAuditDNSRow {
	attempt, cancel := context.WithTimeout(ctx, 7*time.Minute)
	defer cancel()
	return r.parkingAuditProbe(attempt, host, retry, diagnostic, previous, func(ctx context.Context, h string, retry bool) parkingAuditDNSResult {
		return parkingAuditResolve(ctx, h, retry, parkingAuditDig, parkingAuditDoH)
	}, parkingAuditFetch, time.Now)
}
func (r *parkingRegistry) parkingAuditExamine(ctx context.Context, host string) parkingAuditDNSRow {
	return parkingAuditExamine(ctx, host, r.parkingAuditLiveProbe, func(ctx context.Context, host string) parkingAuditDNSRow {
		return parkingAuditInventory(ctx, host, parkingAuditDig, parkingAuditDoH)
	})
}
func parkingAuditExamine(ctx context.Context, host string, probe func(context.Context, string, bool, bool, parkingAuditDNSRow) parkingAuditDNSRow, inventory func(context.Context, string) parkingAuditDNSRow) parkingAuditDNSRow {
	secure, www := probe(ctx, host, true, false, nil), probe(ctx, "www."+host, true, false, nil)
	row := parkingAuditDNSRow{"host": host, "https": secure, "www_https": www}
	registrar := false
	for _, probe := range []parkingAuditDNSRow{secure, www} {
		signals, _ := probe["dns_parking_signals"].([]parkingSignal)
		for _, s := range signals {
			registrar = registrar || s.ID == "registrar_parking_dns"
		}
	}
	if registrar {
		for _, a := range []struct {
			key, target string
			secure      parkingAuditDNSRow
		}{{"http_diagnostic", host, secure}, {"www_http_diagnostic", "www." + host, www}} {
			if a.secure["status"] != "EXPIRED_SIGNAL" && a.secure["status"] != "RESPONDED" {
				row[a.key] = probe(ctx, a.target, true, true, a.secure)
			}
		}
	}
	for k, v := range inventory(ctx, host) {
		row[k] = v
	}
	return row
}
