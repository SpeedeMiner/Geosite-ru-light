package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/html"
)

const officialSourceDeadline = 30 * time.Second
const officialRequestTimeout = 8 * time.Second
const officialHostCap = 5000

var officialToken = regexp.MustCompile(`[A-Za-z0-9_.-]+`)
var officialComment = regexp.MustCompile(`(?s)<!--.*?-->`)

type officialFailure string

func (e officialFailure) Error() string { return string(e) }

// Host facts only: never inspect HTML attributes, comments or hidden text.
// Boundaries mirror the ASCII hostname extractor (including wildcard/email exclusion).
func officialParseHosts(raw []byte, s officialSource) ([]string, error) {
	if !utf8.Valid(raw) {
		return nil, officialFailure("fetch_or_parse_failed")
	}
	text := strings.TrimPrefix(string(raw), "\ufeff")
	parts := []string{}
	switch s.Parser {
	case "html":
		z := html.NewTokenizer(strings.NewReader(text))
		hidden := []string{}
		for {
			kind := z.Next()
			if kind == html.ErrorToken {
				if z.Err() != io.EOF {
					return nil, z.Err()
				}
				break
			}
			if kind == html.TextToken {
				if len(hidden) == 0 {
					parts = append(parts, string(z.Text()))
				}
				continue
			}
			if kind != html.StartTagToken && kind != html.EndTagToken && kind != html.SelfClosingTagToken {
				continue
			}
			name, _ := z.TagName()
			tag := string(name)
			switch tag {
			case "script", "style", "template", "noscript":
				if kind == html.StartTagToken {
					hidden = append(hidden, tag)
				}
				if kind == html.EndTagToken && len(hidden) > 0 && hidden[len(hidden)-1] == tag {
					hidden = hidden[:len(hidden)-1]
				}
			}
		}
		if len(parts) == 0 {
			return nil, officialFailure("fetch_or_parse_failed")
		}
	case "markdown":
		parts = append(parts, officialComment.ReplaceAllString(text, ""))
	case "json_endpoints", "openapi_json":
		var doc map[string]json.RawMessage
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			return nil, err
		}
		key, field := "endpoints", "address"
		if s.Parser == "openapi_json" {
			key, field = "servers", "url"
			var version *string
			if json.Unmarshal(doc["openapi"], &version) != nil || version == nil {
				return nil, officialFailure("fetch_or_parse_failed")
			}
		}
		var rows []map[string]json.RawMessage
		if json.Unmarshal(doc[key], &rows) != nil || rows == nil || (key == "endpoints" && len(rows) == 0) {
			return nil, officialFailure("fetch_or_parse_failed")
		}
		for _, row := range rows {
			var value *string
			if json.Unmarshal(row[field], &value) != nil || value == nil {
				return nil, officialFailure("fetch_or_parse_failed")
			}
			parts = append(parts, *value)
		}
	default:
		return nil, officialFailure("fetch_or_parse_failed")
	}
	hosts := map[string]bool{}
	for _, part := range parts {
		for _, pos := range officialToken.FindAllStringIndex(part, -1) {
			if pos[0] > 0 && strings.ContainsRune("@*", rune(part[pos[0]-1])) {
				continue
			}
			h := strings.ToLower(part[pos[0]:pos[1]])
			if !officialCanonical(h) || !discoveryShared(h, s.Suffixes) {
				continue
			}
			hosts[h] = true
			if len(hosts) > officialHostCap {
				return nil, officialFailure("fetch_or_parse_failed")
			}
		}
	}
	if len(hosts) == 0 {
		return nil, officialFailure("zero_hosts_extracted")
	}
	for _, h := range s.Anchors {
		if !hosts[h] {
			return nil, officialFailure("missing_endpoint_anchors")
		}
	}
	out := make([]string, 0, len(hosts))
	for h := range hosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out, nil
}

type officialCacheEntry map[string]any

func officialSourceKey(s officialSource) string {
	raw, _ := json.Marshal(s)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	canonical, _ := fingerprintJSON(m)
	return fingerprintSHA(canonical)
}
func officialCacheHosts(entry officialCacheEntry) []string {
	rows, ok := entry["hosts"].([]any)
	if !ok {
		return nil
	}
	hosts := make([]string, 0, len(rows))
	for _, v := range rows {
		h, ok := v.(string)
		if !ok {
			return nil
		}
		hosts = append(hosts, h)
	}
	return hosts
}
func officialSameHost(raw, host string) (*url.URL, error) {
	if !officialURL(raw) {
		return nil, officialFailure("fetch_or_parse_failed")
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Hostname(), host) {
		return nil, officialFailure("fetch_or_parse_failed")
	}
	return u, nil
}
func officialPrior(s officialSource, entry officialCacheEntry) officialCacheEntry {
	if entry["source_key"] != officialSourceKey(s) || !officialSHA.MatchString(vpnAdmissionString(entry["sha256"])) {
		return nil
	}
	hosts := officialCacheHosts(entry)
	if len(hosts) == 0 || len(hosts) > officialHostCap {
		return nil
	}
	seen := map[string]bool{}
	for i, h := range hosts {
		if !officialCanonical(h) || !discoveryShared(h, s.Suffixes) || (i > 0 && hosts[i-1] >= h) {
			return nil
		}
		seen[h] = true
	}
	for _, h := range s.Anchors {
		if !seen[h] {
			return nil
		}
	}
	base, _ := url.Parse(s.URL)
	if _, err := officialSameHost(vpnAdmissionString(entry["final_url"]), base.Hostname()); err != nil {
		return nil
	}
	return entry
}
func officialValidators(entry officialCacheEntry) http.Header {
	out := http.Header{}
	for key, header := range map[string]string{"etag": "If-None-Match", "last_modified": "If-Modified-Since"} {
		v, ok := entry[key].(string)
		if !ok || len(v) == 0 || len(v) > 1024 {
			continue
		}
		valid := true
		for _, c := range v {
			if c < 32 || c >= 127 {
				valid = false
			}
		}
		if valid {
			out.Set(header, v)
		}
	}
	return out
}

type officialFetchResult struct {
	status         int
	raw            []byte
	final          string
	etag, modified any
}
type officialTransport func(context.Context, officialSource, officialCacheEntry) (officialFetchResult, error)

func officialBody(r *http.Response, cap int) ([]byte, error) {
	encoding := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
	if encoding != "" && encoding != "identity" {
		return nil, officialFailure("unsupported_content_encoding")
	}
	if r.ContentLength > int64(cap) {
		return nil, officialFailure("size_cap")
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, int64(cap)+1))
	if len(raw) > cap {
		return nil, officialFailure("size_cap")
	}
	if err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, officialFailure("truncated_response")
		}
		return nil, err
	}
	if r.ContentLength >= 0 && int64(len(raw)) != r.ContentLength {
		return nil, officialFailure("truncated_response")
	}
	return raw, nil
}
func officialHeader(r *http.Response, key string) any {
	if v, ok := r.Header[http.CanonicalHeaderKey(key)]; ok && len(v) > 0 {
		return v[0]
	}
	return nil
}

// Resolve all addresses before connecting. Any non-public result rejects the
// source; dial only a numeric validated address with normal hostname TLS.
// No proxy, automatic redirects, credentials or decompression.
func officialFetch(ctx context.Context, s officialSource, prior officialCacheEntry) (officialFetchResult, error) {
	return officialFetchWith(ctx, s, prior, net.DefaultResolver.LookupNetIP, func(ctx context.Context, ip netip.Addr, req *http.Request) (*http.Response, error) {
		d := net.Dialer{Timeout: officialRequestTimeout}
		t := &http.Transport{DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 1 << 20, TLSHandshakeTimeout: officialRequestTimeout, ResponseHeaderTimeout: officialRequestTimeout,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				c, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), "443"))
				if err != nil {
					return nil, err
				}
				peer, ok := c.RemoteAddr().(*net.TCPAddr)
				if !ok || peer.AddrPort().Addr().Unmap() != ip {
					c.Close()
					return nil, officialFailure("fetch_or_parse_failed")
				}
				return c, nil
			}}
		return t.RoundTrip(req.WithContext(ctx))
	})
}
func officialFetchWith(ctx context.Context, s officialSource, prior officialCacheEntry, lookup func(context.Context, string, string) ([]netip.Addr, error), roundTrip func(context.Context, netip.Addr, *http.Request) (*http.Response, error)) (officialFetchResult, error) {
	empty := officialFetchResult{}
	base, _ := url.Parse(s.URL)
	rawURL := s.URL
	for hop := 0; hop <= 3; hop++ {
		u, err := officialSameHost(rawURL, base.Hostname())
		if err != nil {
			return empty, err
		}
		ips, err := lookup(ctx, "ip", u.Hostname())
		if err != nil {
			return empty, officialFailure("dns_failure")
		}
		if len(ips) == 0 {
			return empty, officialFailure("non_public_dns")
		}
		set := map[string]netip.Addr{}
		for _, ip := range ips {
			if !publicASNIP(ip) || ip.Zone() != "" {
				return empty, officialFailure("non_public_dns")
			}
			set[ip.String()] = ip
		}
		names := make([]string, 0, len(set))
		for k := range set {
			names = append(names, k)
		}
		sort.Strings(names)
		redirected := false
		for _, name := range names[:min(4, len(names))] {
			attempt, cancel := context.WithTimeout(ctx, officialRequestTimeout)
			req, err := http.NewRequestWithContext(attempt, "GET", rawURL, nil)
			if err != nil {
				cancel()
				return empty, err
			}
			req.Header.Set("User-Agent", "Geosite-RU-Light-Endpoint-Discovery/1.0")
			req.Header.Set("Accept-Encoding", "identity")
			req.Header.Set("Accept", "text/html, text/markdown, application/json, text/plain")
			if prior["final_url"] == rawURL {
				for k, v := range officialValidators(prior) {
					req.Header[k] = v
				}
			}
			resp, err := roundTrip(attempt, set[name], req)
			if err != nil {
				cancel()
				if ctx.Err() != nil {
					return empty, ctx.Err()
				}
				continue
			}
			result := officialFetchResult{status: resp.StatusCode, final: rawURL, etag: officialHeader(resp, "ETag"), modified: officialHeader(resp, "Last-Modified")}
			switch resp.StatusCode {
			case 301, 302, 303, 307, 308:
				loc := resp.Header.Get("Location")
				resp.Body.Close()
				cancel()
				if loc == "" {
					return empty, officialFailure("fetch_or_parse_failed")
				}
				// Validate the raw reference too; URL resolution must not hide controls.
				if strings.ContainsRune(loc, '\\') || strings.IndexFunc(loc, func(c rune) bool { return c < 33 || c == 127 }) >= 0 {
					return empty, officialFailure("fetch_or_parse_failed")
				}
				target, err := u.Parse(loc)
				if err != nil {
					return empty, err
				}
				rawURL = target.String()
				if _, err = officialSameHost(rawURL, base.Hostname()); err != nil {
					return empty, err
				}
				redirected = true
			case 304:
				resp.Body.Close()
				cancel()
				if prior["final_url"] != rawURL || len(officialValidators(prior)) == 0 {
					return empty, officialFailure("fetch_or_parse_failed")
				}
				return result, nil
			case 200:
				result.raw, err = officialBody(resp, s.MaxBytes)
				resp.Body.Close()
				cancel()
				if err != nil {
					var failure officialFailure
					if errors.As(err, &failure) {
						return empty, err
					}
					if ctx.Err() != nil {
						return empty, ctx.Err()
					}
					continue
				}
				return result, nil
			default:
				resp.Body.Close()
				cancel()
				return empty, officialFailure(fmt.Sprintf("http_%d", resp.StatusCode))
			}
			if redirected {
				break
			}
		}
		if !redirected {
			return empty, officialFailure("transport_unavailable")
		}
	}
	return empty, officialFailure("redirect_limit")
}

func officialCollect(ctx context.Context, sources []officialSource, cache map[string]officialCacheEntry, classify func(string) string, transport officialTransport) (map[string]any, map[string]officialCacheEntry) {
	next := map[string]officialCacheEntry{}
	reports := []map[string]any{}
	candidates := map[string][]map[string]any{}
	observed := map[string]bool{}
	for _, s := range sources {
		prior := officialPrior(s, cache[s.ID])
		filtered := map[string]int{}
		row := map[string]any{"id": s.ID, "owner": s.Owner, "url": s.URL, "source_health": "disabled", "candidates": 0, "filtered": filtered}
		if *s.Enabled {
			entry, status, err := func() (officialCacheEntry, int, error) {
				sourceCtx, cancel := context.WithTimeout(ctx, officialSourceDeadline)
				defer cancel()
				f, err := transport(sourceCtx, s, prior)
				if sourceCtx.Err() != nil {
					return nil, 0, officialFailure("source_timeout")
				}
				if err != nil {
					return nil, 0, err
				}
				base, _ := url.Parse(s.URL)
				if _, err = officialSameHost(f.final, base.Hostname()); err != nil {
					return nil, 0, err
				}
				if f.status == 304 {
					if prior == nil || prior["final_url"] != f.final || len(officialValidators(prior)) == 0 {
						return nil, 0, officialFailure("fetch_or_parse_failed")
					}
					return prior, 304, nil
				}
				if f.status != 200 {
					return nil, 0, officialFailure("fetch_or_parse_failed")
				}
				if len(f.raw) > s.MaxBytes {
					return nil, 0, officialFailure("size_cap")
				}
				sha := fingerprintSHA(f.raw)
				hosts := officialCacheHosts(prior)
				if prior["sha256"] != sha {
					hosts, err = officialParseHosts(f.raw, s)
					if err != nil {
						return nil, 0, err
					}
				}
				if len(hosts) == 0 {
					return nil, 0, officialFailure("zero_hosts_extracted")
				}
				values := make([]any, len(hosts))
				for i, h := range hosts {
					values[i] = h
				}
				return officialCacheEntry{"source_key": officialSourceKey(s), "sha256": sha, "hosts": values, "final_url": f.final, "etag": f.etag, "last_modified": f.modified}, 200, nil
			}()
			if err != nil {
				if prior != nil {
					next[s.ID] = prior
				}
				reason := "fetch_or_parse_failed"
				var failure officialFailure
				if errors.As(err, &failure) {
					reason = string(failure)
				}
				row["source_health"] = "degraded"
				row["reason"] = reason
			} else {
				next[s.ID] = entry
				hosts := officialCacheHosts(entry)
				count := 0
				for _, h := range hosts {
					observed[h] = true
					if reason := classify(h); reason != "" {
						filtered[reason]++
						continue
					}
					count++
					candidates[h] = append(candidates[h], map[string]any{"source_id": s.ID, "owner": s.Owner, "documentation_url": s.URL, "content_sha256": entry["sha256"]})
				}
				row["source_health"] = "healthy"
				row["http_status"] = status
				row["content_sha256"] = entry["sha256"]
				row["extracted"] = len(hosts)
				row["candidates"] = count
			}
		}
		reports = append(reports, row)
	}
	names := make([]string, 0, len(observed))
	for h := range observed {
		names = append(names, h)
	}
	sort.Strings(names)
	rows := []map[string]any{}
	for _, h := range names {
		p := candidates[h]
		if len(p) == 0 {
			continue
		}
		sort.Slice(p, func(i, j int) bool { return p[i]["source_id"].(string) < p[j]["source_id"].(string) })
		rows = append(rows, map[string]any{"host": h, "rule": "full:" + h, "provenance": p})
	}
	return map[string]any{"schema_version": 1, "production_authorization": false, "sources": reports, "observed_hosts": names, "candidates": rows}, next
}

func officialSourcesSummary(report map[string]any) string {
	healthy, degraded, disabled := 0, 0, 0
	var degradedItems []string
	if sources, ok := report["sources"].([]map[string]any); ok {
		for _, row := range sources {
			switch row["source_health"] {
			case "healthy":
				healthy++
			case "degraded":
				degraded++
				reason := "unknown"
				if r, ok := row["reason"].(string); ok && r != "" {
					reason = r
				}
				degradedItems = append(degradedItems, fmt.Sprintf("%v:%s", row["id"], reason))
			case "disabled":
				disabled++
			}
		}
	}
	if degraded == 0 {
		return fmt.Sprintf("OFFICIAL_SOURCES healthy=%d degraded=0 disabled=%d", healthy, disabled)
	}
	return fmt.Sprintf("OFFICIAL_SOURCES healthy=%d degraded=%d disabled=%d degraded_sources=%s", healthy, degraded, disabled, strings.Join(degradedItems, ","))
}

func officialCollectCommand(raw io.Reader, output io.Writer) error {
	var in struct {
		officialPolicy
		Registry json.RawMessage            `json:"registry"`
		Cache    map[string]json.RawMessage `json:"cache"`
	}
	// Cache can be 16 MiB, separate from the smaller report-admission limit.
	data, err := io.ReadAll(io.LimitReader(raw, 24*1024*1024+1))
	if err != nil {
		return err
	}
	if len(data) > 24*1024*1024 {
		return fmt.Errorf("official collect input too large")
	}
	if err = json.Unmarshal(data, &in); err != nil {
		return err
	}
	registry, err := officialRegistry(in.Registry)
	if err != nil {
		return err
	}
	var order struct {
		Sources []officialSource `json:"sources"`
	}
	if err = json.Unmarshal(in.Registry, &order); err != nil {
		return err
	}
	sources := make([]officialSource, 0, len(registry))
	for _, s := range order.Sources {
		sources = append(sources, registry[s.ID])
	}
	cache := map[string]officialCacheEntry{}
	for id, raw := range in.Cache {
		var entry officialCacheEntry
		if json.Unmarshal(raw, &entry) == nil {
			cache[id] = entry
		}
	}
	classify, err := officialLevel0(in.officialPolicy)
	if err != nil {
		return err
	}
	report, next := officialCollect(context.Background(), sources, cache, classify, officialFetch)
	out, err := fingerprintJSON(map[string]any{"report": report, "cache": next})
	if err != nil {
		return err
	}
	_, err = io.Copy(output, bytes.NewReader(out))
	return err
}
