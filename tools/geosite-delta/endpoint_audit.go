package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Endpoint audits consume independent probe results. They never change rules.
type endpointHop struct {
	URL        string            `json:"url"`
	IPv4       []string          `json:"ipv4"`
	IPv6       []string          `json:"ipv6"`
	TLSOK      *bool             `json:"tls_ok"`
	SANMatch   *bool             `json:"tls_san_match"`
	Verified   bool              `json:"tls_verified"`
	Status     int               `json:"http"`
	HTTPStatus int               `json:"http_status"`
	WAF        string            `json:"waf_signature"`
	Error      string            `json:"error"`
	DNSReason  string            `json:"dns_reason"`
	Title      string            `json:"title"`
	Body       string            `json:"body_sample"`
	Headers    map[string]string `json:"headers"`
}
type endpointObservation struct {
	Host  string        `json:"host"`
	Hops  []endpointHop `json:"hops"`
	Error string        `json:"error"`
}
type endpointPair struct {
	Host   string              `json:"host"`
	RU     endpointObservation `json:"ru"`
	Runner endpointObservation `json:"runner"`
}
type endpointASNRow struct {
	Prefix   string `json:"prefix"`
	ASN      uint32 `json:"asn"`
	Country  string `json:"country"`
	Verified bool   `json:"verified"`
	Source   string `json:"source"`
}
type endpointASNEntry struct {
	prefix netip.Prefix
	row    endpointASNRow
}
type endpointASNTable []endpointASNEntry

func endpointASNLookup(table endpointASNTable, raw string) (endpointASNRow, bool) {
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return endpointASNRow{}, false
	}
	ip = ip.Unmap()
	best := -1
	var result endpointASNRow
	ambiguous := false
	for _, entry := range table {
		if !entry.prefix.Contains(ip) || entry.prefix.Bits() < best {
			continue
		}
		if entry.prefix.Bits() > best {
			best, result, ambiguous = entry.prefix.Bits(), entry.row, false
		} else if result.ASN != entry.row.ASN || result.Country != entry.row.Country {
			ambiguous = true
		}
	}
	return result, best >= 0 && !ambiguous
}

func endpointFirst(host string, obs endpointObservation) (endpointHop, bool) {
	if obs.Host != host || len(obs.Hops) == 0 {
		return endpointHop{}, false
	}
	h := obs.Hops[0]
	u, err := url.Parse(h.URL)
	return h, err == nil && u.Scheme == "https" && u.User == nil &&
		strings.EqualFold(u.Hostname(), host) && (u.Port() == "" || u.Port() == "443")
}
func endpointTLS(h endpointHop) bool {
	// Require the new explicit fields for a positive paired signal.
	return h.TLSOK != nil && *h.TLSOK && h.SANMatch != nil && *h.SANMatch && h.Verified
}
func endpointStatus(h endpointHop) int {
	if h.HTTPStatus != 0 && h.Status != 0 && h.HTTPStatus != h.Status {
		return 0
	}
	if h.HTTPStatus != 0 {
		return h.HTTPStatus
	}
	return h.Status
}
func endpointBlocked(h endpointHop) bool {
	if !endpointTLS(h) {
		return false
	}
	return endpointStatus(h) == 451 || h.WAF != "" ||
		strings.EqualFold(h.Headers["cf-mitigated"], "challenge") ||
		vpnBlockPattern.MatchString(vpnNegativeText(h.Title+"\n"+h.Body)) ||
		vpnWAFPattern.MatchString(vpnNegativeText(h.Title+"\n"+h.Body))
}
func endpointSpecial(host string) bool {
	label, _, _ := strings.Cut(host, ".")
	switch label {
	case "api", "auth", "pay", "s3", "ws", "cdn", "push", "grpc":
		return true
	}
	return false
}
func endpointVerdict(p endpointPair) (string, string) {
	ru, rok := endpointFirst(p.Host, p.RU)
	run, gok := endpointFirst(p.Host, p.Runner)
	if !rok || !gok || !endpointTLS(ru) || endpointBlocked(ru) || ru.Error != "" || p.RU.Error != "" {
		return "UNKNOWN", "insufficient_ru_evidence"
	}
	status := endpointStatus(ru)
	service := status >= 200 && status < 300
	if endpointSpecial(p.Host) {
		service = service || status == 400 || status == 401 || status == 404 || status == 405
	}
	if !service {
		return "UNKNOWN", "ambiguous_ru_http"
	}
	if endpointBlocked(run) {
		return "RU_ONLY", "runner_blocked"
	}
	err := p.Runner.Error
	if err == "" {
		err = run.Error
	}
	switch err {
	case "tcp_timeout", "tcp_reset", "tls_timeout", "tls_handshake_failed", "tls_cert_invalid", "tls_error", "http_timeout":
		return "RU_ONLY", "runner_transport_failure"
	}
	if endpointTLS(run) && err == "" {
		n := endpointStatus(run)
		if n >= 200 && n < 300 || endpointSpecial(p.Host) && (n == 400 || n == 401 || n == 404 || n == 405) {
			return "GLOBAL", "both_endpoints_respond"
		}
	}
	return "UNKNOWN", "ambiguous_runner_evidence"
}
func endpointAddresses(h endpointHop) []string {
	return append(append([]string{}, h.IPv4...), h.IPv6...)
}
func endpointCountrySet(table endpointASNTable, h endpointHop, country string) bool {
	ips := endpointAddresses(h)
	if len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		row, ok := endpointASNLookup(table, ip)
		if !ok || !row.Verified || row.Source == "" || row.Country == "" ||
			(country == "RU" && row.Country != "RU") || (country != "RU" && row.Country == "RU") {
			return false
		}
	}
	return true
}
func endpointSplitHorizon(p endpointPair, table endpointASNTable) bool {
	ru, a := endpointFirst(p.Host, p.RU)
	run, b := endpointFirst(p.Host, p.Runner)
	if !a || !b || !endpointCountrySet(table, ru, "RU") {
		return false
	}
	if len(endpointAddresses(run)) == 0 {
		return run.Error == "dns_nxdomain" && run.DNSReason == "dns_nxdomain_confirmed"
	}
	return endpointCountrySet(table, run, "foreign")
}

var endpointShared = strings.Fields("amazonaws.com cloudfront.net github.io yandexcloud.net storage.yandexcloud.net azurewebsites.net googleapis.com workers.dev pages.dev netlify.app vercel.app cloudflare.com cloudflare.net akamai.net akamaiedge.net fastly.net appspot.com firebaseapp.com web.app herokuapp.com")

func endpointSharedHost(host string, deny []string) bool {
	for _, zone := range append(append([]string{}, endpointShared...), deny...) {
		if host == zone || strings.HasSuffix(host, "."+zone) {
			return true
		}
	}
	_, icann := publicsuffix.PublicSuffix(host)
	return !icann
}

type endpointProposal struct {
	Rule string   `json:"rule"`
	Full []string `json:"full"`
}

func endpointProposals(verdicts map[string]string, full map[string]bool, deny []string) []endpointProposal {
	groups := map[string][]string{}
	for host, v := range verdicts {
		if v != "RU_ONLY" || !full[host] || endpointSharedHost(host, deny) {
			continue
		}
		apex, err := publicsuffix.EffectiveTLDPlusOne(host)
		if err != nil || apex == host || endpointSharedHost(apex, deny) || verdicts[apex] != "RU_ONLY" {
			continue
		}
		groups[apex] = append(groups[apex], host)
	}
	out := []endpointProposal{}
	for apex, hosts := range groups {
		if len(hosts) < 5 {
			continue
		}
		sort.Strings(hosts)
		out = append(out, endpointProposal{"domain:" + apex, hosts})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Rule < out[j].Rule })
	return out
}

func endpointReadFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("audit input too large")
	}
	return b, nil
}

func endpointReadRules(path string) (map[string]bool, []string, error) {
	full := map[string]bool{}
	deny := []string{}
	if path == "" {
		return full, deny, nil
	}
	b, err := endpointReadFile(path, 16<<20)
	if err != nil {
		return nil, nil, err
	}
	s := bufio.NewScanner(strings.NewReader(string(b)))
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kind, host, ok := strings.Cut(line, ":")
		// A domain rule may name a public suffix such as domain:by.
		// Only full rules contribute to the proposal threshold.
		if ok && kind == "domain" && !strings.Contains(host, ".") {
			if suffix, icann := publicsuffix.PublicSuffix(host); icann && suffix == host {
				continue
			}
		}
		if !ok || !vpnValidHost(host) || (kind != "full" && kind != "domain") {
			return nil, nil, fmt.Errorf("invalid audit rule %q", line)
		}
		if kind == "full" {
			full[host] = true
		}
	}
	return full, deny, s.Err()
}

func endpointCountryCode(s string) bool {
	return len(s) == 2 && s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z' && s != "ZZ"
}

func endpointJoinProbes(ruPath, runnerPath string) ([]byte, error) {
	read := func(path string) (map[string]endpointObservation, error) {
		b, err := endpointReadFile(path, 64<<20)
		if err != nil {
			return nil, err
		}
		dec := json.NewDecoder(strings.NewReader(string(b)))
		rows := map[string]endpointObservation{}
		for {
			var o endpointObservation
			if err := dec.Decode(&o); err == io.EOF {
				break
			} else if err != nil {
				return nil, err
			}
			if !vpnValidHost(o.Host) {
				return nil, fmt.Errorf("invalid probe host %q", o.Host)
			}
			if _, ok := rows[o.Host]; ok {
				return nil, fmt.Errorf("duplicate probe host %q", o.Host)
			}
			rows[o.Host] = o
		}
		return rows, nil
	}
	ru, err := read(ruPath)
	if err != nil {
		return nil, err
	}
	runner, err := read(runnerPath)
	if err != nil {
		return nil, err
	}
	var out strings.Builder
	enc := json.NewEncoder(&out)
	for host, observation := range ru {
		if err := enc.Encode(endpointPair{host, observation, runner[host]}); err != nil {
			return nil, err
		}
	}
	return []byte(out.String()), nil
}
