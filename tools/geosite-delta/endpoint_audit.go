package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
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

func endpointAuditCommand(args []string) error {
	fs := flag.NewFlagSet("endpoint-audit", flag.ContinueOnError)
	pairsPath := fs.String("pairs", "", "JSONL pairs of RU and runner probe results")
	ruPath := fs.String("ru", "", "RU probe JSONL")
	runnerPath := fs.String("runner", "", "runner probe JSONL")
	rulesPath := fs.String("rules", "", "existing full:/domain: RU rules, for proposals only")
	asnPath := fs.String("asn", "", "local JSON array of verified prefix/ASN/country/source records")
	coreDir := fs.String("core-dir", "", "verified project corporate GeoIP receipt directory")
	countries := fs.String("asn-countries", "", "local verified ASN country records for project CORE prefixes")
	denyPath := fs.String("deny", "", "optional shared infrastructure suffixes, one per line")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || (*pairsPath == "" && (*ruPath == "" || *runnerPath == "")) ||
		(*pairsPath != "" && (*ruPath != "" || *runnerPath != "")) {
		return fmt.Errorf("endpoint-audit requires -pairs or both -ru and -runner")
	}
	full, _, err := endpointReadRules(*rulesPath)
	if err != nil {
		return err
	}
	var deny []string
	if *denyPath != "" {
		b, err := endpointReadFile(*denyPath, 1<<20)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if !vpnValidHost(line) {
				return fmt.Errorf("invalid shared suffix %q", line)
			}
			deny = append(deny, line)
		}
	}
	var table endpointASNTable
	if (*coreDir == "") != (*countries == "") {
		return fmt.Errorf("-core-dir and -asn-countries must be supplied together")
	}
	if *coreDir != "" {
		read := func(name string) ([]byte, error) { return endpointReadFile(filepath.Join(*coreDir, name), 64<<20) }
		receipt, err := read("geosite_RU_geoip_upstream.json")
		if err != nil {
			return err
		}
		policy, err := read("policy.tsv")
		if err != nil {
			return err
		}
		prefixes, err := read("core.txt")
		if err != nil {
			return err
		}
		inventory, err := verifyCorporateCoreReceipt(receipt, policy, prefixes)
		if err != nil {
			return err
		}
		b, err := endpointReadFile(*countries, 4<<20)
		if err != nil {
			return err
		}
		var metadata map[uint32]struct {
			Country  string `json:"country"`
			Verified bool   `json:"verified"`
			Source   string `json:"source"`
		}
		if err := json.Unmarshal(b, &metadata); err != nil {
			return err
		}
		for _, prefix := range inventory.Prefixes {
			p, err := netip.ParsePrefix(prefix.Network)
			if err != nil {
				return err
			}
			for _, asn := range prefix.Origins {
				m := metadata[asn]
				valid := m.Verified && endpointCountryCode(m.Country) && strings.TrimSpace(m.Source) != ""
				table = append(table, endpointASNEntry{p, endpointASNRow{prefix.Network, asn, m.Country, valid, m.Source}})
			}
		}
	}
	if *asnPath != "" {
		b, err := endpointReadFile(*asnPath, 64<<20)
		if err != nil {
			return err
		}
		var rows []endpointASNRow
		if err := json.Unmarshal(b, &rows); err != nil {
			return err
		}
		for _, row := range rows {
			p, err := netip.ParsePrefix(row.Prefix)
			if err != nil || p != p.Masked() || p.Bits() == 0 || row.ASN == 0 ||
				!endpointCountryCode(row.Country) ||
				!row.Verified || strings.TrimSpace(row.Source) == "" {
				return fmt.Errorf("invalid verified ASN record %q", row.Prefix)
			}
			table = append(table, endpointASNEntry{p, row})
		}
	}
	var b []byte
	if *pairsPath != "" {
		b, err = endpointReadFile(*pairsPath, 64<<20)
	} else {
		b, err = endpointJoinProbes(*ruPath, *runnerPath)
	}
	if err != nil {
		return err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	type finding struct {
		Host    string `json:"host"`
		Verdict string `json:"verdict"`
		Reason  string `json:"reason"`
		Split   bool   `json:"split_horizon_ru_asn"`
	}
	var findings []finding
	verdicts := map[string]string{}
	for {
		var p endpointPair
		if err := dec.Decode(&p); err == io.EOF {
			break
		} else if err != nil {
			return err
		}
		if !vpnValidHost(p.Host) || verdicts[p.Host] != "" {
			return fmt.Errorf("invalid or duplicate audit host %q", p.Host)
		}
		v, reason := endpointVerdict(p)
		verdicts[p.Host] = v
		split := endpointSplitHorizon(p, table)
		if split && v == "RU_ONLY" {
			reason += "_with_split_horizon"
		}
		findings = append(findings, finding{p.Host, v, reason, split})
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].Host < findings[j].Host })
	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"mode": "audit", "findings": findings, "proposals": endpointProposals(verdicts, full, deny),
	})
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
