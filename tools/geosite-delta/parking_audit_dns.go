package main

// Read-only DNS observations for the existing parking audit. The system dig
// diagnostic format is retained for evidence receipts. Neither a recursive
// NXDOMAIN nor unauthenticated HTTP can authorize removal.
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
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

var parkingAuditExpiryRoots = vpnAdmissionSet(strings.Fields("showmyip.biz showmyip.live showmyip.site t-atm.org whoer.live xn--b1aechhj6bof8g5a.site xn--d1abkf4ap.fun xn--90aifd0az.shop xn--h1ao.site"))
var parkingAuditResolvers = []string{"1.1.1.1", "8.8.8.8"}
var parkingAuditDoHServers = []string{"cloudflare-dns.com", "dns.google"}
var parkingAuditDoHPaths = []string{"/dns-query", "/resolve"}
var parkingAuditDoHTypes = map[string]int64{"A": 1, "AAAA": 28, "NS": 2, "CNAME": 5}

type parkingAuditDNSRow = map[string]any
type parkingAuditDNSResult struct {
	IPs      []string             `json:"ips"`
	Evidence []parkingAuditDNSRow `json:"evidence"`
}
type parkingAuditQuery struct {
	Host, Kind, Resolver string
	Inventory            bool
}
type parkingAuditDigFunc func(context.Context, parkingAuditQuery) parkingAuditDNSRow
type parkingAuditDoHFunc func(context.Context, string, string, int) parkingAuditDNSRow

func parkingAuditHost(host string) bool { return vpnValidHost(host) && !compactDiscoveryTarget(host) }
func parkingAuditPublic(raw string) bool {
	ip, err := netip.ParseAddr(raw)
	return err == nil && ip.Zone() == "" && publicASNIP(ip)
}
func parkingAuditExpiryHost(host string) bool {
	return parkingAuditExpiryRoots[host] || (strings.HasPrefix(host, "www.") && parkingAuditExpiryRoots[strings.TrimPrefix(host, "www.")])
}

// Preserve actual diagnostic stdout (including status and TTL), but reject an
// oversized response rather than accepting partially truncated evidence.
type parkingAuditBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (b *parkingAuditBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.buf.Len() {
		b.overflow = true
		return 0, fmt.Errorf("parking DNS output too large")
	}
	return b.buf.Write(p)
}
func parkingAuditDig(ctx context.Context, q parkingAuditQuery) parkingAuditDNSRow {
	row := parkingAuditDNSRow{"type": q.Kind}
	args := []string{"-r"} // Ignore user-level dig config; only the reviewed flags are used.
	if q.Resolver != "" {
		args = append(args, "@"+q.Resolver, "+tcp")
		row["resolver"] = q.Resolver
		row["transport"] = "tcp"
	}
	limit, timeout := 8192, 4*time.Second
	if q.Inventory {
		args = append(args, "+time=3", "+tries=2", "+noall", "+comments", "+answer", "+authority")
		limit, timeout = 65536, 9*time.Second
	} else {
		args = append(args, "+time=2", "+tries=1", "+noall", "+answer", "+comments")
	}
	args = append(args, q.Host, q.Kind)
	attempt, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(attempt, "dig", args...)
	stdout := &parkingAuditBuffer{limit: limit}
	cmd.Stdout, cmd.Stderr = stdout, io.Discard
	err := cmd.Run()
	if attempt.Err() != nil {
		row["error"] = "dns_timeout"
		return row
	}
	if stdout.overflow {
		row["error"] = "dns_output_limit"
		return row
	}
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			row["error"] = "dns_transport"
			return row
		}
		row["exit"] = exit.ExitCode()
	} else {
		row["exit"] = 0
	}
	row["output"] = strings.ToValidUTF8(stdout.buf.String(), "\uFFFD")
	return row
}

func parkingAuditExitOK(row parkingAuditDNSRow) bool {
	switch n := row["exit"].(type) {
	case int:
		return n == 0
	case json.Number:
		i, err := n.Int64()
		return err == nil && i == 0
	}
	return false
}
func parkingAuditStatus(row parkingAuditDNSRow, code string) bool {
	return strings.Contains(vpnText(row, "output"), "status: "+code)
}
func parkingAuditDNSConfirmed(row parkingAuditDNSRow) bool {
	return parkingAuditExitOK(row) && (parkingAuditStatus(row, "NOERROR") || parkingAuditStatus(row, "NXDOMAIN"))
}
func parkingAuditNSFailed(row parkingAuditDNSRow) bool {
	return !parkingAuditExitOK(row) || parkingAuditStatus(row, "SERVFAIL") || parkingAuditStatus(row, "REFUSED")
}
func parkingAuditAddresses(rows []parkingAuditDNSRow) []string {
	seen := map[string]bool{}
	ips := []string{}
	for _, row := range rows {
		for _, line := range strings.Split(vpnText(row, "output"), "\n") {
			c := strings.Fields(line)
			if len(c) == 5 && (c[3] == "A" || c[3] == "AAAA") && parkingAuditPublic(c[4]) && !seen[c[4]] {
				seen[c[4]] = true
				ips = append(ips, c[4])
			}
		}
	}
	sort.SliceStable(ips, func(i, j int) bool { return !strings.Contains(ips[i], ":") && strings.Contains(ips[j], ":") })
	return ips
}
func parkingAuditHasIPv4(ips []string) bool {
	for _, ip := range ips {
		if !strings.Contains(ip, ":") {
			return true
		}
	}
	return false
}

func parkingAuditResolve(ctx context.Context, host string, retry bool, dig parkingAuditDigFunc, doh parkingAuditDoHFunc) parkingAuditDNSResult {
	rows := []parkingAuditDNSRow{}
	for _, kind := range []string{"A", "AAAA", "NS", "CNAME"} {
		rows = append(rows, dig(ctx, parkingAuditQuery{Host: host, Kind: kind}))
	}
	ips := parkingAuditAddresses(rows)
	if retry && !parkingAuditHasIPv4(ips) {
		for _, resolver := range parkingAuditResolvers {
			rows = append(rows, dig(ctx, parkingAuditQuery{Host: host, Kind: "A", Resolver: resolver}))
			ips = parkingAuditAddresses(rows)
			if parkingAuditHasIPv4(ips) {
				break
			}
		}
	}
	if retry && parkingAuditNSFailed(rows[2]) {
		for _, resolver := range parkingAuditResolvers {
			row := dig(ctx, parkingAuditQuery{Host: host, Kind: "NS", Resolver: resolver})
			rows = append(rows, row)
			if parkingAuditDNSConfirmed(row) {
				break
			}
		}
	}
	if retry && parkingAuditExpiryHost(host) {
		for _, kind := range []string{"A", "NS"} {
			if kind == "A" && parkingAuditHasIPv4(ips) {
				continue
			}
			confirmed := false
			for _, row := range rows {
				if row["type"] == kind && parkingAuditDNSConfirmed(row) {
					confirmed = true
					break
				}
			}
			if !confirmed {
				for i := range parkingAuditResolvers {
					row := doh(ctx, host, kind, i)
					rows = append(rows, row)
					if parkingAuditExitOK(row) {
						break
					}
				}
			}
		}
		ips = parkingAuditAddresses(rows)
	}
	return parkingAuditDNSResult{ips, rows}
}

func parkingAuditDNSName(raw string) string {
	name := strings.ToLower(strings.TrimSuffix(raw, "."))
	if validDiscoveryDomain(name) {
		return name
	}
	return ""
}
func parkingAuditDoHAnswer(raw []byte, host, kind string) (string, error) {
	fail := func() (string, error) { return "", fmt.Errorf("unconfirmed DoH answer") }
	var data parkingAuditDNSRow
	if parkingAuditDoHTypes[kind] == 0 || !parkingAuditHost(host) || len(raw) > 65536 || decodeStrictJSON(raw, &data) != nil {
		return fail()
	}
	q, ok := data["Question"].([]any)
	if !ok || len(q) != 1 {
		return fail()
	}
	question := vpnAdmissionMap(q[0])
	typ, ok := vpnEvidenceInt(question["type"])
	status, sOK := vpnEvidenceInt(data["Status"])
	if !ok || typ != parkingAuditDoHTypes[kind] || parkingAuditDNSName(vpnText(question, "name")) != host || !sOK || (status != 0 && status != 3) || data["TC"] != false {
		return fail()
	}
	rawRecords, present := data["Answer"]
	records, ok := rawRecords.([]any)
	if present && (!ok || len(records) > 128) {
		return fail()
	}
	if status == 3 {
		if len(records) > 0 {
			return fail()
		}
		return ";; status: NXDOMAIN\n", nil
	}
	type record struct {
		owner, value string
		typ, ttl     int64
	}
	rows := []record{}
	owners := map[string]bool{host: true}
	for _, v := range records {
		rr := vpnAdmissionMap(v)
		if rr == nil {
			return fail()
		}
		typ, ok := vpnEvidenceInt(rr["type"])
		if !ok || (typ != parkingAuditDoHTypes[kind] && typ != 5) {
			continue
		}
		owner, value := parkingAuditDNSName(vpnText(rr, "name")), vpnText(rr, "data")
		ttl, tOK := vpnEvidenceInt(rr["TTL"])
		if owner == "" || !tOK || ttl < 0 || ttl > 2147483647 {
			return fail()
		}
		if typ == 1 || typ == 28 {
			ip, e := netip.ParseAddr(value)
			if e != nil || !parkingAuditPublic(value) || (typ == 1) != ip.Is4() {
				return fail()
			}
			value = ip.String()
		} else {
			value = parkingAuditDNSName(value)
			if value == "" {
				return fail()
			}
			value += "."
		}
		rows = append(rows, record{owner, value, typ, ttl})
	}
	for range rows {
		changed := false
		for _, rr := range rows {
			n := strings.TrimSuffix(rr.value, ".")
			if rr.typ == 5 && owners[rr.owner] && !owners[n] {
				owners[n] = true
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	var out strings.Builder
	out.WriteString(";; status: NOERROR\n")
	for _, rr := range rows {
		if rr.typ == parkingAuditDoHTypes[kind] && owners[rr.owner] {
			fmt.Fprintf(&out, "%s. %d IN %s %s\n", rr.owner, rr.ttl, kind, rr.value)
		}
	}
	return out.String(), nil
}
func parkingAuditDoH(ctx context.Context, host, kind string, i int) parkingAuditDNSRow {
	server, addr := parkingAuditDoHServers[i], parkingAuditResolvers[i]
	row := parkingAuditDNSRow{"type": kind, "resolver": addr, "transport": "https", "doh_server": server}
	attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	transport := &http.Transport{DisableCompression: true, DisableKeepAlives: true, TLSHandshakeTimeout: 3 * time.Second, MaxResponseHeaderBytes: 65536, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != net.JoinHostPort(server, "443") {
			return nil, fmt.Errorf("unexpected DoH peer")
		}
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, net.JoinHostPort(addr, "443"))
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	u := "https://" + server + parkingAuditDoHPaths[i]
	result, err := parkingAuditDoHRequest(attempt, client, u, host, kind)
	if err == nil {
		row["exit"], row["output"] = 0, result
	} else {
		row["exit"], row["error"] = 9, "doh_unconfirmed"
	}
	return row

}

func parkingAuditDoHRequest(ctx context.Context, client *http.Client, endpoint, host, kind string) (string, error) {
	u := endpoint + "?" + url.Values{"name": {host}, "type": {kind}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected DoH status: %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil {
		return "", err
	}
	return parkingAuditDoHAnswer(body, host, kind)
}

// Follow-up retains the exact 3 names x 6 RR diagnostic inventory and invokes
// the same bounded NS fallback only when the apex query failed.
func parkingAuditInventory(ctx context.Context, host string, dig parkingAuditDigFunc, doh parkingAuditDoHFunc) parkingAuditDNSRow {
	inventory := map[string]parkingAuditDNSRow{}
	var ns parkingAuditDNSRow
	for _, target := range []string{host, "www." + host, "mail." + host} {
		for _, kind := range []string{"A", "AAAA", "CNAME", "MX", "NS", "SOA"} {
			row := dig(ctx, parkingAuditQuery{Host: target, Kind: kind, Inventory: true})
			if target == host && kind == "NS" {
				ns = row
			}
			out := parkingAuditDNSRow{}
			if v, ok := row["exit"]; ok {
				out["exit"], out["answer"] = v, vpnText(row, "output")
			} else {
				err := vpnText(row, "error")
				if err == "dns_timeout" {
					err = "timeout"
				}
				out["error"] = err
			}
			inventory[target+" "+kind] = out
		}
	}
	out := parkingAuditDNSRow{"dns": inventory}
	if parkingAuditNSFailed(ns) {
		retry := []parkingAuditDNSRow{}
		for _, row := range parkingAuditResolve(ctx, host, true, dig, doh).Evidence {
			if row["type"] == "NS" {
				retry = append(retry, row)
			}
		}
		out["ns_retry"] = retry
	}
	return out
}

func (r *parkingRegistry) parkingAuditDNSSignals(ips []string, rows []parkingAuditDNSRow, host string) []parkingSignal {
	values := make([]any, len(ips))
	for i, ip := range ips {
		values[i] = ip
	}
	out := r.matches("ip_asn", values)
	seen := map[parkingSignal]bool{}
	for _, v := range out {
		seen[v] = true
	}
	for _, row := range rows {
		for _, line := range strings.Split(vpnText(row, "output"), "\n") {
			c := strings.Fields(line)
			if len(c) < 5 || (c[3] != "NS" && c[3] != "CNAME") || (host != "" && parkingAuditDNSName(c[0]) != host) {
				continue
			}
			category := "dns_ns"
			if c[3] == "CNAME" {
				category = "dns_cname"
			}
			for _, v := range r.matches(category, []any{c[4]}) {
				if !seen[v] {
					seen[v] = true
					out = append(out, v)
				}
			}
		}
	}
	return out
}
func parkingAuditRows(v any) []parkingAuditDNSRow {
	if rows, ok := v.([]parkingAuditDNSRow); ok {
		return rows
	}
	raw, _ := v.([]any)
	out := []parkingAuditDNSRow{}
	for _, x := range raw {
		if row := vpnAdmissionMap(x); row != nil {
			out = append(out, row)
		}
	}
	return out
}
func parkingAuditReuse(host string, previous parkingAuditDNSRow, current []parkingAuditDNSRow, now time.Time) parkingAuditDNSResult {
	empty := parkingAuditDNSResult{[]string{}, []parkingAuditDNSRow{}}
	if vpnText(previous, "domain") != host || (previous["status"] != "TRANSFER_ERROR" && previous["status"] != "TLS_ERROR") {
		return empty
	}
	for _, row := range current {
		if parkingAuditExitOK(row) && (parkingAuditStatus(row, "NXDOMAIN") || ((row["type"] == "A" || row["type"] == "AAAA") && parkingAuditStatus(row, "NOERROR"))) {
			return empty
		}
	}
	stamp, err := time.Parse(time.RFC3339Nano, vpnText(previous, "checked_at"))
	if err != nil {
		return empty
	}
	age := now.Sub(stamp).Seconds()
	if age < 0 || age > 120 {
		return empty
	}
	ips := []string{}
	rows := []parkingAuditDNSRow{}
	seen := map[string]bool{}
	seenRows := map[string]bool{}
	for _, hop := range parkingAuditRows(previous["hops"]) {
		if hop["url"] != "https://"+host+"/" {
			continue
		}
		for _, row := range parkingAuditRows(hop["dns"]) {
			kind := vpnText(row, "type")
			if (kind != "A" && kind != "AAAA") || !parkingAuditExitOK(row) || !parkingAuditStatus(row, "NOERROR") {
				continue
			}
			valid := false
			for _, line := range strings.Split(vpnText(row, "output"), "\n") {
				c := strings.Fields(line)
				if len(c) != 5 || parkingAuditDNSName(c[0]) != host || c[2] != "IN" || c[3] != kind || !parkingAuditPublic(c[4]) {
					continue
				}
				ttl, e := strconv.ParseUint(c[1], 10, 64)
				if e != nil || float64(ttl) <= age {
					continue
				}
				valid = true
				if !seen[c[4]] {
					seen[c[4]] = true
					ips = append(ips, c[4])
				}
			}
			if valid {
				raw, _ := json.Marshal(row)
				if !seenRows[string(raw)] {
					seenRows[string(raw)] = true
					rows = append(rows, row)
				}
			}
		}
	}
	sort.SliceStable(ips, func(i, j int) bool { return !strings.Contains(ips[i], ":") && strings.Contains(ips[j], ":") })
	return parkingAuditDNSResult{ips, rows}
}

func (r *parkingRegistry) parkingAuditExpiryReview(row parkingAuditDNSRow) string {
	keys := []string{"https", "www_https", "http_diagnostic", "www_http_diagnostic"}
	notice := false
	for _, key := range keys {
		status := vpnText(vpnAdmissionMap(row[key]), "status")
		if status == "RESPONDED" {
			return "live_response"
		}
		notice = notice || status == "EXPIRED_SIGNAL"
	}
	host := vpnText(row, "host")
	if !parkingAuditExpiryRoots[host] {
		return "delegation_unconfirmed"
	}
	if (host == "xn--90aifd0az.shop" || host == "xn--h1ao.site") && parkingAuditReviewedNXDOMAIN(row, host) {
		return "dns_nxdomain_confirmed"
	}
	ns := vpnAdmissionMap(vpnAdmissionMap(row["dns"])[host+" NS"])
	attempts := append([]parkingAuditDNSRow{{"exit": ns["exit"], "output": ns["answer"]}}, parkingAuditRows(row["ns_retry"])...)
	expected := map[string]bool{}
	for _, item := range r.Categories["dns_ns"]["strong"] {
		if item.Value == "expired.reg.ru" {
			expected["ns1."+item.Value+"."] = true
			expected["ns2."+item.Value+"."] = true
		}
	}
	if len(expected) != 2 {
		return "delegation_unconfirmed"
	}
	confirmed := false
	for _, a := range attempts {
		if !parkingAuditExitOK(a) || !parkingAuditStatus(a, "NOERROR") {
			continue
		}
		records := map[string]bool{}
		for _, line := range strings.Split(vpnText(a, "output"), "\n") {
			c := strings.Fields(line)
			if len(c) == 5 && parkingAuditDNSName(c[0]) == host && c[2] == "IN" && c[3] == "NS" {
				records[strings.ToLower(c[4])] = true
			}
		}
		if len(records) > 0 {
			if len(records) != len(expected) {
				return "delegation_unconfirmed"
			}
			for v := range records {
				if !expected[v] {
					return "delegation_unconfirmed"
				}
			}
			confirmed = true
		}
	}
	if !confirmed {
		return "delegation_unconfirmed"
	}
	status := vpnText(vpnAdmissionMap(row["independent_rdap"]), "status")
	if status == "registered" && notice {
		return "rdap_confirmed"
	}
	parent := vpnAdmissionMap(row["parent_expiry_delegation"])
	matches, _ := vpnEvidenceInt(parent["matches"])
	if (host == "xn--90aifd0az.shop" || host == "xn--h1ao.site") && status == "inconclusive" && parent["status"] == "expired_delegation" && matches >= 2 && notice {
		return "authoritative_delegation_and_notice"
	}
	return "registry_unconfirmed"
}

// parkingAuditReviewedNXDOMAIN accepts a DNS-only expiry confirmation only
// for the two reviewed IDNs and only when the apex has confirmed negative
// answers for its address and nameserver records.
func parkingAuditReviewedNXDOMAIN(row parkingAuditDNSRow, host string) bool {
	if host != "xn--90aifd0az.shop" && host != "xn--h1ao.site" {
		return false
	}
	dns := vpnAdmissionMap(row["dns"])
	for _, kind := range []string{"A", "AAAA", "NS"} {
		answer := vpnAdmissionMap(dns[host+" "+kind])
		result := parkingAuditDNSRow{"exit": answer["exit"], "output": answer["answer"]}
		if !parkingAuditExitOK(result) || !parkingAuditStatus(result, "NXDOMAIN") {
			return false
		}
	}
	for _, retry := range parkingAuditRows(row["ns_retry"]) {
		if parkingAuditExitOK(retry) && parkingAuditStatus(retry, "NOERROR") {
			for _, line := range strings.Split(vpnText(retry, "output"), "\n") {
				c := strings.Fields(line)
				if len(c) == 5 && parkingAuditDNSName(c[0]) == host && c[2] == "IN" && c[3] == "NS" {
					return false
				}
			}
		}
	}
	return true
}

func parkingAuditCommand(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: vpn-evidence parking-audit REGISTRY probe|examine|dns|inventory|signals|reuse|page|expiry-review")
	}
	registry, err := readParkingRegistry(args[0])
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4*1024*1024+1))
	if err != nil || len(raw) > 4*1024*1024 {
		return fmt.Errorf("invalid parking audit request")
	}
	var req struct {
		Host       string               `json:"host"`
		Retry      bool                 `json:"retry"`
		IPs        []string             `json:"ips"`
		Evidence   []parkingAuditDNSRow `json:"evidence"`
		Previous   parkingAuditDNSRow   `json:"previous"`
		Now        time.Time            `json:"now"`
		Row        parkingAuditDNSRow   `json:"row"`
		Diagnostic bool                 `json:"diagnostic"`
		Body       []byte               `json:"body"`
		Headers    parkingAuditDNSRow   `json:"headers"`
		URL        string               `json:"url"`
		Code       int                  `json:"code"`
	}
	if err = decodeStrictJSON(raw, &req); err != nil {
		return err
	}
	if (args[1] == "dns" || args[1] == "inventory" || args[1] == "reuse" || args[1] == "probe" || args[1] == "examine") && !parkingAuditHost(req.Host) {
		return fmt.Errorf("invalid audit host")
	}
	timeout := 4 * time.Minute
	if args[1] == "probe" {
		timeout = 7 * time.Minute
	} else if args[1] == "examine" {
		timeout = 19 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var out any
	switch args[1] {
	case "probe":
		if req.Diagnostic && !parkingAuditExpiryHost(req.Host) {
			return fmt.Errorf("not a reviewed expiry candidate")
		}
		out = registry.parkingAuditLiveProbe(ctx, req.Host, req.Retry, req.Diagnostic, req.Previous)
	case "examine":
		if !parkingAuditExpiryRoots[req.Host] {
			return fmt.Errorf("not a reviewed expiry candidate")
		}
		out = registry.parkingAuditExamine(ctx, req.Host)
	case "page":
		if len(req.Body) > 1048576 {
			return fmt.Errorf("oversized audit page")
		}
		out = registry.parkingAuditPage(req.Body, req.Headers, req.URL, req.Code)
	case "dns":
		out = parkingAuditResolve(ctx, req.Host, req.Retry, parkingAuditDig, parkingAuditDoH)
	case "inventory":
		if !parkingAuditExpiryRoots[req.Host] {
			return fmt.Errorf("not a reviewed expiry candidate")
		}
		out = parkingAuditInventory(ctx, req.Host, parkingAuditDig, parkingAuditDoH)
	case "signals":
		out = registry.parkingAuditDNSSignals(req.IPs, req.Evidence, req.Host)
	case "reuse":
		out = parkingAuditReuse(req.Host, req.Previous, req.Evidence, req.Now)
	case "expiry-review":
		out = registry.parkingAuditExpiryReview(req.Row)
	default:
		return fmt.Errorf("unknown parking audit operation")
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
