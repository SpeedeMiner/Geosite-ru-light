package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/dns/dnsmessage"
)

// Registry evidence only: neither transport nor a DNS result authorizes removal.
type registrationCounts map[string]int
type registrationRow map[string]any
type registrationDNS struct {
	ns       func(context.Context, string) ([]*net.NS, error)
	ip       func(context.Context, string, string) ([]net.IP, error)
	exchange func(context.Context, string, string) (dnsmessage.Message, error)
}

func registrationDNSMessage(raw []byte, id uint16, question dnsmessage.Question) (dnsmessage.Message, error) {
	var p dnsmessage.Parser
	h, err := p.Start(raw)
	if err != nil {
		return dnsmessage.Message{}, err
	}
	qs, err := p.AllQuestions()
	if err != nil || h.ID != id || !h.Response || h.OpCode != 0 || len(qs) != 1 || !strings.EqualFold(qs[0].Name.String(), question.Name.String()) || qs[0].Type != question.Type || qs[0].Class != question.Class {
		return dnsmessage.Message{}, fmt.Errorf("unmatched DNS response")
	}
	if h.Truncated {
		return dnsmessage.Message{Header: h}, nil
	}
	var m dnsmessage.Message
	err = m.Unpack(raw)
	return m, err
}

func registrationDNSExchange(ctx context.Context, addr, root string, kind dnsmessage.Type, recursive bool, stage time.Duration, counts registrationCounts) (dnsmessage.Message, error) {
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return dnsmessage.Message{}, err
	}
	name, err := dnsmessage.NewName(root + ".")
	if err != nil {
		return dnsmessage.Message{}, err
	}
	q := dnsmessage.Question{Name: name, Type: kind, Class: dnsmessage.ClassINET}
	query := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: recursive}, Questions: []dnsmessage.Question{q}}
	raw, err := query.Pack()
	if err != nil {
		return dnsmessage.Message{}, err
	}
	for _, network := range []string{"udp", "tcp"} {
		attempt, cancel := context.WithTimeout(ctx, stage)
		counts["dns"]++
		reply, err := registrationWire(attempt, network, net.JoinHostPort(addr, "53"), raw)
		cancel()
		if err != nil {
			return dnsmessage.Message{}, err
		}
		m, err := registrationDNSMessage(reply, query.ID, q)
		if err != nil {
			return dnsmessage.Message{}, err
		}
		if !m.Truncated {
			return m, nil
		}
	}
	return dnsmessage.Message{}, fmt.Errorf("truncated_dns_reply")
}

func registrationWire(ctx context.Context, network, address string, raw []byte) ([]byte, error) {
	var dial net.Dialer
	conn, err := dial.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		if err = conn.SetDeadline(d); err != nil {
			return nil, err
		}
	}
	if network == "tcp" {
		frame := binary.BigEndian.AppendUint16(nil, uint16(len(raw)))
		if _, err = conn.Write(append(frame, raw...)); err != nil {
			return nil, err
		}
		var size [2]byte
		if _, err = io.ReadFull(conn, size[:]); err != nil {
			return nil, err
		}
		body := make([]byte, binary.BigEndian.Uint16(size[:]))
		_, err = io.ReadFull(conn, body)
		return body, err
	}
	if _, err = conn.Write(raw); err != nil {
		return nil, err
	}
	body := make([]byte, 65535)
	n, err := conn.Read(body)
	return body[:n], err
}

func registrationNames(records []dnsmessage.Resource, owner string) []string {
	seen := map[string]bool{}
	for _, rr := range records {
		if rr.Header.Class == dnsmessage.ClassINET && strings.EqualFold(rr.Header.Name.String(), owner+".") {
			if ns, ok := rr.Body.(*dnsmessage.NSResource); ok {
				seen[strings.ToLower(ns.NS.String())] = true
			}
		}
	}
	out := []string{}
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
func registrationParent(ctx context.Context, root string, expiry bool, d registrationDNS, counts registrationCounts) registrationRow {
	evidence := []registrationRow{}
	result := registrationRow{"status": "inconclusive", "answers": evidence}
	parent := strings.SplitN(root, ".", 2)[1]
	lookup, cancel := context.WithTimeout(ctx, 4*time.Second)
	counts["dns"]++
	servers, err := d.ns(lookup, parent+".")
	cancel()
	if err != nil {
		if expiry {
			result["error"] = "DNSLookupError"
		} else {
			result["answers"] = []registrationRow{{"error": "DNSLookupError"}}
		}
		return result
	}
	seen := map[string]bool{}
	names := []string{}
	for _, n := range servers {
		if n != nil {
			host := strings.ToLower(strings.TrimSuffix(n.Host, "."))
			if vpnValidHost(host) && !seen[host] {
				seen[host] = true
				names = append(names, host)
			}
		}
	}
	sort.Strings(names)
	if len(names) > 6 {
		names = names[:6]
	}
	ips := map[string]bool{}
	matches := 0
	conflicting := false
	for _, server := range names {
		if ctx.Err() != nil {
			break
		}
		label, key := server, "ns"
		if expiry {
			label, key = server+".", "server"
		}
		row := registrationRow{key: label}
		lookup, cancel := context.WithTimeout(ctx, 4*time.Second)
		counts["dns"]++
		addresses, err := d.ip(lookup, "ip4", server+".")
		cancel()
		addr := ""
		if err == nil {
			for _, v := range addresses {
				ip, ok := netip.AddrFromSlice(v)
				if ok {
					ip = ip.Unmap()
					if ip.Is4() && publicASNIP(ip) && !ips[ip.String()] {
						addr = ip.String()
						break
					}
				}
			}
		}
		if addr == "" {
			row["error"] = "DNSLookupError"
			evidence = append(evidence, row)
			continue
		}
		ips[addr] = true
		m, err := d.exchange(ctx, addr, root)
		if err != nil || m.Truncated {
			row["error"] = "DNSQueryError"
			if m.Truncated || (err != nil && err.Error() == "truncated_dns_reply") {
				row["error"] = "truncated_dns_reply"
				if !expiry {
					row["ip"] = addr
				}
			}
			evidence = append(evidence, row)
			continue
		}
		code := map[dnsmessage.RCode]string{0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}[m.RCode]
		if code == "" {
			code = fmt.Sprintf("RCODE%d", m.RCode)
		}
		row["ip"], row["rcode"] = addr, code
		referral := registrationNames(m.Authorities, root)
		if expiry {
			answerSets := map[string]bool{}
			for _, rr := range m.Answers {
				answerSets[fmt.Sprintf("%s/%d/%d", strings.ToLower(rr.Header.Name.String()), rr.Header.Class, rr.Header.Type)] = true
			}
			row["referral"], row["answer_count"] = referral, len(answerSets)
			evidence = append(evidence, row)
			if m.RCode == 0 && len(m.Answers) == 0 && !m.Authoritative && strings.Join(referral, ",") == "ns1.expired.reg.ru.,ns2.expired.reg.ru." {
				matches++
			} else if m.RCode == 3 || (m.RCode == 0 && len(referral) > 0) {
				return registrationRow{"status": "conflict", "answers": evidence}
			}
			continue
		}
		soa := false
		for _, rr := range m.Authorities {
			if rr.Header.Class == dnsmessage.ClassINET && strings.EqualFold(rr.Header.Name.String(), parent+".") {
				if _, ok := rr.Body.(*dnsmessage.SOAResource); ok {
					soa = true
				}
			}
		}
		row["aa"], row["parent_soa"], row["ns_referral"] = m.Authoritative, soa, len(referral) > 0
		evidence = append(evidence, row)
		if m.Authoritative && m.RCode == 3 && soa && len(m.Answers) == 0 && len(referral) == 0 {
			matches++
		} else if m.RCode == 0 && (len(referral) > 0 || (m.Authoritative && len(registrationNames(m.Answers, root)) > 0)) {
			return registrationRow{"status": "delegated", "answers": evidence}
		} else if m.RCode == 0 || m.RCode == 3 {
			conflicting = true
		}
		if matches >= 2 && !conflicting {
			return registrationRow{"status": "absent", "answers": evidence}
		}
	}
	result["answers"] = evidence
	if expiry {
		result["matches"] = matches
		if matches >= 2 && ctx.Err() == nil {
			result["status"] = "expired_delegation"
		}
	}
	return result
}

// Standard child probes use the two established recursive resolvers. This
// bounded diagnostic is not exhaustive discovery or removal authorization.
func registrationChildStatus(child string, m dnsmessage.Message) string {
	if m.Truncated {
		return "inconclusive"
	}
	if m.RCode == dnsmessage.RCodeSuccess {
		for _, rr := range m.Answers {
			if rr.Header.Class == dnsmessage.ClassINET {
				if _, ok := rr.Body.(*dnsmessage.AResource); ok {
					return "dns_exists"
				}
			}
		}
		return "inconclusive"
	}
	if m.RCode != dnsmessage.RCodeNameError || len(m.Answers) != 0 {
		return "inconclusive"
	}
	for _, rr := range m.Authorities {
		if rr.Header.Class != dnsmessage.ClassINET {
			continue
		}
		if _, ok := rr.Body.(*dnsmessage.SOAResource); !ok {
			continue
		}
		zone := strings.ToLower(strings.TrimSuffix(rr.Header.Name.String(), "."))
		if zone == "" || child == zone || strings.HasSuffix(child, "."+zone) {
			return "nxdomain_soa"
		}
	}
	return "inconclusive"
}
func registrationChildren(ctx context.Context, host string, exchange func(context.Context, string, string) (dnsmessage.Message, error)) []registrationRow {
	rows := []registrationRow{}
	for _, server := range []string{"1.1.1.1", "8.8.8.8"} {
		for _, label := range []string{"api", "auth", "cdn", "mail", "update", "www"} {
			child := label + "." + host
			status := "inconclusive"
			if vpnValidHost(child) && ctx.Err() == nil {
				query, cancel := context.WithTimeout(ctx, 2*time.Second)
				m, err := exchange(query, server, child)
				cancel()
				if err == nil {
					status = registrationChildStatus(child, m)
				}
			}
			rows = append(rows, registrationRow{"host": child, "resolver": server, "status": status})
		}
	}
	return rows
}

// No proxy or redirect; DNS is resolved once, and the socket is opened only
// against a public address. net/http still verifies the original TLS hostname.
func registrationDial(ctx context.Context, network, address string, counts registrationCounts, whois bool) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if host == "" {
		return nil, fmt.Errorf("missing registry host")
	}
	query := host
	if net.ParseIP(host) == nil {
		query = strings.TrimSuffix(host, ".") + "."
	}
	if whois {
		counts["dns"]++
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", query)
	if err != nil {
		return nil, err
	}
	var dial net.Dialer
	for _, ip := range addrs {
		ip = ip.Unmap()
		if !publicASNIP(ip) {
			continue
		}
		if whois {
			counts["tcp"]++
		}
		conn, err := dial.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
	}
	return nil, fmt.Errorf("no reachable public registry address")
}
func registrationHTTPS(ctx context.Context, raw string, limit int64, counts registrationCounts) (any, error) {
	transport := &http.Transport{DisableCompression: true, MaxResponseHeaderBytes: 65536, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		return registrationDial(ctx, network, address, counts, false)
	}}
	defer transport.CloseIdleConnections()
	return registrationHTTPSWith(ctx, raw, limit, counts, transport)
}
func registrationHTTPSWith(ctx context.Context, raw string, limit int64, counts registrationCounts, transport http.RoundTripper) (any, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Port() != "" && u.Port() != "443") || u.Fragment != "" {
		return nil, fmt.Errorf("invalid registry URL")
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "Geosite-registration-audit/1")
	counts["rdap"]++
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("registry response too large")
	}
	if !utf8.Valid(body) || !json.Valid(body) {
		if resp.StatusCode >= 300 {
			body = []byte("{}")
		} else {
			return nil, fmt.Errorf("invalid registry JSON")
		}
	}
	return []any{resp.StatusCode, json.RawMessage(body)}, nil
}

var registrationWHOISName = regexp.MustCompile(`^[a-z0-9.-]{1,253}$`)

func registrationWHOIS(ctx context.Context, server, name string, counts registrationCounts) (any, error) {
	if !registrationWHOISName.MatchString(server) || !registrationWHOISName.MatchString(name) {
		return nil, fmt.Errorf("invalid WHOIS server or name")
	}
	conn, err := registrationDial(ctx, "tcp", net.JoinHostPort(server, "43"), counts, true)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		if err = conn.SetDeadline(d); err != nil {
			return nil, err
		}
	}
	counts["whois"]++
	return registrationWHOISRead(conn, name)
}
func registrationWHOISRead(conn net.Conn, name string) (any, error) {
	if _, err := io.WriteString(conn, name+"\r\n"); err != nil {
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(conn, 65537))
	if err != nil {
		return nil, err
	}
	if len(body) > 65536 {
		return nil, fmt.Errorf("no complete public WHOIS response")
	}
	return strings.ToValidUTF8(string(body), "\uFFFD"), nil
}
func registrationTransportCommand(args []string) error {
	if len(args) == 1 && args[0] == "psl" {
		return registrationPSLCommand()
	}
	if len(args) == 1 && (args[0] == "check" || args[0] == "batch" || args[0] == "review") {
		return registrationRegistryCommand(args[0])
	}
	if len(args) < 2 {
		return fmt.Errorf("usage: vpn-evidence registration psl|check|batch|review|parent|expiry|children|rdap|whois ...")
	}
	counts := registrationCounts{}
	timeout := 7 * time.Second
	if args[0] == "parent" || args[0] == "expiry" {
		timeout = 45 * time.Second
	} else if args[0] == "children" {
		timeout = 24 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var value any
	var err error
	switch args[0] {
	case "parent", "expiry":
		root := args[1]
		expiry := args[0] == "expiry"
		if len(args) != 2 || !vpnValidHost(root) || compactDiscoveryTarget(root) || (expiry && root != "xn--90aifd0az.shop" && root != "xn--h1ao.site") {
			return fmt.Errorf("invalid registration root")
		}
		value = registrationParent(ctx, root, expiry, registrationDNS{net.DefaultResolver.LookupNS, net.DefaultResolver.LookupIP, func(ctx context.Context, addr, root string) (dnsmessage.Message, error) {
			return registrationDNSExchange(ctx, addr, root, dnsmessage.TypeNS, false, 3*time.Second, counts)
		}}, counts)
	case "children":
		if len(args) != 2 || !vpnValidHost(args[1]) || compactDiscoveryTarget(args[1]) {
			return fmt.Errorf("invalid child probe root")
		}
		value = registrationChildren(ctx, args[1], func(ctx context.Context, server, child string) (dnsmessage.Message, error) {
			return registrationDNSExchange(ctx, server, child, dnsmessage.TypeA, true, 1500*time.Millisecond, counts)
		})
	case "rdap":
		if len(args) != 3 {
			return fmt.Errorf("invalid RDAP arguments")
		}
		limit, e := strconv.ParseInt(args[2], 10, 64)
		if e != nil || limit < 1 || limit > 1048576 {
			return fmt.Errorf("invalid RDAP size limit")
		}
		value, err = registrationHTTPS(ctx, args[1], limit, counts)
	case "whois":
		if len(args) != 3 {
			return fmt.Errorf("invalid WHOIS arguments")
		}
		value, err = registrationWHOIS(ctx, args[1], args[2], counts)
	default:
		return fmt.Errorf("unknown registry transport")
	}
	out := registrationRow{"value": value, "counts": counts}
	if err != nil {
		out["error"] = err.Error()
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
