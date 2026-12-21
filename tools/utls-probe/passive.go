package main

import (
	"context"
	"net"
	"net/url"
	"sort"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

type passiveKey struct{}
type passiveDNS struct{ names map[string]bool }

func passiveHost(raw string) string {
	s := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	s = strings.TrimPrefix(s, "*.")
	ascii, err := idna.Lookup.ToASCII(s)
	if err != nil || net.ParseIP(ascii) != nil || len(ascii) > 253 {
		return ""
	}
	parts := strings.Split(ascii, ".")
	if len(parts) < 2 {
		return ""
	}
	for _, p := range parts {
		if !label.MatchString(p) {
			return ""
		}
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(ascii); err != nil {
		return ""
	}
	return ascii
}

func passiveSANs(raw []string) []string {
	roots, names := map[string]bool{}, map[string]bool{}
	for _, s := range raw {
		h := passiveHost(s)
		if h == "" {
			continue
		}
		root, err := publicsuffix.EffectiveTLDPlusOne(h)
		if err != nil {
			continue
		}
		roots[root], names[h] = true, true
		if len(roots) > 50 {
			return nil
		}
	}
	return passiveSorted(names)
}

func passiveSorted(names map[string]bool) []string {
	var out []string
	for name := range names {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// Only retain CNAMEs reachable from the question in an existing DNS answer.
func passiveCNAMEChain(host string, messages ...dnsmessage.Message) []string {
	next := map[string]string{}
	ambiguous := map[string]bool{}
	for _, msg := range messages {
		if msg.RCode != dnsmessage.RCodeSuccess {
			continue
		}
		for _, rr := range msg.Answers {
			if c, ok := rr.Body.(*dnsmessage.CNAMEResource); ok && rr.Header.Class == dnsmessage.ClassINET {
				owner := strings.TrimSuffix(strings.ToLower(rr.Header.Name.String()), ".")
				target := passiveHost(c.CNAME.String())
				if target != "" {
					if prior := next[owner]; prior != "" && prior != target {
						ambiguous[owner] = true
					}
					next[owner] = target
				}
			}
		}
	}
	seen := map[string]bool{host: true}
	var out []string
	for range 16 {
		if ambiguous[host] {
			break
		}
		target := next[host]
		if target == "" || seen[target] {
			break
		}
		seen[target] = true
		out = append(out, target)
		host = target
	}
	return out
}

func rememberPassiveDNS(ctx context.Context, host string, messages ...dnsmessage.Message) {
	if p, ok := ctx.Value(passiveKey{}).(*passiveDNS); ok {
		if p.names == nil {
			p.names = map[string]bool{}
		}
		for _, name := range passiveCNAMEChain(host, messages...) {
			p.names[name] = true
		}
	}
}

func collectPassive(r *Result, dns *passiveDNS) {
	sans, cnames := map[string]bool{}, map[string]bool{}
	if dns != nil {
		for name := range dns.names {
			cnames[name] = true
		}
	}
	for _, hop := range r.Hops {
		for _, name := range passiveSANs(hop.SAN) {
			sans[name] = true
		}
		for _, raw := range hop.CNAME {
			if name := passiveHost(raw); name != "" {
				cnames[name] = true
			}
		}
		if (hop.Status == 301 || hop.Status == 302) && !hop.locationInvalid && hop.rawLocation != "" && r.DiscoveredRedirectHost == "" {
			base, err := url.Parse(hop.URL)
			if err != nil {
				continue
			}
			ref, err := base.Parse(hop.rawLocation)
			if err == nil && ref.User == nil && (ref.Scheme == "https" || ref.Scheme == "http") {
				r.DiscoveredRedirectHost = passiveHost(ref.Hostname())
			}
		}
	}
	if r.DiscoveredRedirectHost == "" && r.HTTP80 != nil && (r.HTTP80.Status == 301 || r.HTTP80.Status == 302) {
		base := &url.URL{Scheme: "http", Host: r.Host, Path: "/"}
		if ref, err := base.Parse(r.HTTP80.Location); err == nil && ref.User == nil && (ref.Scheme == "https" || ref.Scheme == "http") {
			r.DiscoveredRedirectHost = passiveHost(ref.Hostname())
		}
	}
	r.DiscoveredSANs, r.DiscoveredCNAMEs = passiveSorted(sans), passiveSorted(cnames)
}
