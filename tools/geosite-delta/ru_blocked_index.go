package main

import (
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"

	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

type ruBlockedInterval struct{ first, last netip.Addr }
type ruBlockedIndex struct{ v4, v6 []ruBlockedInterval }

// Special-use ranges not excluded by netip.IsGlobalUnicast.
var ruBlockedBogons = func() ruBlockedIndex {
	var prefixes []netip.Prefix
	for _, s := range strings.Fields("0.0.0.0/8 100.64.0.0/10 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 240.0.0.0/4 100::/64 2001:db8::/32 2001:2::/48 2001:10::/28 2001:20::/28 3fff::/20") {
		prefixes = append(prefixes, netip.MustParsePrefix(s))
	}
	idx, _ := ruBlockedIndexFromPrefixes(prefixes)
	return idx
}()

func ruBlockedIndexFromPrefixes(prefixes []netip.Prefix) (ruBlockedIndex, error) {
	var idx ruBlockedIndex
	for _, p := range prefixes {
		if !p.IsValid() || p.Addr().Is4In6() {
			return idx, fmt.Errorf("invalid prefix %v", p)
		}
		p = p.Masked()
		b := p.Addr().As16()
		offset := 0
		if p.Addr().Is4() {
			offset = 96
		}
		for bit := offset + p.Bits(); bit < 128; bit++ {
			b[bit/8] |= 1 << (7 - uint(bit%8))
		}
		last := netip.AddrFrom16(b)
		if p.Addr().Is4() {
			last = last.Unmap()
		}
		interval := ruBlockedInterval{p.Addr(), last}
		if p.Addr().Is4() {
			idx.v4 = append(idx.v4, interval)
		} else {
			idx.v6 = append(idx.v6, interval)
		}
	}
	merge := func(in []ruBlockedInterval) []ruBlockedInterval {
		sort.Slice(in, func(i, j int) bool { return in[i].first.Less(in[j].first) })
		out := make([]ruBlockedInterval, 0, len(in))
		for _, x := range in {
			if len(out) == 0 {
				out = append(out, x)
				continue
			}
			p := &out[len(out)-1]
			next := p.last.Next()
			if x.first.Compare(p.last) <= 0 || (next.IsValid() && x.first == next) {
				if x.last.Compare(p.last) > 0 {
					p.last = x.last
				}
				continue
			}
			out = append(out, x)
		}
		return out
	}
	idx.v4 = merge(idx.v4)
	idx.v6 = merge(idx.v6)
	return idx, nil
}

func ruBlockedReadGeoIP(path string) (ruBlockedIndex, ruBlockedIndex, error) {
	var empty ruBlockedIndex
	b, err := os.ReadFile(path)
	if err != nil {
		return empty, empty, err
	}
	var list router.GeoIPList
	if err = proto.Unmarshal(b, &list); err != nil {
		return empty, empty, err
	}
	sets := map[string][]netip.Prefix{"RU": {}, "PRIVATE": {}}
	seen := map[string]bool{}
	for _, entry := range list.Entry {
		if entry == nil {
			continue
		}
		name := strings.ToUpper(entry.CountryCode)
		if _, ok := sets[name]; !ok {
			continue
		}
		if seen[name] || entry.InverseMatch {
			return empty, empty, fmt.Errorf("invalid GeoIP category %s", name)
		}
		seen[name] = true
		for _, c := range entry.Cidr {
			if c == nil {
				return empty, empty, fmt.Errorf("nil GeoIP prefix")
			}
			ip, ok := netip.AddrFromSlice(c.Ip)
			// IPv4-mapped IPv6 is normalized to IPv4 before every lookup.
			// PRIVATE commonly includes ::ffff:0:0/96, which must not
			// become an IPv4 /0 exclusion.
			if ok && ip.Is4In6() && c.Prefix >= 96 && c.Prefix <= 128 {
				if name == "PRIVATE" {
					continue
				}
				return empty, empty, fmt.Errorf("mapped IPv4 prefix in RU")
			}
			if !ok || ip.Is4In6() || c.Prefix > uint32(ip.BitLen()) {
				return empty, empty, fmt.Errorf("invalid %s prefix", name)
			}
			sets[name] = append(sets[name], netip.PrefixFrom(ip, int(c.Prefix)))
		}
	}
	if !seen["RU"] || !seen["PRIVATE"] || len(sets["RU"]) == 0 || len(sets["PRIVATE"]) == 0 {
		return empty, empty, fmt.Errorf("GeoIP must contain nonempty RU and PRIVATE")
	}
	ru, err := ruBlockedIndexFromPrefixes(sets["RU"])
	if err != nil {
		return empty, empty, err
	}
	private, err := ruBlockedIndexFromPrefixes(sets["PRIVATE"])
	return ru, private, err
}

func ruBlockedCheckIPs(ips []netip.Addr, ru, private, excluded ruBlockedIndex) string {
	if len(ips) == 0 {
		return "no_ip"
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || private.contains(ip) || ruBlockedBogons.contains(ip) {
			return "bogon_or_private_ip"
		}
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.Is4() && (!ru.contains(ip) || excluded.contains(ip)) {
			return "partial_direct_ip"
		}
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.Is6() && (!ru.contains(ip) || excluded.contains(ip)) {
			return "ipv6_outside_direct"
		}
	}
	return ""
}

func (idx ruBlockedIndex) contains(ip netip.Addr) bool {
	ip = ip.Unmap()
	in := idx.v6
	if ip.Is4() {
		in = idx.v4
	}
	i := sort.Search(len(in), func(i int) bool { return in[i].last.Compare(ip) >= 0 })
	return i < len(in) && in[i].first.Compare(ip) <= 0
}
