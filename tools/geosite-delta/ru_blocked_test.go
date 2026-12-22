package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

type ruBlockedMockDNS struct {
	addresses map[string][]netip.Addr
	ns        map[string][]*net.NS
	cname     map[string]string
}

func (m ruBlockedMockDNS) LookupNS(_ context.Context, host string) ([]*net.NS, error) {
	return m.ns[host], nil
}
func (m ruBlockedMockDNS) LookupCNAME(_ context.Context, host string) (string, error) {
	if s := m.cname[host]; s != "" {
		return s, nil
	}
	return host, nil
}
func (m ruBlockedMockDNS) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	return m.addresses[host], nil
}

func TestRUBlockedDNSFallback(t *testing.T) {
	ru, _ := ruBlockedIndexFromPrefixes([]netip.Prefix{netip.MustParsePrefix("1.1.1.0/24")})
	registry := &parkingRegistry{Categories: map[string]map[string][]parkingFingerprint{}}
	m := ruBlockedMockDNS{addresses: map[string][]netip.Addr{"www.example.org": {netip.MustParseAddr("1.1.1.1")}}}
	r := ruBlockedDNS(context.Background(), m, "example.org", registry, nil, ru, ruBlockedIndex{}, ruBlockedIndex{})
	if r.reason != "" || r.host != "www.example.org" {
		t.Fatalf("fallback: %+v", r)
	}
	m.cname = map[string]string{"example.org": "cdn.example.net."}
	r = ruBlockedDNS(context.Background(), m, "example.org", registry, map[string]bool{"example.net": true}, ru, ruBlockedIndex{}, ruBlockedIndex{})
	if r.reason != "shared_cdn_cname" {
		t.Fatalf("shared CDN: %+v", r)
	}
}

func TestRUBlockedDNSParking(t *testing.T) {
	reg := &parkingRegistry{Categories: map[string]map[string][]parkingFingerprint{
		"dns_ns":    {"strong": {{Match: "suffix", Value: "park.example"}}},
		"dns_cname": {"strong": {{Match: "suffix", Value: "park.example"}}},
	}}
	for _, m := range []ruBlockedMockDNS{
		{ns: map[string][]*net.NS{"example.org": {{Host: "ns.park.example."}}}},
		{cname: map[string]string{"example.org": "x.park.example."}},
	} {
		r := ruBlockedDNS(context.Background(), m, "example.org", reg, nil, ruBlockedIndex{}, ruBlockedIndex{}, ruBlockedIndex{})
		if r.reason != "parked_dns" {
			t.Fatalf("%+v", r)
		}
	}
}

func TestRUBlockedRedirects(t *testing.T) {
	ru, _ := ruBlockedIndexFromPrefixes([]netip.Prefix{netip.MustParsePrefix("1.1.1.0/24")})
	m := ruBlockedMockDNS{addresses: map[string][]netip.Addr{"example.org": {netip.MustParseAddr("1.1.1.1")}, "www.example.org": {netip.MustParseAddr("1.1.1.1")}}}
	reg := &parkingRegistry{}
	meaningful := strings.Repeat("Meaningful content 123. ", 8)
	for _, tc := range []struct {
		name  string
		first ruBlockedPage
		want  string
	}{
		{"http", ruBlockedPage{Status: 302, Header: http.Header{"Location": {"https://www.example.org/"}}}, "https_ok"},
		{"meta", ruBlockedPage{Status: 200, Body: []byte("<meta http-equiv=refresh content='0;url=https://www.example.org/'>")}, "https_ok"},
		{"js", ruBlockedPage{Status: 200, Body: []byte("<script>window.location.replace('https://www.example.org/')</script>")}, "https_ok"},
		{"cross", ruBlockedPage{Status: 301, Header: http.Header{"Location": {"https://other.org/"}}}, "cross_domain_redirect"},
		{"downgrade", ruBlockedPage{Status: 302, Header: http.Header{"Location": {"http://example.org/"}}}, "https_to_http_redirect"},
		{"loop", ruBlockedPage{Status: 302, Header: http.Header{"Location": {"/"}}}, "redirect_limit"},
		{"forbidden", ruBlockedPage{Status: 403}, "http_status_rejected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fetch := func(_ context.Context, u *url.URL, ips []netip.Addr) (ruBlockedPage, error) {
				if len(ips) != 1 || ips[0].String() != "1.1.1.1" {
					return ruBlockedPage{}, fmt.Errorf("unverified IP")
				}
				if u.Host == "example.org" {
					return tc.first, nil
				}
				return ruBlockedPage{Status: 200, Body: []byte(meaningful)}, nil
			}
			got := ruBlockedProbe(context.Background(), "example.org", m, fetch, reg, nil, ru, ruBlockedIndex{}, ruBlockedIndex{}, nil)
			if got.Reason != tc.want {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

func TestRUBlockedContent(t *testing.T) {
	var compressed bytes.Buffer
	z := gzip.NewWriter(&compressed)
	z.Write([]byte(strings.Repeat("a", 200000)))
	z.Close()
	body, e := ruBlockedReadBody(&compressed, "gzip")
	if e != nil || len(body) != 128*1024 {
		t.Fatalf("gzip %d %v", len(body), e)
	}
	for _, tc := range []struct{ body, want string }{
		{"<title>Welcome to nginx</title>", "parked_or_stub"},
		{"<title>ISPmanager</title>", "parked_or_stub"},
		{"<title>404 Not Found</title>", "soft_404_or_closed"},
		{"<script>" + strings.Repeat("x", 100) + "</script><p>hi</p>", "empty_or_trivial"},
		{strings.Repeat("a", 90), ""},
	} {
		_, _, _, got := ruBlockedContent(ruBlockedPage{Status: 200, Body: []byte(tc.body)}, &parkingRegistry{})
		if got != tc.want {
			t.Errorf("%q: %s", tc.body, got)
		}
	}
}

func TestRUBlockedClusterAndCache(t *testing.T) {
	for _, n := range []int{2, 3} {
		rows := map[string]ruBlockedCacheRow{}
		for i := 0; i < n; i++ {
			rows[fmt.Sprintf("site%d.org", i)] = ruBlockedCacheRow{Alive: true, Direct: []string{"1.1.1.1"}, Cluster: "same"}
		}
		want := 0
		if n == 3 {
			want = 3
		}
		if got := ruBlockedCluster(rows); got != want {
			t.Fatalf("%d: dropped %d", n, got)
		}
	}
	obs := ruBlockedObservation{Host: "example.org", IPs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}, Reason: "https_ok"}
	a := ruBlockedAdvance(ruBlockedCacheRow{}, obs, "one", time.Now())
	b := ruBlockedAdvance(a, obs, "one", time.Now())
	if b.OK != 2 || ruBlockedAdvance(b, obs, "two", time.Now()).OK != 1 {
		t.Fatal("streak invalidation")
	}
	obs.IPs = []netip.Addr{netip.MustParseAddr("1.1.1.2")}
	if ruBlockedAdvance(b, obs, "one", time.Now()).OK != 1 {
		t.Fatal("IP change retained streak")
	}
	dir := t.TempDir()
	b.Host = "www.example.org"
	err := ruBlockedEmit(dir, filepath.Join(dir, "cache.json"), []ruBlockedCandidate{{name: "example.org", kind: "domain"}, {name: "full.example.org", kind: "full"}}, map[string]ruBlockedCacheRow{
		"example.org": b, "full.example.org": {Alive: true, OK: 2, Reason: "https_ok", Host: "full.example.org"},
	}, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	_, db, err := decodeWithProto(filepath.Join(dir, "geosite_RU-BLOCKED.dat"))
	if err != nil {
		t.Fatal(err)
	}
	if len(db.Entry[0].Domain) != 2 {
		t.Fatal("round trip count")
	}
	for _, d := range db.Entry[0].Domain {
		if d.Type != router.Domain_Full {
			t.Fatal("rule widened")
		}
	}
	if _, err = os.Stat(filepath.Join(dir, "ru-blocked-audit.tsv")); err != nil {
		t.Fatal(err)
	}
}

func TestRUBlockedBuildOffline(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, b, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	encode := func(m proto.Message) []byte {
		b, e := proto.Marshal(m)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	source := write("source.dat", encode(&router.GeoSiteList{Entry: []*router.GeoSite{{CountryCode: "RU-BLOCKED", Domain: []*router.Domain{{Type: router.Domain_RootDomain, Value: "example.org"}}}}}))
	geo := write("geo.dat", encode(&router.GeoIPList{Entry: []*router.GeoIP{
		{CountryCode: "RU", Cidr: []*router.CIDR{{Ip: []byte{1, 1, 1, 0}, Prefix: 24}}},
		{CountryCode: "PRIVATE", Cidr: []*router.CIDR{
			{Ip: []byte{10, 0, 0, 0}, Prefix: 8},
			{Ip: netip.MustParseAddr("::ffff:0:0").AsSlice(), Prefix: 96},
		}},
	}}))
	var feeds []string
	for _, prefix := range []string{"phish", "tif"} {
		var text strings.Builder
		for i := 0; i < 100; i++ {
			fmt.Fprintf(&text, "||%s%d.example.net^\n", prefix, i)
		}
		feeds = append(feeds, write(prefix+".txt", []byte(text.String())))
	}
	retired := write("retired.json", []byte("{"+"\"schema_version\":1,\"domains\":{}}"))
	shared := write("shared.txt", []byte("# empty\n"))
	args := []string{"--source", source, "--geoip", geo, "--threat-feed", feeds[0], "--threat-feed", feeds[1],
		"--parking-fingerprints", "../../data/parking-fingerprints.json", "--retired-file", retired,
		"--shared-denylist", shared, "--exclude-file", filepath.Join(dir, "exclude.txt"),
		"--cache", filepath.Join(dir, "cache.json"), "--output-dir", filepath.Join(dir, "dist")}
	dns := ruBlockedMockDNS{addresses: map[string][]netip.Addr{"example.org": {netip.MustParseAddr("1.1.1.1")}}}
	fetch := func(context.Context, *url.URL, []netip.Addr) (ruBlockedPage, error) {
		return ruBlockedPage{Status: 200, Body: []byte(strings.Repeat("Useful website content 123. ", 8))}, nil
	}
	if e := ruBlockedRun(args, dns, fetch); e == nil {
		t.Fatal("first run must wait for second success")
	}
	if e := ruBlockedRun(args, dns, fetch); e != nil {
		t.Fatal(e)
	}
	_, db, e := decodeWithProto(filepath.Join(dir, "dist", "geosite_RU-BLOCKED.dat"))
	if e != nil || len(db.Entry) != 1 || len(db.Entry[0].Domain) != 1 || db.Entry[0].Domain[0].Type != router.Domain_RootDomain {
		t.Fatalf("output: %v", e)
	}
	if e = ruBlockedRun(append(args, "--force-refresh"), dns, fetch); e == nil {
		t.Fatal("refresh must reset streak")
	}
}

func TestRUBlockedIndex(t *testing.T) {
	idx, err := ruBlockedIndexFromPrefixes([]netip.Prefix{
		netip.MustParsePrefix("1.1.2.0/24"), netip.MustParsePrefix("1.1.0.0/23"),
		netip.MustParsePrefix("2001:4860::/32"), netip.MustParsePrefix("2001:4860:100::/40"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.v4) != 1 || len(idx.v6) != 1 {
		t.Fatalf("interval merging: %+v", idx)
	}
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"1.0.255.255", false}, {"1.1.0.0", true}, {"1.1.2.255", true}, {"1.1.3.0", false},
		{"2001:4860::", true}, {"2001:4860:ffff:ffff:ffff:ffff:ffff:ffff", true}, {"2001:4861::", false},
	} {
		if got := idx.contains(netip.MustParseAddr(tc.ip)); got != tc.want {
			t.Errorf("%s: got %v", tc.ip, got)
		}
	}
}

func TestRUBlockedStrictIPs(t *testing.T) {
	index := func(s ...string) ruBlockedIndex {
		var p []netip.Prefix
		for _, v := range s {
			p = append(p, netip.MustParsePrefix(v))
		}
		x, e := ruBlockedIndexFromPrefixes(p)
		if e != nil {
			t.Fatal(e)
		}
		return x
	}
	ru := index("1.1.1.0/24", "2606:4700::/32")
	private := index("10.0.0.0/8")
	excluded := index("1.1.1.128/25")
	for _, tc := range []struct {
		ips    []string
		reason string
	}{
		{[]string{"1.1.1.1", "2606:4700::1"}, ""},
		{[]string{"1.1.1.1", "8.8.8.8"}, "partial_direct_ip"},
		{[]string{"1.1.1.1", "2606:4701::1"}, "ipv6_outside_direct"},
		{[]string{"1.1.1.1", "10.1.1.1"}, "bogon_or_private_ip"},
		{[]string{"1.1.1.129"}, "partial_direct_ip"},
	} {
		var ips []netip.Addr
		for _, s := range tc.ips {
			ips = append(ips, netip.MustParseAddr(s))
		}
		if got := ruBlockedCheckIPs(ips, ru, private, excluded); got != tc.reason {
			t.Errorf("%v: got %s want %s", tc.ips, got, tc.reason)
		}
	}
}
