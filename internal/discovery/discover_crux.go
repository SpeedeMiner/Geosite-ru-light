package discovery

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/geosite"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"golang.org/x/net/publicsuffix"
	"google.golang.org/protobuf/proto"
)

const (
	discoverCruxMaxCompressedBytes   = 128 << 20
	discoverCruxMaxUncompressedBytes = 256 << 20
	discoverCruxMinHTTPTimeout       = 30 * time.Second
)

var defaultCruxSources = []discoverFeedSpec{
	{
		Name:   "crux_global",
		Target: "https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/current.csv.gz",
	},
	{
		Name:   "tranco",
		Target: "https://tranco-list.eu/top-1m.csv.zip",
	},
}

// Global platforms and foreign infrastructure giants that are never RU-DIRECT
// discovery targets, filtered before spending DNS budget.
var cruxGlobalGiants = strings.Fields(
	"google.com googleapis.com gstatic.com googlevideo.com googletagmanager.com googlesyndication.com googleadservices.com google-analytics.com googleusercontent.com doubleclick.net youtube.com youtu.be ytimg.com ggpht.com android.com chromium.org gmail.com " +
		"facebook.com fbcdn.net fbsbx.com messenger.com instagram.com cdninstagram.com whatsapp.com whatsapp.net meta.com threads.net oculus.com " +
		"cloudflare.com cloudflare.net cloudflare-dns.com cloudflareinsights.com cloudflareclient.com workers.dev pages.dev r2.dev " +
		"amazon.com amazonaws.com amazon.co.uk amazon.de amazon.fr amazon.co.jp amazon.ca amazon.in amazon.es amazon.it a2z.com cloudfront.net awsstatic.com media-amazon.com ssl-images-amazon.com primevideo.com twitch.tv ttvnw.net imdb.com " +
		"microsoft.com microsoftonline.com live.com outlook.com office.com office365.com sharepoint.com onedrive.com bing.com msn.com windows.com windowsupdate.com xbox.com xboxlive.com azure.com azureedge.net azurewebsites.net msftncsi.com msedge.net msecnd.net skype.com linkedin.com licdn.com " +
		"apple.com icloud.com mzstatic.com apple-dns.net cdn-apple.com me.com mac.com " +
		"github.com githubusercontent.com githubassets.com github.io gitlab.com bitbucket.org npmjs.org npmjs.com pypi.org docker.com docker.io " +
		"fastly.net fastlylb.net fastly.com akamai.net akamai.com akamaiedge.net akamaized.net akamaihd.net akadns.net edgekey.net edgesuite.net edgecastcdn.net llacdn.net limelight.com " +
		"twitter.com x.com twimg.com t.co " +
		"netflix.com nflxvideo.net nflximg.net nflxext.com nflxso.net " +
		"tiktok.com tiktokcdn.com tiktokv.com bytedance.com musical.ly " +
		"reddit.com redd.it redditstatic.com redditmedia.com " +
		"wikipedia.org wikimedia.org wikidata.org wiktionary.org " +
		"yahoo.com yimg.com aol.com " +
		"adobe.com adobedtm.com typekit.net " +
		"oracle.com salesforce.com force.com shopify.com myshopify.com stripe.com paypal.com ebay.com etsy.com walmart.com target.com bestbuy.com " +
		"openai.com chatgpt.com anthropic.com claude.ai huggingface.co " +
		"zoom.us slack.com slack-edge.com discord.com discord.gg discordapp.com discordapp.net spotify.com scdn.co " +
		"steampowered.com steamcommunity.com steamstatic.com valvesoftware.com epicgames.com riotgames.com blizzard.com ea.com ubisoft.com " +
		"nvidia.com intel.com amd.com cisco.com ibm.com hp.com dell.com lenovo.com samsung.com sony.com playstation.com playstation.net nintendo.com " +
		"alibaba.com alicdn.com aliyuncs.com aliexpress.com taobao.com tmall.com tencent.com qq.com wechat.com baidu.com huawei.com xiaomi.com " +
		"wordpress.com wp.com blogger.com blogspot.com tumblr.com medium.com substack.com pinterest.com pinimg.com snapchat.com quora.com stackoverflow.com stackexchange.com " +
		"dropbox.com dropboxstatic.com box.com notion.so figma.com canva.com atlassian.com atlassian.net jira.com trello.com zendesk.com intercom.io hubspot.com mailchimp.com sendgrid.net " +
		"vimeo.com soundcloud.com dailymotion.com flickr.com imgur.com giphy.com " +
		"mozilla.org mozilla.net firefox.com opera.com brave.com " +
		"digicert.com letsencrypt.org sectigo.com globalsign.com verisign.com entrust.net " +
		"archive.org bbc.com bbc.co.uk cnn.com nytimes.com theguardian.com reuters.com bloomberg.com forbes.com",
)

var cruxExtraCDNSuffixes = strings.Fields(
	"yandexcloud.net vkcloud.ru timeweb.cloud timeweb.ru timeweb.com beget.com beget.ru reg.ru",
)

var cruxExtraNSSuffixes = strings.Fields(
	"timeweb.org yandex.ru selectel.org ddos-guard.net ddos-guard.ru qrator.net qrator.ru ngenix.net ngenix.ru edgecenter.ru edgecenter.net vkcloud.ru",
)

func isCruxRUCDN(name string) bool {
	return candidateSuffix(name, candidateCDN) || candidateSuffix(name, cruxExtraCDNSuffixes)
}

func isCruxRUNS(name string) bool {
	return candidateSuffix(name, candidateDNS) || candidateSuffix(name, cruxExtraNSSuffixes)
}

func isCruxGlobalGiant(host string) bool {
	return candidateSuffix(host, cruxGlobalGiants)
}

// --- GeoIP Matcher (V2Ray routercommon.GeoIPList) ---

type geoIPMatcher interface {
	Contains(ip netip.Addr) bool
	PrefixCount() int
}

type ipv4Range struct {
	start uint32
	end   uint32
}

type uint128 struct {
	hi uint64
	lo uint64
}

func (a uint128) cmp(b uint128) int {
	if a.hi < b.hi {
		return -1
	}
	if a.hi > b.hi {
		return 1
	}
	if a.lo < b.lo {
		return -1
	}
	if a.lo > b.lo {
		return 1
	}
	return 0
}

func (a uint128) addOne() (uint128, bool) {
	if a.lo == ^uint64(0) {
		if a.hi == ^uint64(0) {
			return uint128{}, false
		}
		return uint128{hi: a.hi + 1, lo: 0}, true
	}
	return uint128{hi: a.hi, lo: a.lo + 1}, true
}

type ipv6Range struct {
	start uint128
	end   uint128
}

type geoIPPrefixSet struct {
	v4          []ipv4Range
	v6          []ipv6Range
	prefixCount int
}

func newGeoIPPrefixSet(prefixes []netip.Prefix) *geoIPPrefixSet {
	var raw4 []ipv4Range
	var raw6 []ipv6Range
	count := 0
	for _, p := range prefixes {
		if !p.IsValid() {
			continue
		}
		p = p.Masked()
		addr := p.Addr()
		bits := p.Bits()
		if addr.Is4() {
			b := addr.As4()
			v := binary.BigEndian.Uint32(b[:])
			var mask uint32
			if bits > 0 {
				mask = ^uint32(0) << (32 - bits)
			}
			start := v & mask
			end := start | ^mask
			raw4 = append(raw4, ipv4Range{start: start, end: end})
			count++
		} else if addr.Is6() {
			b := addr.As16()
			hi := binary.BigEndian.Uint64(b[:8])
			lo := binary.BigEndian.Uint64(b[8:])
			var start, end uint128
			switch {
			case bits == 0:
				start = uint128{0, 0}
				end = uint128{^uint64(0), ^uint64(0)}
			case bits <= 64:
				maskHi := ^uint64(0) << (64 - bits)
				start = uint128{hi: hi & maskHi, lo: 0}
				end = uint128{hi: (hi & maskHi) | ^maskHi, lo: ^uint64(0)}
			default:
				maskLo := ^uint64(0) << (128 - bits)
				start = uint128{hi: hi, lo: lo & maskLo}
				end = uint128{hi: hi, lo: (lo & maskLo) | ^maskLo}
			}
			raw6 = append(raw6, ipv6Range{start: start, end: end})
			count++
		}
	}

	sort.Slice(raw4, func(i, j int) bool {
		if raw4[i].start != raw4[j].start {
			return raw4[i].start < raw4[j].start
		}
		return raw4[i].end < raw4[j].end
	})
	var merged4 []ipv4Range
	for _, r := range raw4 {
		if len(merged4) == 0 {
			merged4 = append(merged4, r)
			continue
		}
		last := &merged4[len(merged4)-1]
		if r.start <= last.end || (last.end < ^uint32(0) && r.start == last.end+1) {
			if r.end > last.end {
				last.end = r.end
			}
		} else {
			merged4 = append(merged4, r)
		}
	}

	sort.Slice(raw6, func(i, j int) bool {
		if c := raw6[i].start.cmp(raw6[j].start); c != 0 {
			return c < 0
		}
		return raw6[i].end.cmp(raw6[j].end) < 0
	})
	var merged6 []ipv6Range
	for _, r := range raw6 {
		if len(merged6) == 0 {
			merged6 = append(merged6, r)
			continue
		}
		last := &merged6[len(merged6)-1]
		next, ok := last.end.addOne()
		if r.start.cmp(last.end) <= 0 || (ok && r.start.cmp(next) == 0) {
			if r.end.cmp(last.end) > 0 {
				last.end = r.end
			}
		} else {
			merged6 = append(merged6, r)
		}
	}

	return &geoIPPrefixSet{v4: merged4, v6: merged6, prefixCount: count}
}

func (g *geoIPPrefixSet) PrefixCount() int {
	if g == nil {
		return 0
	}
	return g.prefixCount
}

func (g *geoIPPrefixSet) Contains(ip netip.Addr) bool {
	if g == nil || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.Is4() {
		if len(g.v4) == 0 {
			return false
		}
		b := ip.As4()
		v := binary.BigEndian.Uint32(b[:])
		idx := sort.Search(len(g.v4), func(i int) bool {
			return g.v4[i].end >= v
		})
		return idx < len(g.v4) && g.v4[idx].start <= v && v <= g.v4[idx].end
	}
	if ip.Is6() {
		if len(g.v6) == 0 {
			return false
		}
		b := ip.As16()
		v := uint128{
			hi: binary.BigEndian.Uint64(b[:8]),
			lo: binary.BigEndian.Uint64(b[8:]),
		}
		idx := sort.Search(len(g.v6), func(i int) bool {
			return g.v6[i].end.cmp(v) >= 0
		})
		return idx < len(g.v6) && g.v6[idx].start.cmp(v) <= 0 && v.cmp(g.v6[idx].end) <= 0
	}
	return false
}

func loadGeoIPDAT(path, countryCode string) (*geoIPPrefixSet, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var db router.GeoIPList
	if err := proto.Unmarshal(data, &db); err != nil {
		return nil, fmt.Errorf("decode geoip DAT %s: %w", path, err)
	}
	wantCode := strings.ToUpper(strings.TrimSpace(countryCode))
	var prefixes []netip.Prefix
	foundEntry := false
	for _, entry := range db.Entry {
		if entry == nil || entry.InverseMatch {
			continue
		}
		code := strings.ToUpper(strings.TrimSpace(entry.CountryCode))
		if wantCode != "" && code != wantCode {
			continue
		}
		foundEntry = true
		for _, c := range entry.Cidr {
			if c == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(c.Ip)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			maxBits := 32
			if addr.Is6() {
				maxBits = 128
			}
			if int(c.Prefix) > maxBits {
				continue
			}
			p := netip.PrefixFrom(addr, int(c.Prefix)).Masked()
			if p.IsValid() {
				prefixes = append(prefixes, p)
			}
		}
	}
	if !foundEntry || len(prefixes) == 0 {
		return nil, fmt.Errorf("geoip DAT %s contains no %s prefixes", path, wantCode)
	}
	return newGeoIPPrefixSet(prefixes), nil
}

// --- DNS Resolver Interface & Default Implementation ---

type cruxDNSResult struct {
	IPs    []netip.Addr
	CNAMEs []string
	NS     []string
	Err    error
}

type cruxDNSResolver interface {
	Resolve(ctx context.Context, host string) cruxDNSResult
}

type netCruxDNSResolver struct {
	resolver *net.Resolver
	nsMu     sync.Mutex
	nsCache  map[string][]string
}

func newNetCruxDNSResolver() *netCruxDNSResolver {
	return &netCruxDNSResolver{
		resolver: &net.Resolver{PreferGo: true},
		nsCache:  make(map[string][]string),
	}
}

func (r *netCruxDNSResolver) lookupNSCached(ctx context.Context, root string) []string {
	r.nsMu.Lock()
	if cached, ok := r.nsCache[root]; ok {
		r.nsMu.Unlock()
		return cached
	}
	r.nsMu.Unlock()

	nsRows, err := r.resolver.LookupNS(ctx, root+".")
	var out []string
	if err == nil {
		seen := make(map[string]bool, len(nsRows))
		for _, n := range nsRows {
			h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n.Host)), ".")
			if h != "" && !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
		sort.Strings(out)
		r.nsMu.Lock()
		r.nsCache[root] = out
		r.nsMu.Unlock()
	}
	return out
}

func (r *netCruxDNSResolver) Resolve(ctx context.Context, host string) cruxDNSResult {
	var res cruxDNSResult
	ips, ipErr := r.resolver.LookupNetIP(ctx, "ip", host+".")
	if ipErr != nil {
		res.Err = ipErr
	} else {
		seen := make(map[netip.Addr]bool, len(ips))
		for _, ip := range ips {
			u := ip.Unmap()
			if common.PublicASNIP(u) && !seen[u] {
				seen[u] = true
				res.IPs = append(res.IPs, u)
			}
		}
	}

	cname, cnameErr := r.resolver.LookupCNAME(ctx, host+".")
	if cnameErr == nil {
		c := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cname)), ".")
		if c != "" && c != host {
			res.CNAMEs = append(res.CNAMEs, c)
		}
	}

	if root, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil && root != "" {
		res.NS = r.lookupNSCached(ctx, root)
	}
	return res
}

// --- Source Fetching & Parsing (.csv, .csv.gz, .zip) ---

type cruxSourceEntry struct {
	Host string
	Rank int
}

type cruxSourceStats struct {
	Name              string
	Target            string
	Status            string
	Error             string
	RowsRead          int
	Invalid           int
	Filtered18TLD     int
	FilteredExcluded  int
	FilteredCovered   int
	FilteredGiant     int
	FilteredDenylist  int
	DuplicateInSource int
	UniqueCandidates  int
}

type cruxScoredCandidate struct {
	Domain    string
	Rank      int
	Score     int
	RUIPRatio float64
	RUIPCount int
	TotalIPs  int
	CNAME     string
	Tags      []string
	Sources   []string
}

type discoverCruxSummary struct {
	Sources               []cruxSourceStats
	Warnings              []string
	GeoIPPrefixes         int
	DenylistDomains       int
	TotalInputRows        int
	Filtered18TLD         int
	FilteredExcluded      int
	FilteredCovered       int
	FilteredGiant         int
	FilteredDenylist      int
	UniquePreDNS          int
	DNSResolved           int
	DNSErrors             int
	DNSBudgetSkipped      int
	BudgetExceeded        bool
	PassedScoreFilter     int
	FinalSelected         int
	RegionalSeedsExported int
	TopCandidates         []cruxScoredCandidate
}

type discoverCruxOptions struct {
	Sources          []discoverFeedSpec
	DenylistFeeds    []string
	GeoIPPath        string
	CurrentGeosite   string
	MaxInputRows     int
	Concurrency      int
	Timeout          time.Duration
	BudgetSeconds    int
	TopN             int
	OutJSONL         string
	ReportMD         string
	OutRegionalSeeds string
	MaxRegionalSeeds int
}

func sourceTargetExtension(target string) string {
	path := target
	lower := strings.ToLower(target)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		if u, err := url.Parse(target); err == nil && u.Path != "" {
			path = u.Path
		}
	}
	lp := strings.ToLower(path)
	switch {
	case strings.HasSuffix(lp, ".csv.gz"), strings.HasSuffix(lp, ".gz"):
		return ".gz"
	case strings.HasSuffix(lp, ".zip"):
		return ".zip"
	default:
		return ".csv"
	}
}

func openCruxSourceCSV(ctx context.Context, client *http.Client, target string) (io.ReadCloser, error) {
	lower := strings.ToLower(target)
	isHTTP := strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
	ext := sourceTargetExtension(target)

	if !isHTTP {
		if ext == ".zip" {
			return openLocalZipCSV(target)
		}
		f, err := os.Open(target)
		if err != nil {
			return nil, err
		}
		return wrapCruxStream(f, ext)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "geosite-delta/discover-crux")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("HTTP %d fetching %s", resp.StatusCode, target)
	}

	if ext == ".zip" {
		data, err := io.ReadAll(io.LimitReader(resp.Body, discoverCruxMaxCompressedBytes+1))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if len(data) > discoverCruxMaxCompressedBytes {
			return nil, fmt.Errorf("remote zip exceeds %d byte limit", discoverCruxMaxCompressedBytes)
		}
		return openBytesZipCSV(data)
	}

	limited := &multiCloserReader{
		Reader:  io.LimitReader(resp.Body, discoverCruxMaxCompressedBytes),
		closers: []io.Closer{resp.Body},
	}
	return wrapCruxStream(limited, ext)
}

type multiCloserReader struct {
	io.Reader
	closers []io.Closer
}

func (m *multiCloserReader) Close() error {
	var firstErr error
	for _, c := range m.closers {
		if err := c.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func wrapCruxStream(rc io.ReadCloser, ext string) (io.ReadCloser, error) {
	br := bufio.NewReaderSize(rc, 64*1024)
	magic, _ := br.Peek(4)
	isGzip := ext == ".gz" || (len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b)
	isZip := len(magic) >= 4 && magic[0] == 'P' && magic[1] == 'K' && magic[2] == 0x03 && magic[3] == 0x04

	if isZip {
		data, err := io.ReadAll(io.LimitReader(br, discoverCruxMaxCompressedBytes+1))
		rc.Close()
		if err != nil {
			return nil, err
		}
		if len(data) > discoverCruxMaxCompressedBytes {
			return nil, fmt.Errorf("zip archive exceeds %d byte limit", discoverCruxMaxCompressedBytes)
		}
		return openBytesZipCSV(data)
	}
	if isGzip {
		gz, err := gzip.NewReader(br)
		if err != nil {
			rc.Close()
			return nil, err
		}
		return &multiCloserReader{
			Reader:  io.LimitReader(gz, discoverCruxMaxUncompressedBytes),
			closers: []io.Closer{gz, rc},
		}, nil
	}
	return &multiCloserReader{
		Reader:  io.LimitReader(br, discoverCruxMaxUncompressedBytes),
		closers: []io.Closer{rc},
	}, nil
}

func openLocalZipCSV(path string) (io.ReadCloser, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	entry := pickZipCSVEntry(zr.File)
	if entry == nil {
		zr.Close()
		return nil, fmt.Errorf("no CSV file found in zip archive %s", path)
	}
	rc, err := entry.Open()
	if err != nil {
		zr.Close()
		return nil, err
	}
	return &multiCloserReader{
		Reader:  io.LimitReader(rc, discoverCruxMaxUncompressedBytes),
		closers: []io.Closer{rc, zr},
	}, nil
}

func openBytesZipCSV(data []byte) (io.ReadCloser, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	entry := pickZipCSVEntry(zr.File)
	if entry == nil {
		return nil, fmt.Errorf("no CSV file found in zip archive")
	}
	rc, err := entry.Open()
	if err != nil {
		return nil, err
	}
	return &multiCloserReader{
		Reader:  io.LimitReader(rc, discoverCruxMaxUncompressedBytes),
		closers: []io.Closer{rc},
	}, nil
}

func pickZipCSVEntry(files []*zip.File) *zip.File {
	var fallback *zip.File
	for _, f := range files {
		if f.FileInfo().IsDir() || strings.HasPrefix(f.Name, "__MACOSX/") {
			continue
		}
		if strings.HasSuffix(strings.ToLower(f.Name), ".csv") {
			return f
		}
		if fallback == nil {
			fallback = f
		}
	}
	return fallback
}

// parseCruxOrTrancoRow parses a CSV row in either CrUX (`origin,rank`) or
// Tranco (`rank,domain`) format. Returns (rawHost, rank, isHeader, ok).
func parseCruxOrTrancoRow(fields []string) (string, int, bool, bool) {
	if len(fields) < 2 {
		return "", 0, false, false
	}
	c0 := strings.TrimSpace(strings.TrimPrefix(fields[0], "\uFEFF"))
	c1 := strings.TrimSpace(fields[1])
	if c0 == "" && c1 == "" {
		return "", 0, true, false
	}
	l0, l1 := strings.ToLower(c0), strings.ToLower(c1)
	if (l0 == "origin" && l1 == "rank") || (l0 == "rank" && (l1 == "domain" || l1 == "origin" || l1 == "host")) || (l0 == "domain" && l1 == "rank") {
		return "", 0, true, false
	}
	if rank, err := strconv.Atoi(c0); err == nil && rank > 0 && c1 != "" {
		return c1, rank, false, true
	}
	if rank, err := strconv.Atoi(c1); err == nil && rank > 0 && c0 != "" {
		return c0, rank, false, true
	}
	return "", 0, false, false
}

// --- Scoring ---

func scoreCruxCandidate(rank int, dnsRes cruxDNSResult, geoIP geoIPMatcher) (score int, ruIPRatio float64, ruIPCount int, totalIPs int, matchedCNAME string, tags []string) {
	seenIP := make(map[netip.Addr]bool, len(dnsRes.IPs))
	for _, ip := range dnsRes.IPs {
		u := ip.Unmap()
		if !common.PublicASNIP(u) || seenIP[u] {
			continue
		}
		seenIP[u] = true
		totalIPs++
		if geoIP != nil && geoIP.Contains(u) {
			ruIPCount++
		}
	}

	if totalIPs > 0 {
		ruIPRatio = float64(ruIPCount) / float64(totalIPs)
		if ruIPCount == totalIPs {
			score += 3
			tags = append(tags, "ru_ip_all")
		} else if ruIPCount > 0 {
			tags = append(tags, "ru_ip_partial")
		}
	}

	for _, cname := range dnsRes.CNAMEs {
		if isCruxRUCDN(cname) {
			score += 2
			matchedCNAME = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cname)), ".")
			tags = append(tags, "ru_cdn_cname")
			break
		}
	}

	for _, ns := range dnsRes.NS {
		if isCruxRUNS(ns) {
			score += 1
			tags = append(tags, "ru_dns_ns")
			break
		}
	}

	if rank > 0 && rank <= 10000 {
		score += 2
		tags = append(tags, "rank_top10k")
	} else if rank > 10000 && rank <= 100000 {
		score += 1
		tags = append(tags, "rank_top100k")
	}

	return score, ruIPRatio, ruIPCount, totalIPs, matchedCNAME, tags
}

type denylistFeedFlag []string

func (f *denylistFeedFlag) String() string {
	return strings.Join(*f, ",")
}

func (f *denylistFeedFlag) Set(value string) error {
	v := strings.TrimSpace(value)
	if v == "" {
		return fmt.Errorf("invalid --denylist-feed: value cannot be empty")
	}
	*f = append(*f, v)
	return nil
}

type domainSuffixSet map[string]struct{}

func (s domainSuffixSet) Contains(host string) bool {
	if len(s) == 0 || host == "" {
		return false
	}
	cur := host
	for {
		if _, ok := s[cur]; ok {
			return true
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 {
			return false
		}
		cur = cur[dot+1:]
	}
}

func parseDenylistFeedHost(raw string) (string, bool) {
	s := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if s == "" || strings.HasPrefix(s, "!") {
		return "", false
	}
	if strings.HasPrefix(s, "||") {
		s = strings.TrimPrefix(s, "||")
	}
	if idx := strings.IndexByte(s, '$'); idx >= 0 {
		s = s[:idx]
	}
	s = strings.TrimSuffix(strings.TrimSpace(s), "^")
	return normalizeFeedHost(s)
}

func loadCruxDenylistFeeds(ctx context.Context, client *http.Client, targets []string) (domainSuffixSet, []string) {
	if len(targets) == 0 {
		return nil, nil
	}
	deny := make(domainSuffixSet)
	var warnings []string
	for _, target := range targets {
		rc, err := openCruxSourceCSV(ctx, client, target)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("denylist feed `%s` unavailable: %v", target, err))
			continue
		}
		sc := bufio.NewScanner(rc)
		sc.Buffer(make([]byte, 65536), 4<<20)
		for sc.Scan() {
			if host, ok := parseDenylistFeedHost(sc.Text()); ok {
				deny[host] = struct{}{}
			}
		}
		if err := sc.Err(); err != nil {
			warnings = append(warnings, fmt.Sprintf("denylist feed `%s` read error: %v", target, err))
		}
		_ = rc.Close()
	}
	return deny, warnings
}

// --- Command Entry Point & Core Runner ---

func DiscoverCruxCommand(args []string, deps Deps) error {
	fs := flag.NewFlagSet("discover-crux", flag.ContinueOnError)
	var sources feedSpecFlag
	fs.Var(&sources, "source", "repeatable source specification name=url_or_path (.csv, .csv.gz, .zip)")
	var denylistFeeds denylistFeedFlag
	fs.Var(&denylistFeeds, "denylist-feed", "optional repeatable denylist feed URL or local path to exclude before scoring")
	useDefault := fs.Bool("default-sources", false, "include default CrUX Global and Tranco Top 1M sources")
	geoipPath := fs.String("geoip", "", "path to geoip_RU.dat (required)")
	currentGeosite := fs.String("current-geosite", "", "path to current GeoSite DAT or text coverage list")
	maxInputRows := fs.Int("max-input-rows", 30000, "maximum data rows to read per source (0 = unlimited)")
	concurrency := fs.Int("concurrency", 64, "number of concurrent DNS workers")
	timeout := fs.Duration("timeout", 4*time.Second, "per-domain DNS lookup timeout")
	budgetSeconds := fs.Int("budget-seconds", 240, "soft time budget in seconds for DNS resolution (0 = unlimited)")
	topN := fs.Int("top-n", 300, "maximum top-scoring candidates to emit")
	outJSONL := fs.String("out-jsonl", "", "path to output candidate JSONL (importedCandidate schema)")
	reportMD := fs.String("report-md", "", "optional path to markdown summary report")
	outRegionalSeeds := fs.String("out-regional-seeds", "", "optional path to write top filtered regional (18 TLD) domains sorted by rank")
	maxRegionalSeeds := fs.Int("max-regional-seeds", 2000, "maximum number of regional seed domains to export (0 = unlimited)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *geoipPath == "" || *outJSONL == "" {
		return fmt.Errorf("usage: discover-crux [--default-sources] [--source name=url_or_path ...] --geoip PATH [--current-geosite PATH] --out-jsonl FILE.jsonl [--report-md FILE.md] [--out-regional-seeds FILE.txt]")
	}
	if *maxInputRows < 0 {
		return fmt.Errorf("max-input-rows must be >= 0")
	}
	if *maxRegionalSeeds < 0 {
		return fmt.Errorf("max-regional-seeds must be >= 0")
	}
	if *concurrency < 1 || *concurrency > 512 {
		return fmt.Errorf("concurrency must be between 1 and 512")
	}
	if *timeout < 100*time.Millisecond || *timeout > 60*time.Second {
		return fmt.Errorf("timeout must be between 100ms and 60s")
	}
	if *budgetSeconds < 0 {
		return fmt.Errorf("budget-seconds must be >= 0")
	}
	if *topN < 1 {
		return fmt.Errorf("top-n must be >= 1")
	}

	var allSources []discoverFeedSpec
	if *useDefault {
		allSources = append(allSources, defaultCruxSources...)
	}
	allSources = append(allSources, sources...)
	if len(allSources) == 0 {
		return fmt.Errorf("at least one --source or --default-sources is required")
	}

	seenNames := make(map[string]bool, len(allSources))
	for _, spec := range allSources {
		if seenNames[spec.Name] {
			return fmt.Errorf("duplicate source name %q", spec.Name)
		}
		seenNames[spec.Name] = true
	}

	inputs := append([]string{*geoipPath, *currentGeosite}, localFeedTargets(allSources)...)
	for _, df := range denylistFeeds {
		lower := strings.ToLower(df)
		if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
			inputs = append(inputs, df)
		}
	}
	if err := ensureOutputsDistinct([]string{*outJSONL, *reportMD, *outRegionalSeeds}, inputs); err != nil {
		return err
	}

	geoIP, err := loadGeoIPDAT(*geoipPath, "RU")
	if err != nil {
		return err
	}

	httpTimeout := *timeout * 10
	if httpTimeout < discoverCruxMinHTTPTimeout {
		httpTimeout = discoverCruxMinHTTPTimeout
	}
	if httpTimeout > 2*time.Minute {
		httpTimeout = 2 * time.Minute
	}
	client := &http.Client{Timeout: httpTimeout}
	resolver := newNetCruxDNSResolver()

	opts := discoverCruxOptions{
		Sources:          allSources,
		DenylistFeeds:    denylistFeeds,
		GeoIPPath:        *geoipPath,
		CurrentGeosite:   *currentGeosite,
		MaxInputRows:     *maxInputRows,
		Concurrency:      *concurrency,
		Timeout:          *timeout,
		BudgetSeconds:    *budgetSeconds,
		TopN:             *topN,
		OutJSONL:         *outJSONL,
		ReportMD:         *reportMD,
		OutRegionalSeeds: *outRegionalSeeds,
		MaxRegionalSeeds: *maxRegionalSeeds,
	}

	summary, err := runDiscoverCrux(deps, context.Background(), client, resolver, geoIP, opts)
	if err != nil {
		return err
	}

	fmt.Printf("DISCOVER_CRUX sources=%d input_rows=%d pre_dns=%d resolved=%d budget_skipped=%d passed_score=%d selected=%d out_jsonl=%s auto_direct=NO\n",
		len(summary.Sources), summary.TotalInputRows, summary.UniquePreDNS, summary.DNSResolved, summary.DNSBudgetSkipped, summary.PassedScoreFilter, summary.FinalSelected, *outJSONL)
	return nil
}

type cruxPreCandidate struct {
	Host    string
	Rank    int
	Sources map[string]bool
}

func runDiscoverCrux(deps Deps, ctx context.Context, client *http.Client, resolver cruxDNSResolver, geoIP geoIPMatcher, opts discoverCruxOptions) (discoverCruxSummary, error) {
	var ru, block rules
	if opts.CurrentGeosite != "" {
		var err error
		ru, block, err = loadCurrentCoverage(opts.CurrentGeosite)
		if err != nil {
			return discoverCruxSummary{}, err
		}
	}

	summary := discoverCruxSummary{
		GeoIPPrefixes: geoIP.PrefixCount(),
	}
	denylist, denyWarnings := loadCruxDenylistFeeds(ctx, client, opts.DenylistFeeds)
	summary.DenylistDomains = len(denylist)
	summary.Warnings = append(summary.Warnings, denyWarnings...)
	candidates := make(map[string]*cruxPreCandidate)
	regionalSeeds := make(map[string]int)
	successSources := 0

	for _, spec := range opts.Sources {
		st := cruxSourceStats{Name: spec.Name, Target: spec.Target}
		rc, err := openCruxSourceCSV(ctx, client, spec.Target)
		if err != nil {
			st.Status = "error"
			st.Error = err.Error()
			summary.Sources = append(summary.Sources, st)
			summary.Warnings = append(summary.Warnings, fmt.Sprintf("source `%s` unavailable: %v", spec.Name, err))
			continue
		}

		seenInSource := make(map[string]bool)
		csvReader := csv.NewReader(rc)
		csvReader.FieldsPerRecord = -1
		csvReader.ReuseRecord = true

		var readErr error
		for {
			if opts.MaxInputRows > 0 && st.RowsRead >= opts.MaxInputRows {
				break
			}
			fields, err := csvReader.Read()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				readErr = err
				break
			}
			rawHost, rank, isHeader, ok := parseCruxOrTrancoRow(fields)
			if isHeader {
				continue
			}
			st.RowsRead++
			if !ok {
				st.Invalid++
				continue
			}
			host, valid := normalizeFeedHost(rawHost)
			if !valid {
				st.Invalid++
				continue
			}
			if compactDiscoveryTarget(host) {
				st.Filtered18TLD++
				seedHost := host
				if strings.HasPrefix(seedHost, "www.") {
					if stripped := strings.TrimPrefix(seedHost, "www."); strings.Contains(stripped, ".") {
						seedHost = stripped
					}
				}
				if prevRank, exists := regionalSeeds[seedHost]; !exists || rank < prevRank {
					regionalSeeds[seedHost] = rank
				}
				continue
			}
			if deps.Excluded(host) {
				st.FilteredExcluded++
				continue
			}
			if geosite.Covered(ru, host, false) || geosite.Covered(block, host, false) {
				st.FilteredCovered++
				continue
			}
			if isCruxGlobalGiant(host) {
				st.FilteredGiant++
				continue
			}
			if denylist.Contains(host) {
				st.FilteredDenylist++
				continue
			}
			if seenInSource[host] {
				st.DuplicateInSource++
				if existing := candidates[host]; existing != nil && rank < existing.Rank {
					existing.Rank = rank
				}
				continue
			}
			seenInSource[host] = true
			st.UniqueCandidates++

			if existing, exists := candidates[host]; exists {
				if rank < existing.Rank {
					existing.Rank = rank
				}
				existing.Sources[spec.Name] = true
			} else {
				candidates[host] = &cruxPreCandidate{
					Host:    host,
					Rank:    rank,
					Sources: map[string]bool{spec.Name: true},
				}
			}
		}
		_ = rc.Close()

		if readErr != nil && st.RowsRead == 0 {
			st.Status = "error"
			st.Error = readErr.Error()
			summary.Sources = append(summary.Sources, st)
			summary.Warnings = append(summary.Warnings, fmt.Sprintf("source `%s` parse error: %v", spec.Name, readErr))
			continue
		}
		if readErr != nil {
			st.Status = "partial"
			st.Error = readErr.Error()
			summary.Warnings = append(summary.Warnings, fmt.Sprintf("source `%s` truncated after %d rows: %v", spec.Name, st.RowsRead, readErr))
		} else {
			st.Status = "ok"
		}
		successSources++
		summary.Sources = append(summary.Sources, st)
		summary.TotalInputRows += st.RowsRead
		summary.Filtered18TLD += st.Filtered18TLD
		summary.FilteredExcluded += st.FilteredExcluded
		summary.FilteredCovered += st.FilteredCovered
		summary.FilteredGiant += st.FilteredGiant
		summary.FilteredDenylist += st.FilteredDenylist
	}

	if successSources == 0 {
		return summary, fmt.Errorf("all %d discover-crux sources failed", len(opts.Sources))
	}

	if opts.OutRegionalSeeds != "" {
		exported, err := writeDiscoverCruxRegionalSeeds(opts.OutRegionalSeeds, regionalSeeds, opts.MaxRegionalSeeds)
		if err != nil {
			return summary, err
		}
		summary.RegionalSeedsExported = exported
	}

	// Order pre-DNS candidates by rank ASC, host ASC so the highest-ranked
	// domains are resolved first if --budget-seconds triggers a soft stop.
	queue := make([]*cruxPreCandidate, 0, len(candidates))
	for _, c := range candidates {
		queue = append(queue, c)
	}
	sort.Slice(queue, func(i, j int) bool {
		if queue[i].Rank != queue[j].Rank {
			return queue[i].Rank < queue[j].Rank
		}
		return queue[i].Host < queue[j].Host
	})
	summary.UniquePreDNS = len(queue)

	// Parallel DNS resolution with soft time budget.
	budgetCtx := ctx
	var cancelBudget context.CancelFunc
	if opts.BudgetSeconds > 0 {
		budgetCtx, cancelBudget = context.WithTimeout(ctx, time.Duration(opts.BudgetSeconds)*time.Second)
		defer cancelBudget()
	}

	workers := opts.Concurrency
	if workers < 1 {
		workers = 1
	}
	if len(queue) > 0 && workers > len(queue) {
		workers = len(queue)
	}

	jobs := make(chan *cruxPreCandidate)
	var mu sync.Mutex
	var scored []cruxScoredCandidate

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range jobs {
				if budgetCtx.Err() != nil {
					mu.Lock()
					summary.DNSBudgetSkipped++
					summary.BudgetExceeded = true
					mu.Unlock()
					continue
				}
				dnsCtx, cancel := context.WithTimeout(budgetCtx, opts.Timeout)
				dnsRes := resolver.Resolve(dnsCtx, item.Host)
				cancel()

				if budgetCtx.Err() != nil && len(dnsRes.IPs) == 0 && len(dnsRes.CNAMEs) == 0 && len(dnsRes.NS) == 0 {
					mu.Lock()
					summary.DNSBudgetSkipped++
					summary.BudgetExceeded = true
					mu.Unlock()
					continue
				}

				score, ratio, ruCount, totalIPs, cname, tags := scoreCruxCandidate(item.Rank, dnsRes, geoIP)
				mu.Lock()
				summary.DNSResolved++
				if dnsRes.Err != nil && len(dnsRes.IPs) == 0 {
					summary.DNSErrors++
				}
				if score >= 3 && (ratio > 0 || cname != "") {
					srcs := make([]string, 0, len(item.Sources))
					for s := range item.Sources {
						srcs = append(srcs, s)
					}
					sort.Strings(srcs)
					scored = append(scored, cruxScoredCandidate{
						Domain:    item.Host,
						Rank:      item.Rank,
						Score:     score,
						RUIPRatio: ratio,
						RUIPCount: ruCount,
						TotalIPs:  totalIPs,
						CNAME:     cname,
						Tags:      tags,
						Sources:   srcs,
					})
				}
				mu.Unlock()
			}
		}()
	}

	for idx, item := range queue {
		if budgetCtx.Err() != nil {
			mu.Lock()
			summary.DNSBudgetSkipped += len(queue) - idx
			summary.BudgetExceeded = true
			mu.Unlock()
			break
		}
		select {
		case jobs <- item:
		case <-budgetCtx.Done():
			mu.Lock()
			summary.DNSBudgetSkipped += len(queue) - idx
			summary.BudgetExceeded = true
			mu.Unlock()
			goto doneDispatch
		}
	}
doneDispatch:
	close(jobs)
	wg.Wait()

	sort.Slice(scored, func(i, j int) bool {
		if scored[i].Score != scored[j].Score {
			return scored[i].Score > scored[j].Score
		}
		if scored[i].Rank != scored[j].Rank {
			return scored[i].Rank < scored[j].Rank
		}
		return scored[i].Domain < scored[j].Domain
	})
	summary.PassedScoreFilter = len(scored)

	if opts.TopN > 0 && len(scored) > opts.TopN {
		scored = scored[:opts.TopN]
	}
	summary.FinalSelected = len(scored)
	summary.TopCandidates = scored

	if err := writeDiscoverCruxJSONL(opts.OutJSONL, scored); err != nil {
		return summary, err
	}
	if opts.ReportMD != "" {
		if err := writeDiscoverCruxReport(opts.ReportMD, summary); err != nil {
			return summary, err
		}
	}
	return summary, nil
}

func formatCruxEvidence(c cruxScoredCandidate) string {
	parts := []string{
		fmt.Sprintf("score=%d", c.Score),
		fmt.Sprintf("rank=%d", c.Rank),
		fmt.Sprintf("ru_ip_ratio=%.2f", c.RUIPRatio),
	}
	if c.CNAME != "" {
		parts = append(parts, "cname="+c.CNAME)
	}
	if len(c.Tags) > 0 {
		parts = append(parts, "tags="+strings.Join(c.Tags, ","))
	}
	if len(c.Sources) > 0 {
		parts = append(parts, "sources="+strings.Join(c.Sources, ","))
	}
	return strings.Join(parts, " ")
}

type regionalSeedEntry struct {
	Domain string
	Rank   int
}

func writeDiscoverCruxRegionalSeeds(path string, pool map[string]int, maxSeeds int) (int, error) {
	items := make([]regionalSeedEntry, 0, len(pool))
	for domain, rank := range pool {
		items = append(items, regionalSeedEntry{Domain: domain, Rank: rank})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Rank != items[j].Rank {
			return items[i].Rank < items[j].Rank
		}
		return items[i].Domain < items[j].Domain
	})
	if maxSeeds > 0 && len(items) > maxSeeds {
		items = items[:maxSeeds]
	}

	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return 0, err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".discover-crux-seeds-*.tmp")
	if err != nil {
		return 0, err
	}
	tmp := f.Name()
	defer os.Remove(tmp)

	bw := bufio.NewWriter(f)
	for _, item := range items {
		if _, err := bw.WriteString(item.Domain); err != nil {
			f.Close()
			return 0, err
		}
		if err := bw.WriteByte('\n'); err != nil {
			f.Close()
			return 0, err
		}
	}
	if err := bw.Flush(); err != nil {
		f.Close()
		return 0, err
	}
	if err := f.Close(); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			if rmErr := os.Remove(path); rmErr != nil {
				return 0, err
			}
			return len(items), os.Rename(tmp, path)
		}
		return 0, err
	}
	return len(items), nil
}

func writeDiscoverCruxJSONL(path string, candidates []cruxScoredCandidate) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".discover-crux-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)

	bw := bufio.NewWriter(f)
	for _, c := range candidates {
		rec := importedCandidate{
			Domain:   c.Domain,
			Source:   "discover-crux",
			AppID:    "",
			Evidence: formatCruxEvidence(c),
		}
		line, err := json.Marshal(rec)
		if err != nil {
			f.Close()
			return err
		}
		if _, err := bw.Write(line); err != nil {
			f.Close()
			return err
		}
		if err := bw.WriteByte('\n'); err != nil {
			f.Close()
			return err
		}
	}
	if err := bw.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			if rmErr := os.Remove(path); rmErr != nil {
				return err
			}
			return os.Rename(tmp, path)
		}
		return err
	}
	return nil
}

func writeDiscoverCruxReport(path string, summary discoverCruxSummary) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintln(&b, "# CrUX / Tranco Top-List Candidate Discovery Report")
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "Audit-only output compatible with `geosite-delta import-candidates`. No rules or DAT files were modified.")
	fmt.Fprintln(&b, "")

	if len(summary.Warnings) > 0 {
		fmt.Fprintln(&b, "## Warnings")
		fmt.Fprintln(&b, "")
		for _, w := range summary.Warnings {
			fmt.Fprintf(&b, "- %s\n", safeMarkdown(w))
		}
		fmt.Fprintln(&b, "")
	}

	fmt.Fprintln(&b, "## Totals")
	fmt.Fprintln(&b, "")
	fmt.Fprintf(&b, "- GeoIP RU prefixes loaded: **%d**\n", summary.GeoIPPrefixes)
	fmt.Fprintf(&b, "- Total input rows read: **%d**\n", summary.TotalInputRows)
	fmt.Fprintf(&b, "- Filtered by 18 compact RU-family TLDs: **%d**\n", summary.Filtered18TLD)
	fmt.Fprintf(&b, "- Filtered by project exclusions: **%d**\n", summary.FilteredExcluded)
	fmt.Fprintf(&b, "- Already covered by current geosite: **%d**\n", summary.FilteredCovered)
	fmt.Fprintf(&b, "- Filtered by global giants stop-list: **%d**\n", summary.FilteredGiant)
	if summary.DenylistDomains > 0 || summary.FilteredDenylist > 0 {
		fmt.Fprintf(&b, "- Denylist feed domains loaded: **%d**\n", summary.DenylistDomains)
		fmt.Fprintf(&b, "- Filtered by denylist feeds: **%d**\n", summary.FilteredDenylist)
	}
	fmt.Fprintf(&b, "- Unique domains queued for DNS: **%d**\n", summary.UniquePreDNS)
	fmt.Fprintf(&b, "- DNS resolved: **%d** (errors: **%d**)\n", summary.DNSResolved, summary.DNSErrors)
	if summary.BudgetExceeded {
		fmt.Fprintf(&b, "- Soft time budget reached; skipped remaining DNS lookups: **%d**\n", summary.DNSBudgetSkipped)
	}
	fmt.Fprintf(&b, "- Passed score threshold (>= 3): **%d**\n", summary.PassedScoreFilter)
	fmt.Fprintf(&b, "- Final selected top-N candidates: **%d**\n", summary.FinalSelected)
	if summary.RegionalSeedsExported > 0 {
		fmt.Fprintf(&b, "- Regional (18 TLD) top seeds exported: **%d**\n", summary.RegionalSeedsExported)
	}
	fmt.Fprintln(&b, "")

	fmt.Fprintln(&b, "## Per-source breakdown")
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "| Source | Status | Rows read | Invalid | 18 TLD | Excluded | Covered | Global giants | Denylist | Unique |")
	fmt.Fprintln(&b, "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|")
	for _, st := range summary.Sources {
		fmt.Fprintf(&b, "| `%s` | %s | %d | %d | %d | %d | %d | %d | %d | %d |\n",
			safeMarkdown(st.Name), safeMarkdown(st.Status), st.RowsRead, st.Invalid,
			st.Filtered18TLD, st.FilteredExcluded, st.FilteredCovered, st.FilteredGiant, st.FilteredDenylist, st.UniqueCandidates)
	}

	if len(summary.TopCandidates) > 0 {
		limit := len(summary.TopCandidates)
		if limit > 30 {
			limit = 30
		}
		fmt.Fprintln(&b, "")
		fmt.Fprintf(&b, "## Top %d candidates preview\n\n", limit)
		fmt.Fprintln(&b, "| Domain | Score | Rank | RU IP ratio | Tags | CNAME | Sources |")
		fmt.Fprintln(&b, "|---|---:|---:|---:|---|---|---|")
		for _, c := range summary.TopCandidates[:limit] {
			fmt.Fprintf(&b, "| `%s` | %d | %d | %.2f (%d/%d) | `%s` | `%s` | `%s` |\n",
				safeMarkdown(c.Domain), c.Score, c.Rank, c.RUIPRatio, c.RUIPCount, c.TotalIPs,
				safeMarkdown(strings.Join(c.Tags, ",")), safeMarkdown(c.CNAME), safeMarkdown(strings.Join(c.Sources, ",")))
		}
	}

	return os.WriteFile(path, []byte(b.String()), 0644)
}
