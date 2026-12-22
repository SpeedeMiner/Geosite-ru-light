package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	data "github.com/SpeedeMiner/Geosite-ru-light/data"
	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
	"google.golang.org/protobuf/proto"
)

const ruBlockedVersion = 1

type ruBlockedFiles []string

func (f *ruBlockedFiles) String() string     { return strings.Join(*f, ",") }
func (f *ruBlockedFiles) Set(s string) error { *f = append(*f, s); return nil }

func ruBlockedName(s string) string {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	a, e := idna.Lookup.ToASCII(s)
	if e != nil || len(a) > 253 || net.ParseIP(a) != nil {
		return ""
	}
	for _, label := range strings.Split(a, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return ""
			}
		}
	}
	if _, e = publicsuffix.EffectiveTLDPlusOne(a); e != nil {
		return ""
	}
	return a
}
func ruBlockedMatch(set map[string]bool, name string) bool {
	for name != "" {
		if set[name] {
			return true
		}
		i := strings.IndexByte(name, '.')
		if i < 0 {
			break
		}
		name = name[i+1:]
	}
	return false
}

// A suffix rule must not include a known excluded descendant.
func ruBlockedAncestors(set map[string]bool) map[string]bool {
	out := map[string]bool{}
	for name := range set {
		for {
			i := strings.IndexByte(name, '.')
			if i < 0 {
				break
			}
			name = name[i+1:]
			out[name] = true
		}
	}
	return out
}
func ruBlockedLines(path string, feed bool) (map[string]bool, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	out := map[string]bool{}
	scan := bufio.NewScanner(f)
	scan.Buffer(make([]byte, 4096), 1024*1024)
	for scan.Scan() {
		s := strings.TrimSpace(scan.Text())
		if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "!") {
			continue
		}
		if strings.HasPrefix(s, "||") {
			s = strings.SplitN(strings.TrimPrefix(s, "||"), "^", 2)[0]
		} else if strings.Contains(s, "://") {
			u, err := url.Parse(s)
			if err != nil {
				continue
			}
			s = u.Hostname()
		} else if fields := strings.Fields(s); len(fields) > 1 {
			if fields[0] != "0.0.0.0" && fields[0] != "127.0.0.1" {
				continue
			}
			s = fields[1]
		}
		if n := ruBlockedName(s); n != "" {
			out[n] = true
		}
	}
	if e = scan.Err(); e != nil {
		return nil, e
	}
	if feed && len(out) < 100 {
		return nil, fmt.Errorf("feed %s contains %d domains, need 100", path, len(out))
	}
	return out, nil
}
func ruBlockedExclusions(path string) (ruBlockedIndex, error) {
	if path == "" {
		return ruBlockedIndex{}, nil
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return ruBlockedIndex{}, e
	}
	var prefixes []netip.Prefix
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if line == "" {
			continue
		}
		p, err := netip.ParsePrefix(line)
		if err != nil {
			ip, err := netip.ParseAddr(line)
			if err != nil {
				return ruBlockedIndex{}, fmt.Errorf("invalid exclusion %q", line)
			}
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
		prefixes = append(prefixes, p)
	}
	return ruBlockedIndexFromPrefixes(prefixes)
}

type ruBlockedCacheRow struct {
	FallbackWWW bool      `json:"fallback_www,omitempty"`
	Version     int       `json:"probe_version"`
	IPs         []string  `json:"ips"`
	Direct      []string  `json:"direct_ips"`
	Alive       bool      `json:"alive"`
	Reason      string    `json:"reason"`
	OK          int       `json:"consecutive_ok"`
	Fail        int       `json:"fail_streak"`
	Checked     time.Time `json:"checked_at"`
	Digest      string    `json:"threat_digest"`
	Title       string    `json:"title"`
	Cluster     string    `json:"cluster_key"`
	Host        string    `json:"probe_host"`
}

func ruBlockedAdvance(old ruBlockedCacheRow, obs ruBlockedObservation, digest string, now time.Time) ruBlockedCacheRow {
	ips := make([]string, 0, len(obs.IPs))
	for _, ip := range obs.IPs {
		ips = append(ips, ip.Unmap().String())
	}
	sort.Strings(ips)
	row := ruBlockedCacheRow{Version: ruBlockedVersion, IPs: ips, Reason: obs.Reason, Checked: now.UTC(), Digest: digest, Title: obs.Title, Cluster: obs.Cluster, Host: obs.Host, FallbackWWW: obs.FallbackWWW, Alive: obs.Reason == "https_ok"}
	if row.Alive {
		row.Direct = append([]string(nil), ips...)
		if obs.Primary.IsValid() {
			primary := obs.Primary.Unmap().String()
			for i, ip := range row.Direct {
				if ip == primary {
					row.Direct[0], row.Direct[i] = row.Direct[i], row.Direct[0]
					break
				}
			}
		}
	}
	same := old.Version == ruBlockedVersion && old.Host == row.Host
	if row.Alive {
		row.OK = 1
		if same && old.Alive {
			row.OK += old.OK
		}
	} else {
		row.Fail = 1
		if same && !old.Alive {
			row.Fail += old.Fail
		}
	}
	return row
}
func ruBlockedCluster(rows map[string]ruBlockedCacheRow) int {
	groups := map[string]map[string][]string{}
	for name, row := range rows {
		if !row.Alive || len(row.Direct) == 0 || row.Cluster == "" {
			continue
		}
		root, e := publicsuffix.EffectiveTLDPlusOne(name)
		if e != nil {
			continue
		}
		key := row.Direct[0] + "|" + row.Cluster
		if groups[key] == nil {
			groups[key] = map[string][]string{}
		}
		groups[key][root] = append(groups[key][root], name)
	}
	n := 0
	for _, g := range groups {
		if len(g) < 3 {
			continue
		}
		for _, names := range g {
			for _, name := range names {
				r := rows[name]
				r.Alive = false
				r.OK = 0
				r.Fail++
				r.Reason = "shared_ip_duplicate_stub"
				rows[name] = r
				n++
			}
		}
	}
	return n
}
func ruBlockedWrite(path string, b []byte) error {
	if e := os.MkdirAll(filepath.Dir(path), 0755); e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".ru-blocked-*")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if _, e = f.Write(b); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Rename(name, path)
}

type ruBlockedCandidate struct {
	name, kind, reason string
	obs                ruBlockedObservation
}

func ruBlockedCommand(args []string) error {
	return ruBlockedRun(args, nil, ruBlockedHTTPS)
}

func ruBlockedRun(args []string, resolver ruBlockedResolver, fetch ruBlockedFetch) error {
	fs := flag.NewFlagSet("ru-blocked-build", flag.ContinueOnError)
	source := fs.String("source", "", "source GeoSite")
	geo := fs.String("geoip", "", "RU GeoIP")
	exclusions := fs.String("blocked-exclusions", "", "excluded IPs")
	var feeds ruBlockedFiles
	fs.Var(&feeds, "threat-feed", "local threat feed, repeat at least twice")
	var dnsServers ruBlockedFiles
	fs.Var(&dnsServers, "dns-server", "DNS server IP and port, repeatable")
	parking := fs.String("parking-fingerprints", "data/parking-fingerprints.json", "parking registry")
	retired := fs.String("retired-file", "data/retired-domains.json", "retirement registry")
	shared := fs.String("shared-denylist", "data/shared-infra-denylist.txt", "shared infrastructure")
	exclude := fs.String("exclude-file", "data/ru-blocked-exclude.txt", "manual exclusions")
	existing := fs.String("existing-ru", "", "existing RU GeoSite")
	cache := fs.String("cache", "", "cache JSON")
	output := fs.String("output-dir", "dist", "output directory")
	concurrency := fs.Int("concurrency", 100, "parallel probes")
	minOK := fs.Int("min-consecutive-ok", 2, "required successful runs")
	bootstrap := fs.Bool("bootstrap", false, "allow one successful run")
	force := fs.Bool("force-refresh", false, "discard previous observations")
	if e := fs.Parse(args); e != nil {
		return e
	}
	if *source == "" || *geo == "" || *cache == "" || len(feeds) < 2 || *concurrency < 1 || *concurrency > 300 || *minOK < 1 || fs.NArg() != 0 {
		return fmt.Errorf("source, geoip, cache and at least two feeds required; concurrency 1..300 and min-consecutive-ok >= 1")
	}
	if *bootstrap {
		*minOK = 1
	}
	seenFeeds := map[string]bool{}
	for _, f := range feeds {
		path, err := filepath.Abs(f)
		if err != nil {
			return err
		}
		if seenFeeds[path] {
			return fmt.Errorf("duplicate threat feed %s", f)
		}
		seenFeeds[path] = true
	}
	if len(dnsServers) == 0 {
		dnsServers = append(dnsServers, "1.1.1.1:53", "9.9.9.9:53")
	}
	for _, server := range dnsServers {
		if _, err := netip.ParseAddrPort(server); err != nil {
			return fmt.Errorf("invalid DNS server %q", server)
		}
	}
	reg, e := readParkingRegistry(*parking)
	if e != nil {
		return e
	}
	b, e := os.ReadFile(*retired)
	if e != nil {
		return e
	}
	entries, e := data.Parse(b)
	if e != nil {
		return e
	}
	retiredMatch := data.NewMatcher(entries)
	sharedSet, e := ruBlockedLines(*shared, false)
	if e != nil {
		return e
	}
	if _, e = os.Stat(*exclude); os.IsNotExist(e) {
		if e = ruBlockedWrite(*exclude, []byte("# Manual RU-BLOCKED exclusions, one domain per line.\n")); e != nil {
			return e
		}
	}
	manual, e := ruBlockedLines(*exclude, false)
	if e != nil {
		return e
	}
	threat := map[string]bool{}
	for _, f := range feeds {
		set, err := ruBlockedLines(f, true)
		if err != nil {
			return err
		}
		for n := range set {
			threat[n] = true
		}
	}
	names := make([]string, 0, len(threat))
	for n := range threat {
		names = append(names, n)
	}
	sort.Strings(names)
	digestHex := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(names, "\n"))))
	excludedNames := map[string]bool{}
	for _, set := range []map[string]bool{sharedSet, manual, threat} {
		for n := range set {
			excludedNames[n] = true
		}
	}
	excludedAncestors := ruBlockedAncestors(excludedNames)
	ru, private, e := ruBlockedReadGeoIP(*geo)
	if e != nil {
		return e
	}
	excluded, e := ruBlockedExclusions(*exclusions)
	if e != nil {
		return e
	}
	sourceRules, e := decode(*source)
	if e != nil {
		return e
	}
	src, ok := sourceRules["RU-BLOCKED"]
	if !ok {
		return fmt.Errorf("missing RU-BLOCKED")
	}
	var existingRules rules
	if *existing != "" {
		all, err := decode(*existing)
		if err != nil {
			return err
		}
		var ok bool
		existingRules, ok = all["RU"]
		if !ok {
			return fmt.Errorf("missing RU")
		}
	}
	old := map[string]ruBlockedCacheRow{}
	if b, err := os.ReadFile(*cache); err == nil && !*force {
		if e = json.Unmarshal(b, &old); e != nil {
			return fmt.Errorf("invalid cache: %w", e)
		}
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	var candidates []ruBlockedCandidate
	add := func(raw, kind string) {
		n := ruBlockedName(raw)
		c := ruBlockedCandidate{name: n, kind: kind}
		if n == "" {
			c.name = raw
			c.reason = "invalid_domain"
		} else if retiredMatch.Match(n, kind == "domain") != "" {
			c.reason = "retired_domain"
		} else if ruBlockedMatch(sharedSet, n) {
			c.reason = "shared_infra_host"
		} else if ruBlockedMatch(manual, n) {
			c.reason = "manual_excluded"
		} else if ruBlockedMatch(threat, n) {
			c.reason = "phishing_or_scam"
		} else if kind == "domain" && excludedAncestors[n] {
			c.reason = "excluded_descendant"
		} else if *existing != "" && covered(existingRules, n, kind == "domain") {
			c.reason = "already_covered"
		}
		candidates = append(candidates, c)
	}
	for n := range src.roots {
		add(n, "domain")
	}
	for n := range src.full {
		add(n, "full")
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].name == candidates[j].name {
			return candidates[i].kind < candidates[j].kind
		}
		return candidates[i].name < candidates[j].name
	})
	var seq atomic.Uint32
	if resolver == nil {
		resolver = &net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 4 * time.Second}
			return d.DialContext(ctx, network, dnsServers[(seq.Add(1)-1)%uint32(len(dnsServers))])
		}}
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for i := 0; i < *concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				c := &candidates[j]
				if c.reason != "" {
					continue
				}
				ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
				c.obs = ruBlockedProbe(ctx, c.name, resolver, fetch, reg, sharedSet, ru, private, excluded, threat)
				cancel()
			}
		}()
	}
	for i := range candidates {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	rows := map[string]ruBlockedCacheRow{}
	for _, c := range candidates {
		if c.reason == "" {
			rows[c.name] = ruBlockedAdvance(old[c.name], c.obs, digestHex, time.Now())
		}
	}
	dropped := ruBlockedCluster(rows)
	return ruBlockedEmit(*output, *cache, candidates, rows, dropped, *minOK)
}

func ruBlockedEmit(output, cache string, candidates []ruBlockedCandidate, rows map[string]ruBlockedCacheRow, dropped, minOK int) error {
	site := &router.GeoSite{CountryCode: "RU-BLOCKED"}
	counts := map[string]int{}
	var audit strings.Builder
	w := csv.NewWriter(&audit)
	w.Comma = '\t'
	if err := w.Write([]string{"domain", "rule_kind", "probe_host", "ips", "status", "title", "reason", "cluster_id"}); err != nil {
		return err
	}
	emitted := map[string]bool{}
	for _, c := range candidates {
		row := rows[c.name]
		reason := c.reason
		if reason == "" {
			reason = row.Reason
		}
		counts[reason]++
		status := "rejected"
		if c.reason == "" && row.Alive {
			status = "pending"
			if row.OK >= minOK {
				name := c.name
				typ := router.Domain_RootDomain
				if c.kind == "full" {
					typ = router.Domain_Full
				}
				if row.FallbackWWW {
					name = "www." + c.name
					typ = router.Domain_Full
				}
				key := fmt.Sprintf("%d:%s", typ, name)
				if !emitted[key] {
					site.Domain = append(site.Domain, &router.Domain{Type: typ, Value: name})
					emitted[key] = true
				}
				status = "accepted"
			}
		}
		if err := w.Write([]string{c.name, c.kind, row.Host, strings.Join(row.IPs, ","), status, row.Title, reason, row.Cluster}); err != nil {
			return err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return err
	}
	if len(site.Domain) == 0 {
		state, err := json.MarshalIndent(rows, "", "  ")
		if err != nil {
			return err
		}
		if err = ruBlockedWrite(cache, state); err != nil {
			return err
		}
		if err = ruBlockedWrite(filepath.Join(output, "ru-blocked-audit.tsv"), []byte(audit.String())); err != nil {
			return err
		}
		stats, err := json.MarshalIndent(map[string]any{"reasons": counts, "cluster_dropped": dropped, "accepted_rules": 0}, "", "  ")
		if err != nil {
			return err
		}
		if err = ruBlockedWrite(filepath.Join(output, "ru-blocked-stats.json"), stats); err != nil {
			return err
		}
		return fmt.Errorf("no stable RU-BLOCKED rules; cache saved")
	}
	sort.Slice(site.Domain, func(i, j int) bool {
		a, b := site.Domain[i], site.Domain[j]
		if a.Value == b.Value {
			return a.Type < b.Type
		}
		return a.Value < b.Value
	})
	b, err := proto.Marshal(&router.GeoSiteList{Entry: []*router.GeoSite{site}})
	if err != nil {
		return err
	}
	var check router.GeoSiteList
	if err = proto.Unmarshal(b, &check); err != nil {
		return err
	}
	if len(check.Entry) != 1 || !proto.Equal(site, check.Entry[0]) || len(check.Entry[0].Domain) == 0 {
		return fmt.Errorf("RU-BLOCKED round trip failed")
	}
	stats, err := json.MarshalIndent(map[string]any{"reasons": counts, "cluster_dropped": dropped, "accepted_rules": len(site.Domain)}, "", "  ")
	if err != nil {
		return err
	}
	state, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		return err
	}
	for _, file := range []struct {
		path string
		data []byte
	}{
		{filepath.Join(output, "geosite_RU-BLOCKED.dat"), b},
		{filepath.Join(output, "ru-blocked-stats.json"), stats},
		{filepath.Join(output, "ru-blocked-audit.tsv"), []byte(audit.String())},
		{cache, state},
	} {
		if err = ruBlockedWrite(file.path, file.data); err != nil {
			return err
		}
	}
	return nil
}
