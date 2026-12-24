package discovery

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/geosite"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

// --- TLS SAN Fetcher & DNS Resolver Interfaces ---

type sanTLSFetcher interface {
	FetchSANs(ctx context.Context, seed string) ([]string, error)
}

type netSanTLSFetcher struct {
	dialTimeout  time.Duration
	dialHostPort func(seed string) string
}

func newNetSanTLSFetcher(timeout time.Duration) *netSanTLSFetcher {
	return &netSanTLSFetcher{
		dialTimeout: timeout,
		dialHostPort: func(seed string) string {
			return net.JoinHostPort(seed, "443")
		},
	}
}

func (f *netSanTLSFetcher) FetchSANs(ctx context.Context, seed string) ([]string, error) {
	addr := net.JoinHostPort(seed, "443")
	if f.dialHostPort != nil {
		addr = f.dialHostPort(seed)
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{
			Timeout: f.dialTimeout,
		},
		Config: &tls.Config{
			ServerName: seed,
			// Many RU domains present certificates signed by Russian Trusted Root CA
			// which is absent from standard Linux trust stores; we only read SANs and
			// validate discovered domains independently via forward DNS + GeoIP.
			InsecureSkipVerify: true, //nolint:gosec
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return nil, fmt.Errorf("unexpected connection type %T", conn)
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("no peer certificates presented")
	}
	return append([]string(nil), state.PeerCertificates[0].DNSNames...), nil
}

type sanDNSResolver interface {
	LookupIPs(ctx context.Context, host string) ([]netip.Addr, error)
}

type netSanDNSResolver struct {
	resolver *net.Resolver
}

func newNetSanDNSResolver() *netSanDNSResolver {
	return &netSanDNSResolver{
		resolver: &net.Resolver{PreferGo: true},
	}
}

func (r *netSanDNSResolver) LookupIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := r.resolver.LookupNetIP(ctx, "ip", host+".")
	if err != nil {
		return nil, err
	}
	seen := make(map[netip.Addr]bool, len(ips))
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		u := ip.Unmap()
		if common.PublicASNIP(u) && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	return out, nil
}

// --- Seed Loading & Deterministic Rotation ---

type seedFileFlag []string

func (f *seedFileFlag) String() string {
	return strings.Join(*f, ",")
}

func (f *seedFileFlag) Set(value string) error {
	v := strings.TrimSpace(value)
	if v == "" {
		return fmt.Errorf("invalid --seeds: path cannot be empty")
	}
	*f = append(*f, v)
	return nil
}

func effectiveSeedPaths(single string, list []string) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range list {
		add(p)
	}
	if single != "" {
		add(single)
	}
	return out
}

func formatSeedPathsMarkdown(paths []string) string {
	quoted := make([]string, 0, len(paths))
	for _, p := range paths {
		quoted = append(quoted, "`"+safeMarkdown(p)+"`")
	}
	return strings.Join(quoted, ", ")
}

func loadSanSeeds(path string) ([]string, error) {
	return loadSanSeedsFiles([]string{path})
}

func loadSanSeedsFiles(paths []string) ([]string, error) {
	seen := make(map[string]bool)
	for _, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 65536), 4<<20)
		for sc.Scan() {
			line := strings.TrimPrefix(sc.Text(), "\uFEFF")
			if idx := strings.IndexByte(line, '#'); idx >= 0 {
				line = line[:idx]
			}
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			// Strip optional v2ray attribute markers (e.g. "domain:example.com @cn").
			if idx := strings.Index(line, " @"); idx >= 0 {
				line = strings.TrimSpace(line[:idx])
			}
			host, ok := normalizeFeedHost(line)
			if !ok {
				continue
			}
			base, err := publicsuffix.EffectiveTLDPlusOne(host)
			if err != nil || base == "" {
				continue
			}
			seen[base] = true
		}
		scanErr := sc.Err()
		_ = f.Close()
		if scanErr != nil {
			return nil, scanErr
		}
	}
	seeds := make([]string, 0, len(seen))
	for s := range seen {
		seeds = append(seeds, s)
	}
	sort.Strings(seeds)
	return seeds, nil
}

// selectSanSeeds picks up to maxSeeds unique base domains deterministically.
// When seedOffset >= 0, it uses that explicit offset; when seedOffset < 0 and
// len(all) > maxSeeds, it rotates by ISO week number so weekly CI runs cover a
// fresh slice each week.
func selectSanSeeds(all []string, maxSeeds, seedOffset int, now time.Time) ([]string, int) {
	n := len(all)
	if n == 0 {
		return nil, 0
	}
	if maxSeeds <= 0 || maxSeeds >= n {
		offset := 0
		if seedOffset > 0 {
			offset = seedOffset % n
		}
		if offset == 0 {
			out := make([]string, n)
			copy(out, all)
			return out, 0
		}
		out := make([]string, n)
		for i := 0; i < n; i++ {
			out[i] = all[(offset+i)%n]
		}
		return out, offset
	}

	var offset int
	if seedOffset >= 0 {
		offset = seedOffset % n
	} else {
		weekIndex := int(now.UTC().Unix() / (7 * 86400))
		if weekIndex < 0 {
			weekIndex = -weekIndex
		}
		offset = (weekIndex * maxSeeds) % n
	}

	out := make([]string, maxSeeds)
	for i := 0; i < maxSeeds; i++ {
		out[i] = all[(offset+i)%n]
	}
	return out, offset
}

// --- Options, Candidate & Summary Types ---

type discoverSanOptions struct {
	SeedsPath      string
	SeedsPaths     []string
	GeoIPPath      string
	CurrentGeosite string
	MaxSANPerCert  int
	MaxSeeds       int
	SeedOffset     int
	Concurrency    int
	Timeout        time.Duration
	BudgetSeconds  int
	TopN           int
	OutJSONL       string
	ReportMD       string
	Now            func() time.Time
}

type sanPreCandidate struct {
	Domain       string
	Parent       string
	CertSANCount int
	FromWildcard bool
}

type sanVerifiedCandidate struct {
	Domain       string
	Parent       string
	CertSANCount int
	FromWildcard bool
	HasGeoIP     bool
	RUIPRatio    float64
	RUIPCount    int
	TotalIPs     int
}

type discoverSanSummary struct {
	SeedsPath             string
	SeedsPaths            []string
	TotalUniqueSeeds      int
	SeedOffset            int
	SelectedSeeds         int
	GeoIPPrefixes         int
	HasGeoIP              bool
	TLSAttempted          int
	TLSSucceeded          int
	TLSErrors             int
	TLSBudgetSkipped      int
	SkippedSharedCert     int
	SkippedWWWMirror      int
	FilteredServicePrefix int
	RawSANs               int
	InvalidOrSelfSANs     int
	Filtered18TLD         int
	FilteredExcluded      int
	FilteredCovered       int
	UniquePreDNS          int
	DNSResolved           int
	DNSNoPublicIP         int
	FilteredZeroRUIP      int
	DNSErrors             int
	DNSBudgetSkipped      int
	BudgetExceeded        bool
	FinalSelected         int
	TopCandidates         []sanVerifiedCandidate
}

// --- CLI Entry Point ---

func DiscoverSanCommand(args []string, deps Deps) error {
	fs := flag.NewFlagSet("discover-san", flag.ContinueOnError)
	var seedsPaths seedFileFlag
	fs.Var(&seedsPaths, "seeds", "repeatable path to seed domains file (local/ru.txt format or plain list; default: local/ru.txt)")
	geoipPath := fs.String("geoip", "", "optional path to geoip_RU.dat for ru_ip_ratio calculation")
	currentGeosite := fs.String("current-geosite", "", "optional path to current GeoSite DAT or text coverage list")
	maxSANPerCert := fs.Int("max-san-per-cert", 50, "skip certificates with more than this many DNS SAN entries")
	maxSeeds := fs.Int("max-seeds", 500, "maximum number of unique base seed domains to probe (0 = unlimited)")
	seedOffset := fs.Int("seed-offset", -1, "explicit starting offset in sorted seeds (-1 = automatic weekly rotation)")
	concurrency := fs.Int("concurrency", 32, "number of concurrent TLS/DNS workers")
	timeout := fs.Duration("timeout", 4*time.Second, "per-seed TLS and per-domain DNS timeout")
	budgetSeconds := fs.Int("budget-seconds", 180, "soft total time budget in seconds (0 = unlimited)")
	topN := fs.Int("top-n", 200, "maximum candidates to emit")
	outJSONL := fs.String("out-jsonl", "", "path to output candidate JSONL (importedCandidate schema)")
	reportMD := fs.String("report-md", "", "optional path to markdown summary report")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(seedsPaths) == 0 {
		seedsPaths = seedFileFlag{"local/ru.txt"}
	}
	if fs.NArg() != 0 || *outJSONL == "" {
		return fmt.Errorf("usage: discover-san [--seeds FILE ...] [--geoip PATH] [--current-geosite PATH] --out-jsonl FILE.jsonl [--report-md FILE.md] [options]")
	}
	if *maxSANPerCert < 1 {
		return fmt.Errorf("max-san-per-cert must be >= 1")
	}
	if *maxSeeds < 0 {
		return fmt.Errorf("max-seeds must be >= 0")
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

	inputs := append(append([]string(nil), seedsPaths...), *geoipPath, *currentGeosite)
	if err := ensureOutputsDistinct([]string{*outJSONL, *reportMD}, inputs); err != nil {
		return err
	}

	var geoIP geoIPMatcher
	if *geoipPath != "" {
		loaded, err := loadGeoIPDAT(*geoipPath, "RU")
		if err != nil {
			return err
		}
		geoIP = loaded
	}

	opts := discoverSanOptions{
		SeedsPaths:     append([]string(nil), seedsPaths...),
		GeoIPPath:      *geoipPath,
		CurrentGeosite: *currentGeosite,
		MaxSANPerCert:  *maxSANPerCert,
		MaxSeeds:       *maxSeeds,
		SeedOffset:     *seedOffset,
		Concurrency:    *concurrency,
		Timeout:        *timeout,
		BudgetSeconds:  *budgetSeconds,
		TopN:           *topN,
		OutJSONL:       *outJSONL,
		ReportMD:       *reportMD,
		Now:            time.Now,
	}

	fetcher := newNetSanTLSFetcher(*timeout)
	resolver := newNetSanDNSResolver()

	summary, err := runDiscoverSan(deps, context.Background(), fetcher, resolver, geoIP, opts)
	if err != nil {
		return err
	}

	fmt.Printf("DISCOVER_SAN seeds=%d tls_ok=%d skipped_shared_cert=%d pre_dns=%d dns_ok=%d selected=%d out_jsonl=%s auto_direct=NO\n",
		summary.SelectedSeeds, summary.TLSSucceeded, summary.SkippedSharedCert, summary.UniquePreDNS, summary.DNSResolved, summary.FinalSelected, *outJSONL)
	return nil
}

// --- Core Runner ---

var sanServicePrefixes = []string{
	"cpanel.",
	"webdisk.",
	"webmail.",
	"cpcalendars.",
	"cpcontacts.",
	"autoconfig.",
	"autodiscover.",
	"whm.",
}

func isSanServicePrefix(host string) bool {
	for _, prefix := range sanServicePrefixes {
		if strings.HasPrefix(host, prefix) {
			return true
		}
	}
	return false
}

func normalizeSANEntry(raw string) (host string, fromWildcard bool, ok bool) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "*.") {
		fromWildcard = true
		s = strings.TrimPrefix(s, "*.")
	}
	host, ok = normalizeFeedHost(s)
	return host, fromWildcard, ok
}

func runDiscoverSan(deps Deps, ctx context.Context, fetcher sanTLSFetcher, resolver sanDNSResolver, geoIP geoIPMatcher, opts discoverSanOptions) (discoverSanSummary, error) {
	seedPaths := effectiveSeedPaths(opts.SeedsPath, opts.SeedsPaths)
	allSeeds, err := loadSanSeedsFiles(seedPaths)
	if err != nil {
		return discoverSanSummary{}, err
	}

	var ru, block rules
	if opts.CurrentGeosite != "" {
		ru, block, err = loadCurrentCoverage(opts.CurrentGeosite)
		if err != nil {
			return discoverSanSummary{}, err
		}
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	selectedSeeds, offset := selectSanSeeds(allSeeds, opts.MaxSeeds, opts.SeedOffset, nowFn())

	summary := discoverSanSummary{
		SeedsPath:        strings.Join(seedPaths, ", "),
		SeedsPaths:       seedPaths,
		TotalUniqueSeeds: len(allSeeds),
		SeedOffset:       offset,
		SelectedSeeds:    len(selectedSeeds),
		HasGeoIP:         geoIP != nil,
	}
	if geoIP != nil {
		summary.GeoIPPrefixes = geoIP.PrefixCount()
	}

	budgetCtx := ctx
	var cancelBudget context.CancelFunc
	if opts.BudgetSeconds > 0 {
		budgetCtx, cancelBudget = context.WithTimeout(ctx, time.Duration(opts.BudgetSeconds)*time.Second)
		defer cancelBudget()
	}

	// Reserve up to 75% of the budget for Phase 1 (TLS) so Phase 2 (DNS) still has time.
	tlsBudgetCtx := budgetCtx
	var cancelTLSBudget context.CancelFunc
	if opts.BudgetSeconds > 0 {
		tlsSeconds := (opts.BudgetSeconds * 3) / 4
		if tlsSeconds < 1 {
			tlsSeconds = 1
		}
		tlsBudgetCtx, cancelTLSBudget = context.WithTimeout(budgetCtx, time.Duration(tlsSeconds)*time.Second)
		defer cancelTLSBudget()
	}

	workers := opts.Concurrency
	if workers < 1 {
		workers = 1
	}

	// Phase 1: Parallel TLS SAN harvesting.
	candidates := make(map[string]*sanPreCandidate)
	var mu sync.Mutex

	tlsWorkers := workers
	if len(selectedSeeds) > 0 && tlsWorkers > len(selectedSeeds) {
		tlsWorkers = len(selectedSeeds)
	}
	seedJobs := make(chan string)
	var tlsWG sync.WaitGroup
	for i := 0; i < tlsWorkers; i++ {
		tlsWG.Add(1)
		go func() {
			defer tlsWG.Done()
			for seed := range seedJobs {
				if tlsBudgetCtx.Err() != nil {
					mu.Lock()
					summary.TLSBudgetSkipped++
					summary.BudgetExceeded = true
					mu.Unlock()
					continue
				}
				callCtx, cancel := context.WithTimeout(tlsBudgetCtx, opts.Timeout)
				dnsNames, err := fetcher.FetchSANs(callCtx, seed)
				cancel()

				if err != nil {
					mu.Lock()
					if tlsBudgetCtx.Err() != nil {
						summary.TLSBudgetSkipped++
						summary.BudgetExceeded = true
					} else {
						summary.TLSAttempted++
						summary.TLSErrors++
					}
					mu.Unlock()
					continue
				}

				mu.Lock()
				summary.TLSAttempted++
				summary.TLSSucceeded++
				certSANCount := len(dnsNames)
				if certSANCount > opts.MaxSANPerCert {
					summary.SkippedSharedCert++
					mu.Unlock()
					continue
				}
				for _, rawSAN := range dnsNames {
					summary.RawSANs++
					host, fromWildcard, ok := normalizeSANEntry(rawSAN)
					if !ok || host == seed {
						summary.InvalidOrSelfSANs++
						continue
					}
					if host == "www."+seed {
						summary.SkippedWWWMirror++
						continue
					}
					if isSanServicePrefix(host) {
						summary.FilteredServicePrefix++
						continue
					}
					if compactDiscoveryTarget(host) {
						summary.Filtered18TLD++
						continue
					}
					if deps.Excluded(host) {
						summary.FilteredExcluded++
						continue
					}
					if geosite.Covered(ru, host, false) || geosite.Covered(block, host, false) {
						summary.FilteredCovered++
						continue
					}
					if prev, exists := candidates[host]; exists {
						if !fromWildcard {
							prev.FromWildcard = false
						}
						if certSANCount < prev.CertSANCount || (certSANCount == prev.CertSANCount && seed < prev.Parent) {
							prev.CertSANCount = certSANCount
							prev.Parent = seed
						}
					} else {
						candidates[host] = &sanPreCandidate{
							Domain:       host,
							Parent:       seed,
							CertSANCount: certSANCount,
							FromWildcard: fromWildcard,
						}
					}
				}
				mu.Unlock()
			}
		}()
	}

	for idx, seed := range selectedSeeds {
		if tlsBudgetCtx.Err() != nil {
			mu.Lock()
			summary.TLSBudgetSkipped += len(selectedSeeds) - idx
			summary.BudgetExceeded = true
			mu.Unlock()
			break
		}
		select {
		case seedJobs <- seed:
		case <-tlsBudgetCtx.Done():
			mu.Lock()
			summary.TLSBudgetSkipped += len(selectedSeeds) - idx
			summary.BudgetExceeded = true
			mu.Unlock()
			goto doneTLSDispatch
		}
	}
doneTLSDispatch:
	close(seedJobs)
	tlsWG.Wait()

	// Sort pre-DNS candidates deterministically so tighter certs are checked first.
	queue := make([]*sanPreCandidate, 0, len(candidates))
	for _, c := range candidates {
		queue = append(queue, c)
	}
	sort.Slice(queue, func(i, j int) bool {
		if queue[i].CertSANCount != queue[j].CertSANCount {
			return queue[i].CertSANCount < queue[j].CertSANCount
		}
		if queue[i].FromWildcard != queue[j].FromWildcard {
			return !queue[i].FromWildcard
		}
		return queue[i].Domain < queue[j].Domain
	})
	summary.UniquePreDNS = len(queue)

	// Phase 2: Forward-DNS verification (A/AAAA without bogons) + optional GeoIP ratio.
	dnsWorkers := workers
	if len(queue) > 0 && dnsWorkers > len(queue) {
		dnsWorkers = len(queue)
	}
	dnsJobs := make(chan *sanPreCandidate)
	var verified []sanVerifiedCandidate
	var dnsWG sync.WaitGroup
	for i := 0; i < dnsWorkers; i++ {
		dnsWG.Add(1)
		go func() {
			defer dnsWG.Done()
			for item := range dnsJobs {
				if budgetCtx.Err() != nil {
					mu.Lock()
					summary.DNSBudgetSkipped++
					summary.BudgetExceeded = true
					mu.Unlock()
					continue
				}
				dnsCtx, cancel := context.WithTimeout(budgetCtx, opts.Timeout)
				ips, err := resolver.LookupIPs(dnsCtx, item.Domain)
				cancel()

				if err != nil && len(ips) == 0 {
					mu.Lock()
					if budgetCtx.Err() != nil {
						summary.DNSBudgetSkipped++
						summary.BudgetExceeded = true
					} else {
						summary.DNSErrors++
					}
					mu.Unlock()
					continue
				}

				// Filter bogons defensively even if a custom resolver returns them.
				seenIP := make(map[netip.Addr]bool, len(ips))
				publicIPs := make([]netip.Addr, 0, len(ips))
				for _, ip := range ips {
					u := ip.Unmap()
					if common.PublicASNIP(u) && !seenIP[u] {
						seenIP[u] = true
						publicIPs = append(publicIPs, u)
					}
				}
				if len(publicIPs) == 0 {
					mu.Lock()
					summary.DNSNoPublicIP++
					mu.Unlock()
					continue
				}

				ruCount := 0
				ruRatio := 0.0
				if geoIP != nil {
					for _, ip := range publicIPs {
						if geoIP.Contains(ip) {
							ruCount++
						}
					}
					ruRatio = float64(ruCount) / float64(len(publicIPs))
				}

				mu.Lock()
				summary.DNSResolved++
				if geoIP != nil && ruRatio == 0 {
					summary.FilteredZeroRUIP++
					mu.Unlock()
					continue
				}
				verified = append(verified, sanVerifiedCandidate{
					Domain:       item.Domain,
					Parent:       item.Parent,
					CertSANCount: item.CertSANCount,
					FromWildcard: item.FromWildcard,
					HasGeoIP:     geoIP != nil,
					RUIPRatio:    ruRatio,
					RUIPCount:    ruCount,
					TotalIPs:     len(publicIPs),
				})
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
		case dnsJobs <- item:
		case <-budgetCtx.Done():
			mu.Lock()
			summary.DNSBudgetSkipped += len(queue) - idx
			summary.BudgetExceeded = true
			mu.Unlock()
			goto doneDNSDispatch
		}
	}
doneDNSDispatch:
	close(dnsJobs)
	dnsWG.Wait()

	sort.Slice(verified, func(i, j int) bool {
		ci := isSanCrossDomain(verified[i].Domain, verified[i].Parent)
		cj := isSanCrossDomain(verified[j].Domain, verified[j].Parent)
		if ci != cj {
			return ci
		}
		if verified[i].RUIPRatio != verified[j].RUIPRatio {
			return verified[i].RUIPRatio > verified[j].RUIPRatio
		}
		if verified[i].CertSANCount != verified[j].CertSANCount {
			return verified[i].CertSANCount < verified[j].CertSANCount
		}
		return verified[i].Domain < verified[j].Domain
	})

	if opts.TopN > 0 && len(verified) > opts.TopN {
		verified = verified[:opts.TopN]
	}
	summary.FinalSelected = len(verified)
	summary.TopCandidates = verified

	if err := writeDiscoverSanJSONL(opts.OutJSONL, verified); err != nil {
		return summary, err
	}
	if opts.ReportMD != "" {
		if err := writeDiscoverSanReport(opts.ReportMD, summary); err != nil {
			return summary, err
		}
	}
	return summary, nil
}

func isSanCrossDomain(domain, parent string) bool {
	if domain == parent || strings.HasSuffix(domain, "."+parent) {
		return false
	}
	b1, err1 := publicsuffix.EffectiveTLDPlusOne(domain)
	b2, err2 := publicsuffix.EffectiveTLDPlusOne(parent)
	if err1 == nil && err2 == nil && b1 != "" && b1 == b2 {
		return false
	}
	return true
}

// --- Output Writers ---

func formatSanEvidence(c sanVerifiedCandidate) string {
	ratioStr := "n/a"
	if c.HasGeoIP {
		ratioStr = fmt.Sprintf("%.2f", c.RUIPRatio)
	}
	return fmt.Sprintf("parent=%s cert_san_count=%d ru_ip_ratio=%s from_wildcard=%t",
		c.Parent, c.CertSANCount, ratioStr, c.FromWildcard)
}

func writeDiscoverSanJSONL(path string, candidates []sanVerifiedCandidate) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".discover-san-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)

	bw := bufio.NewWriter(f)
	for _, c := range candidates {
		rec := importedCandidate{
			Domain:   c.Domain,
			Source:   "discover-san",
			AppID:    "",
			Evidence: formatSanEvidence(c),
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

func writeDiscoverSanReport(path string, summary discoverSanSummary) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintln(&b, "# TLS SAN Candidate Discovery Report")
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "Audit-only output compatible with `geosite-delta import-candidates`. No rules or DAT files were modified.")
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "## Totals")
	fmt.Fprintln(&b, "")
	seedPaths := summary.SeedsPaths
	if len(seedPaths) == 0 && summary.SeedsPath != "" {
		seedPaths = []string{summary.SeedsPath}
	}
	if len(seedPaths) > 1 {
		fmt.Fprintf(&b, "- Seed files (%d): %s\n", len(seedPaths), formatSeedPathsMarkdown(seedPaths))
	} else if len(seedPaths) == 1 {
		fmt.Fprintf(&b, "- Seed file: `%s`\n", safeMarkdown(seedPaths[0]))
	}
	fmt.Fprintf(&b, "- Unique base seeds loaded from all files: **%d** (selected: **%d**, offset: **%d**)\n",
		summary.TotalUniqueSeeds, summary.SelectedSeeds, summary.SeedOffset)
	if summary.HasGeoIP {
		fmt.Fprintf(&b, "- GeoIP RU prefixes loaded: **%d**\n", summary.GeoIPPrefixes)
	} else {
		fmt.Fprintln(&b, "- GeoIP RU prefixes loaded: **0** (not provided)")
	}
	fmt.Fprintf(&b, "- TLS handshakes attempted: **%d** (succeeded: **%d**, errors: **%d**)\n",
		summary.TLSAttempted, summary.TLSSucceeded, summary.TLSErrors)
	fmt.Fprintf(&b, "- Skipped shared/CDN certificates (`skipped_shared_cert`): **%d**\n", summary.SkippedSharedCert)
	fmt.Fprintf(&b, "- Skipped trivial `www.<parent>` mirrors (`skipped_www_mirror`): **%d**\n", summary.SkippedWWWMirror)
	fmt.Fprintf(&b, "- Filtered service prefixes (`cpanel.`, `webmail.`, etc.): **%d**\n", summary.FilteredServicePrefix)
	fmt.Fprintf(&b, "- Raw SAN entries inspected: **%d**\n", summary.RawSANs)
	fmt.Fprintf(&b, "- Invalid / IP / self SAN entries: **%d**\n", summary.InvalidOrSelfSANs)
	fmt.Fprintf(&b, "- Filtered by 18 compact RU-family TLDs: **%d**\n", summary.Filtered18TLD)
	fmt.Fprintf(&b, "- Filtered by project exclusions: **%d**\n", summary.FilteredExcluded)
	fmt.Fprintf(&b, "- Already covered by current geosite: **%d**\n", summary.FilteredCovered)
	fmt.Fprintf(&b, "- Unique SAN candidates queued for DNS: **%d**\n", summary.UniquePreDNS)
	fmt.Fprintf(&b, "- Forward-DNS verified (public A/AAAA): **%d** (no public IP: **%d**, errors: **%d**)\n",
		summary.DNSResolved, summary.DNSNoPublicIP, summary.DNSErrors)
	if summary.HasGeoIP {
		fmt.Fprintf(&b, "- Filtered by zero RU IP ratio (`ru_ip_ratio == 0`): **%d**\n", summary.FilteredZeroRUIP)
	}
	if summary.BudgetExceeded {
		fmt.Fprintf(&b, "- Soft time budget reached (TLS skipped: **%d**, DNS skipped: **%d**)\n",
			summary.TLSBudgetSkipped, summary.DNSBudgetSkipped)
	}
	fmt.Fprintf(&b, "- Final selected top-N candidates: **%d**\n", summary.FinalSelected)

	if len(summary.TopCandidates) > 0 {
		limit := len(summary.TopCandidates)
		if limit > 30 {
			limit = 30
		}
		fmt.Fprintln(&b, "")
		fmt.Fprintf(&b, "## Top %d candidates preview\n\n", limit)
		fmt.Fprintln(&b, "| Domain | Parent seed | Cert SAN count | RU IP ratio | From wildcard |")
		fmt.Fprintln(&b, "|---|---|---:|---:|---|")
		for _, c := range summary.TopCandidates[:limit] {
			ratioStr := "n/a"
			if c.HasGeoIP {
				ratioStr = fmt.Sprintf("%.2f (%d/%d)", c.RUIPRatio, c.RUIPCount, c.TotalIPs)
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | %d | %s | `%t` |\n",
				safeMarkdown(c.Domain), safeMarkdown(c.Parent), c.CertSANCount, ratioStr, c.FromWildcard)
		}
	}

	return os.WriteFile(path, []byte(b.String()), 0644)
}
