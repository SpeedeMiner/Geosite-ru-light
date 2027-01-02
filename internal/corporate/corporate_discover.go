package corporate

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/formats"
	"golang.org/x/net/idna"
)

type graphOperation struct {
	Op               string   `json:"op"`
	Source           string   `json:"source"`
	Target           string   `json:"target"`
	Kind             string   `json:"kind"`
	CertificateRoots int      `json:"certificate_roots"`
	IPs              []string `json:"ips"`
	ASNs             []string `json:"asns"`
}
type graphProducerInput struct {
	Seeds      [][2]string      `json:"seeds"`
	Deny       []string         `json:"denylist"`
	Operations []graphOperation `json:"operations"`
}
type discoveryNode struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Value string `json:"value"`
}
type discoveryEdge struct {
	Source string `json:"source"`
	Target string `json:"target"`
	Type   string `json:"type"`
}
type discoveryGraphData struct {
	Schema int             `json:"schema_version"`
	Mode   string          `json:"mode"`
	Max    int             `json:"max_depth"`
	Depth  map[string]*int `json:"depth"`
	Nodes  []discoveryNode `json:"nodes"`
	Edges  []discoveryEdge `json:"edges"`
}
type graphProducerOutput struct {
	Graph    discoveryGraphData `json:"graph"`
	Accepted []bool             `json:"accepted"`
}
type corporateIntakeInput struct {
	Path   string               `json:"path"`
	Seeds  string               `json:"seeds"`
	Deny   string               `json:"denylist"`
	Core   bool                 `json:"core"`
	Policy map[string][2]string `json:"policy"`
	Stamp  string               `json:"stamp"`
}

const (
	corpMaxCTQueries     = 6
	corpCTWallBudget     = 22 * time.Second
	corpMaxShodanQueries = 24
	corpShodanWallBudget = 15 * time.Second
)

var corpSignalWeights = map[string]int{
	"TLS_SAN": 5, "CT_SAN": 4, "HTML_PRECONNECT": 2,
	"HTTPS_REDIRECT": 2, "CSP": 1, "CSP_REPORT_ONLY": 0,
	"HTML_CANONICAL": 2, "ASSETLINKS": 2, "MANIFEST": 1,
	"DNS_CNAME": 1, "DNS_HTTPS": 1, "DNS_SVCB": 1,
}

func corpNormalizeDomain(raw string) string {
	name := strings.TrimLeft(common.NormalizeHostBase(raw), ".")
	if name == "" || strings.ContainsAny(name, "* /\\\t\n\r") {
		return ""
	}
	ascii, err := idna.Lookup.ToASCII(name)
	if err != nil || ascii == "" {
		return ""
	}
	if _, err := netip.ParseAddr(ascii); err == nil {
		return ""
	}
	if !validDomain(ascii) {
		return ""
	}
	return ascii
}

func corpLoadSeeds(path string) ([][2]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var result [][2]string
	for n, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" {
			return nil, fmt.Errorf("invalid seed row %d", n+1)
		}
		host := corpNormalizeDomain(parts[1])
		if host == "" || !cursorValidSeed(host) || seen[host] {
			return nil, fmt.Errorf("duplicate/invalid seed host at line %d", n+1)
		}
		seen[host] = true
		result = append(result, [2]string{strings.TrimSpace(parts[0]), host})
	}
	if len(result) == 0 || len(result) > 42 {
		return nil, fmt.Errorf("expected 1-42 curated seed hosts")
	}
	return result, nil
}

func corpLoadDenylist(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return asnDenylist(string(raw)), nil
}

type OpCounters struct {
	mu      sync.Mutex
	vals    map[string]int64
	missing map[string]bool
}

type corpOpCounters = OpCounters

func NewOpCounters() *OpCounters {
	vals := make(map[string]int64, len(telemetryAllFields))
	for _, k := range telemetryAllFields {
		vals[k] = 0
	}
	return &OpCounters{vals: vals, missing: map[string]bool{}}
}

func newCorpOpCounters() *corpOpCounters { return NewOpCounters() }

func (c *corpOpCounters) add(k string, n int64) {
	if n <= 0 {
		return
	}
	c.mu.Lock()
	c.vals[k] += n
	c.mu.Unlock()
}
func (c *OpCounters) Add(k string, n int64) { c.add(k, n) }

func (c *corpOpCounters) incomplete(keys ...string) {
	c.mu.Lock()
	for _, k := range keys {
		c.missing[k] = true
	}
	c.mu.Unlock()
}

func (c *corpOpCounters) snapshot() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]any, len(telemetryAllFields))
	for _, k := range telemetryAllFields {
		if c.missing[k] {
			out[k] = metricsNotInstrumented
		} else {
			out[k] = c.vals[k]
		}
	}
	return out
}
func (c *OpCounters) Snapshot() map[string]any { return c.snapshot() }

func corpAddCounts(c *corpOpCounters, m corporateCounts) {
	for _, k := range []string{"dns", "tcp", "tls", "http"} {
		if v := m[k]; v > 0 {
			c.add(k, int64(v))
		}
	}
}

type corpDiscoveryRow struct {
	domain, signals, seeds, evidence, ips, asns, groups, dnsChecked string
}

// A row remains observed even when its DNS lookup returned no public IPs.
// Keeping its key prevents ASN and Shodan from adding a duplicate domain.
func corporateObserved(seedIPs map[string][]string, rows []corpDiscoveryRow) map[string][]string {
	observed := make(map[string][]string, len(seedIPs)+len(rows))
	for host, ips := range seedIPs {
		observed[host] = append([]string(nil), ips...)
	}
	for _, row := range rows {
		if row.ips == "" {
			if _, ok := observed[row.domain]; !ok {
				observed[row.domain] = nil
			}
		} else {
			observed[row.domain] = append(observed[row.domain], strings.Split(row.ips, ",")...)
		}
	}
	return observed
}

func corporateDiscoverCommand(args []string) error {
	fs := flag.NewFlagSet("corporate-discover", flag.ContinueOnError)
	seedsPath := fs.String("seeds", "", "curated seed TSV")
	corePrefixesPath := fs.String("core-prefixes", "", "core prefixes file")
	asnPolicyPath := fs.String("asn-policy", "", "ASN policy TSV")
	asnDiscovery := fs.String("asn-discovery", "", "enable ASN discovery (path or 'true')")
	asnPrefixesPath := fs.String("asn-prefixes", "", "company prefixes TSV")
	asnReviewsPath := fs.String("asn-reviews", "", "external domain review TSV")
	outputPath := fs.String("output", "", "output TSV")
	statusPath := fs.String("status", "", "output status JSON")
	graphPath := fs.String("graph", "", "output graph JSON")
	statePath := fs.String("discovery-state", "", "discovery state JSON")
	noAdvanceInv := fs.Bool("no-advance-inventory", false, "do not advance inventory cursor")
	timeoutSec := fs.Float64("timeout", 4, "per-seed timeout seconds")
	maxCandidates := fs.Int("max-candidates", 200, "max candidate rows")
	maxDNS := fs.Int("max-dns", 80, "max DNS lookups")
	inventoryPath := fs.String("inventory", "", "optional inventory file")
	coveredDatPath := fs.String("covered-dat", "", "optional covered DAT")
	maxInvDNS := fs.Int("max-inventory-dns", 25, "max inventory DNS lookups")
	workers := fs.Int("workers", 4, "parallel workers")
	maxShodan := fs.Int("max-shodan", 0, "max Shodan queries")
	maxCT := fs.Int("max-ct", 0, "max CT queries")
	ctDayStr := fs.String("ct-day", time.Now().UTC().Format("2006-01-02"), "CT cycle day YYYY-MM-DD")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *seedsPath == "" || *corePrefixesPath == "" || *asnPolicyPath == "" || *outputPath == "" || *statusPath == "" {
		return fmt.Errorf("missing required corporate-discover flags")
	}
	if *timeoutSec < 1 || *timeoutSec > 10 || *maxCandidates < 1 || *maxCandidates > 500 ||
		*maxDNS < 0 || *maxDNS > 200 || *maxInvDNS < 0 || *maxInvDNS > 60 ||
		*workers < 1 || *workers > 4 || *maxCT < 0 || *maxCT > corpMaxCTQueries ||
		*maxShodan < 0 || *maxShodan > corpMaxShodanQueries {
		return fmt.Errorf("discovery budget outside allowed bounds")
	}
	useASN := *asnDiscovery != ""
	if useASN && (*asnPrefixesPath == "" || *asnReviewsPath == "" || *coveredDatPath == "" || *maxCandidates < 8 || *maxDNS < 8) {
		return fmt.Errorf("ASN discovery requires full prefixes, reviews, DAT and room for eight rows")
	}
	if *maxShodan > 0 && !useASN {
		return fmt.Errorf("Shodan requires ASN discovery")
	}
	if *maxShodan > 0 && (*maxCandidates < 16 || *maxDNS < 16) {
		return fmt.Errorf("Shodan requires room for sixteen reserved rows")
	}
	ctDay, err := time.Parse("2006-01-02", *ctDayStr)
	if err != nil {
		return fmt.Errorf("invalid --ct-day: %w", err)
	}

	inventorySet := map[string]bool{}
	if *inventoryPath != "" {
		raw, err := os.ReadFile(*inventoryPath)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if name := corpNormalizeDomain(line); name != "" {
				inventorySet[name] = true
			}
		}
	}

	policyRaw, err := os.ReadFile(*asnPolicyPath)
	if err != nil {
		return err
	}
	policy, err := parseCorporatePolicy(policyRaw)
	if err != nil {
		return err
	}
	prefixesRaw, err := os.ReadFile(*corePrefixesPath)
	if err != nil {
		return err
	}
	prefixes, err := parseCorporateCore(prefixesRaw, policy)
	if err != nil {
		return err
	}
	seeds, err := corpLoadSeeds(*seedsPath)
	if err != nil {
		return err
	}
	denylist, err := corpLoadDenylist("data/shared-infra-denylist.txt")
	if err != nil {
		return err
	}
	excludedList, err := loadMaintenanceExclusions(".")
	if err != nil {
		return err
	}
	excludedSet := map[string]bool{}
	for _, h := range excludedList {
		excludedSet[h] = true
	}
	isExcluded := func(host string) bool {
		labels := strings.Split(strings.ToLower(strings.TrimSuffix(host, ".")), ".")
		for i := range labels {
			if excludedSet[strings.Join(labels[i:], ".")] {
				return true
			}
		}
		return false
	}
	isTarget := func(host string) bool {
		return cursorValidSeed(host) && !compactDiscoveryTarget(host) && !isExcluded(host)
	}

	var coveredCats map[string]formats.Rules
	isCovered := func(string) bool { return false }
	if *coveredDatPath != "" {
		coveredCats, err = formats.FormatCategories(*coveredDatPath)
		if err != nil {
			return err
		}
		isCovered = func(host string) bool {
			return covered(coveredCats["RU"], host, false) || covered(coveredCats["BLOCK"], host, false)
		}
	}

	discoveryState := map[string]any{}
	if *statePath != "" {
		if info, err := os.Stat(*statePath); err == nil && info.Mode().IsRegular() {
			if info.Size() > 2*1024*1024 {
				return fmt.Errorf("discovery cursor exceeds size limit")
			}
			raw, err := os.ReadFile(*statePath)
			if err != nil {
				return err
			}
			parsed, err := cursorJSON(raw)
			if err != nil {
				return err
			}
			seedSet, err := cursorSeeds(*seedsPath)
			if err != nil {
				return err
			}
			if err := cursorPrune(parsed, seedSet); err != nil {
				return err
			}
			discoveryState = parsed
		}
	}
	discoveryState["schema_version"] = 1

	counters := newCorpOpCounters()
	timeout := time.Duration(*timeoutSec * float64(time.Second))
	caDir := filepath.Join("tools", "utls-probe", "certs")
	seedPairs := make([][2]string, len(seeds))
	copy(seedPairs, seeds)

	var graphOps []graphOperation
	replayGraph := func(extra ...graphOperation) (graphProducerOutput, error) {
		combined := append(append([]graphOperation(nil), graphOps...), extra...)
		out, err := produceDiscoveryGraph(graphProducerInput{
			Seeds:      seedPairs,
			Deny:       denylist,
			Operations: combined,
		})
		if err != nil {
			return graphProducerOutput{}, err
		}
		graphOps = combined
		return out, nil
	}

	// Probe seeds concurrently.
	type seedProbeOutcome struct {
		group string
		seed  string
		res   corporateSeedResult
		err   string
	}
	probeResults := make([]seedProbeOutcome, len(seeds))
	sem := make(chan struct{}, *workers)
	var wg sync.WaitGroup
	for i, item := range seeds {
		wg.Add(1)
		go func(idx int, group, seed string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if !cursorValidSeed(seed) {
				probeResults[idx] = seedProbeOutcome{group: group, seed: seed, err: "invalid or excluded seed"}
				return
			}
			counts := newCorporateCounts()
			ctx, cancel := context.WithTimeout(context.Background(), timeout+2*time.Second)
			defer cancel()
			fetch := func(c context.Context, raw string, doc bool, etag string) (corporateHop, error) {
				return corporateFetchHTTPS(c, raw, doc, etag, caDir, net.DefaultResolver.LookupNetIP, counts)
			}
			res, err := corporateProbeSeed(ctx, seed, denylist, excludedList, fetch)
			corpAddCounts(counters, counts)
			if err != nil {
				msg := err.Error()
				if len(msg) > 130 {
					msg = msg[:130]
				}
				probeResults[idx] = seedProbeOutcome{group: group, seed: seed, err: "OSError: " + msg}
				return
			}
			probeResults[idx] = seedProbeOutcome{group: group, seed: seed, res: res}
		}(i, item[0], item[1])
	}
	wg.Wait()

	validSeedNames := make([]string, 0, len(seeds))
	for _, s := range seeds {
		if cursorValidSeed(s[1]) {
			validSeedNames = append(validSeedNames, s[1])
		}
	}
	eligibleCTSet := map[string]bool{}
	for _, s := range ctDailySeeds(validSeedNames, ctDay) {
		eligibleCTSet[s] = true
	}

	docCache, ok := discoveryState["documents"].(map[string]any)
	if !ok || docCache == nil {
		docCache = map[string]any{}
		discoveryState["documents"] = docCache
	}
	var chosenMeta []string
	for _, r := range probeResults {
		if r.err == "" && !asnDenied(r.seed, denylist) && eligibleCTSet[r.seed] {
			chosenMeta = append(chosenMeta, r.seed)
			if len(chosenMeta) >= corpMaxCTQueries {
				break
			}
		}
	}
	type metaOutcome struct {
		items    [][3]string
		warnings []string
		updates  map[string]any
	}
	metaResults := map[string]metaOutcome{}
	var metaMu sync.Mutex
	for _, seed := range chosenMeta {
		wg.Add(1)
		go func(s string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(context.Background(), timeout+4*time.Second)
			defer cancel()
			deps := corporateDependencies(ctx, s, corporateDig)
			counters.add("dns", 3)
			var items [][3]string
			for _, pair := range deps.Items {
				items = append(items, [3]string{pair[0], pair[1], fmt.Sprintf("%s TargetName of %s", pair[1], s)})
			}
			localCache := map[string]any{}
			metaMu.Lock()
			for _, k := range []string{s + "/.well-known/assetlinks.json", s + "/manifest.json"} {
				if v, ok := docCache[k]; ok {
					localCache[k] = v
				}
			}
			metaMu.Unlock()
			counts := newCorporateCounts()
			fetch := func(c context.Context, raw string, doc bool, etag string) (corporateHop, error) {
				return corporateFetchHTTPS(c, raw, doc, etag, caDir, net.DefaultResolver.LookupNetIP, counts)
			}
			docs := corporateDocuments(ctx, s, timeout, localCache, fetch)
			corpAddCounts(counters, counts)
			for _, it := range docs.Items {
				if len(it) == 3 {
					items = append(items, [3]string{it[0], it[1], it[2]})
				}
			}
			warnings := append([]string(nil), deps.Warnings...)
			warnings = append(warnings, docs.Warnings...)
			metaMu.Lock()
			metaResults[s] = metaOutcome{items: items, warnings: warnings, updates: docs.Updates}
			metaMu.Unlock()
		}(seed)
	}
	wg.Wait()

	var errorsList []map[string]string
	metaKeys := make([]string, 0, len(metaResults))
	for k := range metaResults {
		metaKeys = append(metaKeys, k)
	}
	sort.Strings(metaKeys)
	for _, s := range metaKeys {
		m := metaResults[s]
		for k, v := range m.updates {
			if v == nil {
				delete(docCache, k)
			} else {
				docCache[k] = v
			}
		}
		for _, w := range m.warnings {
			errorsList = append(errorsList, map[string]string{"seed": s, "error": w})
		}
	}

	skippedCompact := map[string]bool{}
	skippedCovered := map[string]bool{}
	skippedPolicy := map[string]bool{}
	eligibleNames := map[string]bool{}
	candidateObservations := 0
	eligibleTarget := func(name string) bool {
		candidateObservations++
		if compactDiscoveryTarget(name) {
			skippedCompact[name] = true
			return false
		}
		if isExcluded(name) {
			skippedPolicy[name] = true
			return false
		}
		if !isTarget(name) {
			return false
		}
		if isCovered(name) {
			skippedCovered[name] = true
			return false
		}
		eligibleNames[name] = true
		return true
	}

	type liveObs struct {
		origin, name, kind, detail, seed, group string
		eligible                                bool
	}
	var liveObservations []liveObs
	seedIPs := map[string][]string{}
	ctGroups := map[string]string{}
	successes := 0
	for _, r := range probeResults {
		if r.err != "" {
			errorsList = append(errorsList, map[string]string{"seed": r.seed, "error": r.err})
			continue
		}
		successes++
		if ip := r.res.Headers["x-geosite-seed-ip"]; ip != "" {
			seedIPs[r.seed] = []string{ip}
		}
		if warn := r.res.Headers["x-geosite-probe-warning"]; warn != "" {
			errorsList = append(errorsList, map[string]string{"seed": r.seed, "error": "HTTPS: " + warn})
		}
		if eligibleCTSet[r.seed] && !asnDenied(r.seed, denylist) {
			ctGroups[r.seed] = r.group
		}
		prevHost := r.seed
		for _, name := range strings.Split(r.res.Headers["x-geosite-verified-redirect"], ",") {
			if name != "" && name != prevHost {
				elig := eligibleTarget(name)
				liveObservations = append(liveObservations, liveObs{
					origin: prevHost, name: name, kind: "HTTPS_REDIRECT", eligible: elig,
					detail: "verified HTTPS redirect from " + prevHost, seed: r.seed, group: r.group,
				})
				prevHost = name
			}
		}
		obs := corporateExtract(r.seed, prevHost, r.res.SAN, r.res.Headers, r.res.Body)
		seedEv := append([][3]string(nil), obs.Seed...)
		if m, ok := metaResults[r.seed]; ok {
			seedEv = append(seedEv, m.items...)
		}
		for _, item := range seedEv {
			elig := eligibleTarget(item[0])
			liveObservations = append(liveObservations, liveObs{
				origin: r.seed, name: item[0], kind: item[1], eligible: elig,
				detail: item[2], seed: r.seed, group: r.group,
			})
		}
		for _, item := range obs.Page {
			elig := eligibleTarget(item[0])
			liveObservations = append(liveObservations, liveObs{
				origin: prevHost, name: item[0], kind: item[1], eligible: elig,
				detail: item[2], seed: r.seed, group: r.group,
			})
		}
	}

	type candData struct {
		signals  map[string]bool
		seeds    map[string]bool
		evidence map[string]bool
	}
	discovered := map[string]*candData{}
	applyObs := func(list []liveObs) error {
		if len(list) == 0 {
			return nil
		}
		offset := len(graphOps)
		ops := make([]graphOperation, 0, len(list))
		for _, o := range list {
			ops = append(ops, graphOperation{Op: "observe", Source: o.origin, Target: o.name, Kind: o.kind})
		}
		out, err := replayGraph(ops...)
		if err != nil {
			return err
		}
		accepted := out.Accepted[offset:]
		for i, o := range list {
			if !accepted[i] || !o.eligible {
				continue
			}
			cell := discovered[o.name]
			if cell == nil {
				cell = &candData{signals: map[string]bool{}, seeds: map[string]bool{}, evidence: map[string]bool{}}
				discovered[o.name] = cell
			}
			cell.signals[o.kind] = true
			cell.seeds[o.seed+" ("+o.group+")"] = true
			cell.evidence[o.detail] = true
		}
		return nil
	}
	if err := applyObs(liveObservations); err != nil {
		return err
	}

	reserve := 0
	if useASN {
		reserve += 8
	}
	if *maxShodan > 0 {
		reserve += 8
	}
	effMaxCand := *maxCandidates - reserve
	effMaxDNS := *maxDNS - reserve
	invMin := *maxInvDNS
	if effMaxDNS < invMin {
		invMin = effMaxDNS
	}
	if effMaxCand < invMin {
		invMin = effMaxCand
	}
	ctCap := effMaxCand - invMin
	ctLimit := *maxCT
	if ctLimit > corpMaxCTQueries {
		ctLimit = corpMaxCTQueries
	}
	if ctLimit > ctCap {
		ctLimit = ctCap
	}
	denom := ctLimit
	if denom < 1 {
		denom = 1
	}
	ctPageQuota := ctCap / denom
	if ctPageQuota < 1 {
		ctPageQuota = 1
	}
	if ctPageQuota > 100 {
		ctPageQuota = 100
	}

	ctCursors, ok := discoveryState["ct_cursors"].(map[string]any)
	if !ok || ctCursors == nil {
		ctCursors = map[string]any{}
		discoveryState["ct_cursors"] = ctCursors
	}
	if ctLimit > 0 && len(ctGroups) > 0 {
		// Python weekday(): Monday=0..Sunday=6.
		pyWeekday := (int(ctDay.Weekday()) + 6) % 7
		shardKey := strconv.Itoa(pyWeekday)
		ctSched, ok := discoveryState["ct_schedule"].(map[string]any)
		if !ok || ctSched == nil {
			ctSched = map[string]any{}
			discoveryState["ct_schedule"] = ctSched
		}
		prevCursor, _ := ctSched[shardKey].(string)
		ctSeedList := make([]string, 0, len(ctGroups))
		for s := range ctGroups {
			ctSeedList = append(ctSeedList, s)
		}
		sort.Strings(ctSeedList)
		ctCurMap := make(map[string]map[string]any, len(ctCursors))
		for k, v := range ctCursors {
			if m, ok := v.(map[string]any); ok {
				ctCurMap[k] = m
			}
		}
		client := ctClient()
		ctRes, err := runCTSchedule(ctScheduleInput{
			Seeds:         ctSeedList,
			Cursor:        prevCursor,
			Cursors:       ctCurMap,
			Incremental:   true,
			Limit:         ctLimit,
			PageQuota:     ctPageQuota,
			BudgetSeconds: corpCTWallBudget.Seconds(),
		}, corpCTWallBudget, time.Now, func(seed string) ([]any, error) {
			return ctQuery(client, seed)
		})
		if err != nil {
			counters.incomplete("ct")
			errorsList = append(errorsList, map[string]string{"seed": "daily-shard", "error": "CT: " + err.Error()})
		} else {
			counters.add("ct", int64(len(ctRes.Attempted)))
			if len(ctRes.Attempted) > 0 {
				ctSched[shardKey] = ctRes.Cursor
			}
			for k, v := range ctRes.Cursors {
				ctCursors[k] = v
			}
			for _, w := range ctRes.Warnings {
				errorsList = append(errorsList, map[string]string{"seed": w.Seed, "error": w.Error})
			}
			var ctObs []liveObs
			for _, page := range ctRes.Pages {
				for _, name := range page.Names {
					elig := eligibleTarget(name)
					ctObs = append(ctObs, liveObs{
						origin: page.Seed, name: name, kind: "CT_SAN", eligible: elig,
						detail: "CT co-SAN with exact verified seed " + page.Seed,
						seed:   page.Seed, group: ctGroups[page.Seed],
					})
				}
			}
			if err := applyObs(ctObs); err != nil {
				return err
			}
		}
	}

	var eligibleInv []string
	for name := range inventorySet {
		if eligibleTarget(name) && !asnDenied(name, denylist) {
			eligibleInv = append(eligibleInv, name)
		}
	}
	sort.Strings(eligibleInv)
	reservedInv := invMin
	if len(eligibleInv) < reservedInv {
		reservedInv = len(eligibleInv)
	}
	prevInvCursor, _ := discoveryState["inventory_cursor"].(string)
	selectedInv, nextInvCursor := rotateDiscoveryInventory(eligibleInv, reservedInv, prevInvCursor)
	selectedSet := map[string]bool{}
	for _, s := range selectedInv {
		selectedSet[s] = true
	}

	type orderedEntry struct {
		name string
		data *candData
	}
	var ordered []orderedEntry
	for name, data := range discovered {
		if !selectedSet[name] {
			ordered = append(ordered, orderedEntry{name: name, data: data})
		}
	}
	maxWeight := func(sigs map[string]bool) int {
		best := -1
		for s := range sigs {
			if w := corpSignalWeights[s]; w > best {
				best = w
			}
		}
		return best
	}
	sort.Slice(ordered, func(i, j int) bool {
		ci, cj := ordered[i].data.signals["CT_SAN"], ordered[j].data.signals["CT_SAN"]
		if ci != cj {
			return ci
		}
		wi, wj := maxWeight(ordered[i].data.signals), maxWeight(ordered[j].data.signals)
		if wi != wj {
			return wi > wj
		}
		if len(ordered[i].data.seeds) != len(ordered[j].data.seeds) {
			return len(ordered[i].data.seeds) > len(ordered[j].data.seeds)
		}
		return ordered[i].name < ordered[j].name
	})
	if len(ordered) > effMaxCand-reservedInv {
		ordered = ordered[:effMaxCand-reservedInv]
	}
	dnsLimit := effMaxDNS - reservedInv
	if dnsLimit > len(ordered) {
		dnsLimit = len(ordered)
	}
	var lookups []string
	for i := 0; i < dnsLimit; i++ {
		lookups = append(lookups, ordered[i].name)
	}
	for _, name := range selectedInv {
		cell := &candData{signals: map[string]bool{}, seeds: map[string]bool{}, evidence: map[string]bool{}}
		if existing := discovered[name]; existing != nil {
			for k := range existing.signals {
				cell.signals[k] = true
			}
			for k := range existing.seeds {
				cell.seeds[k] = true
			}
			for k := range existing.evidence {
				cell.evidence[k] = true
			}
		}
		cell.signals["EXTERNAL_INVENTORY"] = true
		cell.evidence["Unreviewed upstream inventory (DNS only)"] = true
		ordered = append(ordered, orderedEntry{name: name, data: cell})
		lookups = append(lookups, name)
	}

	var ipsByName map[string][]string
	if len(lookups) > 0 {
		ipsByName = corporateResolveInventory(context.Background(), lookups, *workers, timeout, net.DefaultResolver.LookupNetIP)
		counters.add("dns", int64(len(lookups)))
	} else {
		ipsByName = map[string][]string{}
	}
	if !*noAdvanceInv {
		discoveryState["inventory_cursor"] = nextInvCursor
	}

	coreByName, err := matchCorporateCore(policy, prefixes, ipsByName)
	if err != nil {
		return err
	}
	type tsvRow = corpDiscoveryRow
	var rows []tsvRow
	for _, e := range ordered {
		ips, checked := ipsByName[e.name]
		match := coreByName[e.name]
		if selectedSet[e.name] {
			graphOps = append(graphOps, graphOperation{Op: "inventory", Target: e.name})
		}
		graphOps = append(graphOps, graphOperation{Op: "infrastructure", Target: e.name, IPs: ips, ASNs: match.ASNs})
		sigs := sortedMapKeys(e.data.signals)
		sds := sortedMapKeys(e.data.seeds)
		evs := sortedMapKeys(e.data.evidence)
		chk := "no"
		if checked {
			chk = "yes"
		}
		rows = append(rows, tsvRow{
			domain:     e.name,
			signals:    strings.Join(sigs, ","),
			seeds:      strings.Join(sds, "; "),
			evidence:   strings.Join(evs, "; "),
			ips:        strings.Join(ips, ","),
			asns:       strings.Join(match.ASNs, ","),
			groups:     strings.Join(match.Groups, ","),
			dnsChecked: chk,
		})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].domain < rows[j].domain })

	var asnEvidence map[string]any
	var shodanEvidence map[string]any
	if useASN {
		classify, err := loadOfficialClassifier(*coveredDatPath, *asnReviewsPath, ".")
		if err != nil {
			return err
		}
		asnPol, asnPref, err := readASNInventory(*asnPolicyPath, *asnPrefixesPath)
		if err != nil {
			return err
		}
		reviewsMap, err := loadReviewDecisions(*asnReviewsPath)
		if err != nil {
			return err
		}
		asnEligible := func(host string) bool {
			if !validDomain(host) || compactDiscoveryTarget(host) || excludedDiscoveryPolicy(host) || asnDenied(host, denylist) {
				return false
			}
			if covered(coveredCats["RU"], host, false) || covered(coveredCats["BLOCK"], host, false) {
				return false
			}
			if r, ok := reviewsMap[host]; ok && (r == "hold" || r == "reject") {
				return false
			}
			return true
		}
		observed := corporateObserved(seedIPs, rows)
		asnCursor, _ := discoveryState["asn_cursor"].(string)
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
		asnRes := discoverASNs(ctx, asnInput{Observed: observed, Cursor: asnCursor, Day: ctDay.Format("2006-01-02")}, asnPol, asnPref, &net.Resolver{PreferGo: true, StrictErrors: true}, asnEligible)
		cancel()
		counters.add("dns", int64(asnRes.DNS))
		admitted := 0
		for _, item := range asnRes.Candidates {
			h := item.Domain
			if _, exists := observed[h]; exists || !isTarget(h) || asnDenied(h, denylist) || classify(h) != "" {
				continue
			}
			graphOps = append(graphOps, graphOperation{Op: "inventory", Target: h})
			graphOps = append(graphOps, graphOperation{Op: "infrastructure", Target: h, IPs: []string{item.IP}, ASNs: []string{item.ASN}})
			rows = append(rows, tsvRow{
				domain:     h,
				signals:    "ASN_PTR_FORWARD,ru_asn_ip",
				evidence:   fmt.Sprintf("geoip_ru_server: PTR + matching forward DNS: %s (%s, %s)", item.IP, item.ASN, item.Prefix),
				ips:        item.IP,
				asns:       item.ASN,
				groups:     item.Group,
				dnsChecked: "yes",
			})
			observed[h] = []string{item.IP}
			admitted++
		}
		discoveryState["asn_cursor"] = asnRes.Cursor
		asnEvidence = map[string]any{
			"observed_before_sampling": asnRes.Observed,
			"unobserved":               asnRes.Unobserved,
			"selected_asns":            asnRes.Sampled,
			"no_ptr_ips":               asnRes.NoPTRIPs,
			"cursor":                   asnRes.Cursor,
			"dns":                      asnRes.DNS,
			"errors":                   asnRes.Errors,
			"admitted":                 admitted,
		}

		if *maxShodan > 0 {
			shodanCursor, _ := discoveryState["shodan_cursor"].(string)
			sClient := shodanClient()
			breaker := &shodanRunBreaker{}
			sRes, sErr := runShodanDiscovery(context.Background(), shodanScheduleInput{
				Observed:      observed,
				FallbackIPs:   asnRes.NoPTRIPs,
				Cursor:        shodanCursor,
				Limit:         *maxShodan,
				BudgetSeconds: corpShodanWallBudget.Seconds(),
			}, asnPol, asnPref, corpShodanWallBudget, time.Now, func(ip string) ([]string, error) {
				return fetchShodanInternetDB(context.Background(), sClient, breaker, ip)
			}, &net.Resolver{PreferGo: true, StrictErrors: true}, asnEligible)
			if sErr != nil {
				counters.incomplete("shodan")
				sRes = shodanScheduleResult{
					Errors:   1,
					Warnings: []shodanWarning{{Seed: "shodan-internetdb", Error: "Shodan: " + sErr.Error()}},
				}
			}
			counters.add("shodan", int64(len(sRes.Attempted)))
			counters.add("dns", int64(sRes.DNS))
			sAdmitted := 0
			for _, item := range sRes.Candidates {
				h := item.Domain
				if _, exists := observed[h]; exists || !isTarget(h) || asnDenied(h, denylist) || classify(h) != "" {
					continue
				}
				graphOps = append(graphOps, graphOperation{Op: "inventory", Target: h})
				graphOps = append(graphOps, graphOperation{Op: "infrastructure", Target: h, IPs: []string{item.IP}, ASNs: []string{item.ASN}})
				rows = append(rows, tsvRow{
					domain:     h,
					signals:    "SHODAN_IP_FORWARD,ru_asn_ip",
					evidence:   fmt.Sprintf("geoip_ru_server: Shodan InternetDB + matching forward DNS: %s (%s, %s)", item.IP, item.ASN, item.Prefix),
					ips:        item.IP,
					asns:       item.ASN,
					groups:     item.Group,
					dnsChecked: "yes",
				})
				observed[h] = []string{item.IP}
				sAdmitted++
			}
			if len(sRes.Attempted) > 0 {
				discoveryState["shodan_cursor"] = sRes.Cursor
			}
			for _, w := range sRes.Warnings {
				errorsList = append(errorsList, map[string]string{"seed": w.Seed, "error": w.Error})
			}
			shodanEvidence = map[string]any{
				"attempted": sRes.Attempted,
				"cursor":    sRes.Cursor,
				"dns":       sRes.DNS,
				"errors":    sRes.Errors,
				"warnings":  sRes.Warnings,
				"admitted":  sAdmitted,
			}
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].domain < rows[j].domain })
	}

	finalGraph, err := replayGraph()
	if err != nil {
		return err
	}

	// Write TSV output.
	if err := os.MkdirAll(filepath.Dir(*outputPath), 0755); err != nil {
		return err
	}
	f, err := os.Create(*outputPath)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	w.Comma = '\t'
	_ = w.Write([]string{"domain", "signals", "seeds", "evidence", "public_dns_ips", "matched_core_asns", "matched_core_groups", "dns_checked"})
	for _, r := range rows {
		_ = w.Write([]string{r.domain, r.signals, r.seeds, r.evidence, r.ips, r.asns, r.groups, r.dnsChecked})
	}
	w.Flush()
	if err := w.Error(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	collState := "no_seed_data"
	if successes > 0 {
		if successes == len(seeds) && len(errorsList) == 0 {
			collState = "complete"
		} else {
			collState = "partial"
		}
	}
	var httpsWarns, shodanWarns, ctWarns []map[string]string
	for _, e := range errorsList {
		if strings.HasPrefix(e["error"], "HTTPS: ") {
			httpsWarns = append(httpsWarns, e)
		}
		if strings.HasPrefix(e["error"], "Shodan: ") {
			shodanWarns = append(shodanWarns, e)
		}
		if strings.HasPrefix(e["error"], "CT: ") {
			ctWarns = append(ctWarns, e)
		}
	}
	if httpsWarns == nil {
		httpsWarns = []map[string]string{}
	}
	if shodanWarns == nil {
		shodanWarns = []map[string]string{}
	}
	if ctWarns == nil {
		ctWarns = []map[string]string{}
	}
	if errorsList == nil {
		errorsList = []map[string]string{}
	}
	sharedCount, coreCount := 0, 0
	for _, v := range policy {
		if v[0] == "SHARED_INFRA" {
			sharedCount++
		}
		if v[0] == "CORE_CORPORATE" {
			coreCount++
		}
	}
	seedGroups := map[string]bool{}
	for _, s := range seeds {
		seedGroups[s[0]] = true
	}
	invDNSChecked, dnsCheckedCount := 0, 0
	for _, r := range rows {
		if r.dnsChecked == "yes" {
			dnsCheckedCount++
		}
		for _, sig := range strings.Split(r.signals, ",") {
			if sig == "EXTERNAL_INVENTORY" {
				invDNSChecked++
				break
			}
		}
	}
	corePrefixSHA, _ := common.SHA256File(*corePrefixesPath)
	asnPolicySHA, _ := common.SHA256File(*asnPolicyPath)
	seedSHA, _ := common.SHA256File(*seedsPath)
	envOrNil := func(k string) any {
		if v, ok := os.LookupEnv(k); ok {
			return v
		}
		return nil
	}
	statusDoc := map[string]any{
		"mode":                       "AUDIT_ONLY_NEVER_IMPORT",
		"collection_state":           collState,
		"seeds_configured":           len(seeds),
		"seeds_successful":           successes,
		"seed_https_warnings":        httpsWarns,
		"compact_roots_skipped":      len(skippedCompact),
		"covered_dns_skipped":        len(skippedCovered),
		"reviewed_policy_skipped":    len(skippedPolicy),
		"candidate_observations":     candidateObservations,
		"unique_eligible_candidates": len(eligibleNames),
		"source_run":                 envOrNil("GITHUB_RUN_ID"),
		"source_sha":                 envOrNil("GITHUB_SHA"),
		"source_attempt":             envOrNil("GITHUB_RUN_ATTEMPT"),
		"operation_counts":           counters.snapshot(),
		"observed_domain_count":      len(discovered),
		"rows":                       len(rows),
		"policy_asns":                len(policy),
		"shared_infra_asns":          sharedCount,
		"core_asns":                  coreCount,
		"core_prefix_count":          len(prefixes),
		"core_prefix_sha256":         corePrefixSHA,
		"asn_policy_sha256":          asnPolicySHA,
		"seed_sha256":                seedSHA,
		"seed_groups":                len(seedGroups),
		"inventory_prefiltered":      len(inventorySet),
		"inventory_cursor_advanced":  !*noAdvanceInv,
		"discovery_graph":            map[string]any{"nodes": len(finalGraph.Graph.Nodes), "edges": len(finalGraph.Graph.Edges)},
		"inventory_dns_checked":      invDNSChecked,
		"dns_checked":                dnsCheckedCount,
		"errors":                     errorsList,
		"shodan_warnings":            shodanWarns,
		"shodan_query_limit":         *maxShodan,
		"shodan_wall_budget_seconds": int(corpShodanWallBudget.Seconds()),
		"ct_warnings":                ctWarns,
		"ct_cycle_key":               ctDay.Format("2006-01-02"),
		"ct_query_limit":             *maxCT,
		"ct_wall_budget_seconds":     int(corpCTWallBudget.Seconds()),
		"limits": map[string]any{
			"max_candidates":    *maxCandidates,
			"max_dns":           *maxDNS,
			"max_inventory_dns": *maxInvDNS,
			"workers":           *workers,
		},
	}
	if asnEvidence != nil {
		statusDoc["asn_discovery"] = asnEvidence
	}
	if shodanEvidence != nil {
		statusDoc["shodan_discovery"] = shodanEvidence
	}
	statusBytes, err := json.MarshalIndent(statusDoc, "", "  ")
	if err != nil {
		return err
	}
	statusBytes = append(statusBytes, '\n')
	if err := os.WriteFile(*statusPath, statusBytes, 0644); err != nil {
		return err
	}
	if *graphPath != "" {
		gb, err := common.CanonicalJSON(finalGraph.Graph)
		if err != nil {
			return err
		}
		if err := atomicWriteFile(*graphPath, append(gb, '\n')); err != nil {
			return err
		}
	}
	if *statePath != "" {
		if err := cursorWrite(*statePath, discoveryState); err != nil {
			return err
		}
	}
	fmt.Printf("CORPORATE_DISCOVERY seeds=%d/%d found=%d rows=%d dns_checked=%d core_prefixes=%d mode=audit-only\n",
		successes, len(seeds), len(discovered), len(rows), dnsCheckedCount, len(prefixes))
	return nil
}

func SortedMapKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
func sortedMapKeys(m map[string]bool) []string { return SortedMapKeys(m) }

func LoadSeeds(path string) ([][2]string, error) { return corpLoadSeeds(path) }

func corporateAuditReportCommand(args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("usage: geosite-delta corporate-audit-report")
	}
	statusRaw, err := os.ReadFile("geosite_RU_discovery_status.json")
	if err != nil {
		return err
	}
	val, err := scheduleDecodeJSON(statusRaw)
	if err != nil {
		return err
	}
	status, ok := val.(map[string]any)
	if !ok {
		return fmt.Errorf("invalid discovery status JSON")
	}
	stateStr, _ := status["collection_state"].(string)
	if asn, ok := status["asn_discovery"].(map[string]any); ok {
		obsLen, unobsLen, selLen := 0, 0, 0
		if s, ok := asn["observed_before_sampling"].([]any); ok {
			obsLen = len(s)
		}
		if s, ok := asn["unobserved"].([]any); ok {
			unobsLen = len(s)
		}
		if s, ok := asn["selected_asns"].([]any); ok {
			selLen = len(s)
		}
		b, _ := json.Marshal(map[string]any{
			"admitted":                        asn["admitted"],
			"dns":                             asn["dns"],
			"errors":                          asn["errors"],
			"observed_asns_before_sampling":   obsLen,
			"selected_asns":                   selLen,
			"unobserved_asns_before_sampling": unobsLen,
		})
		fmt.Println("ASN_DISCOVERY " + string(b))
	}
	receiptRaw, err := os.ReadFile("geosite_RU_geoip_upstream.json")
	if err != nil {
		return fmt.Errorf("missing corporate CORE proof")
	}
	policyRaw, err := os.ReadFile("policy.tsv")
	if err != nil {
		return err
	}
	prefixRaw, err := os.ReadFile("core.txt")
	if err != nil {
		return err
	}
	inv, err := verifyCorporateCoreReceipt(receiptRaw, policyRaw, prefixRaw)
	if err != nil {
		return err
	}
	policyMap := make(map[string][2]string, len(inv.Policy))
	for asn, pair := range inv.Policy {
		policyMap[strconv.FormatUint(uint64(asn), 10)] = pair
	}
	intakeRaw, err := json.Marshal(corporateIntakeInput{
		Path:   "geosite_RU_discovery_review_queue.tsv",
		Seeds:  "data/corporate_discovery_seeds.tsv",
		Deny:   "data/shared-infra-denylist.txt",
		Core:   true,
		Policy: policyMap,
		Stamp:  time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return err
	}
	queue, err := corporateIntake(intakeRaw)
	if err != nil {
		return err
	}
	var coreAdmitted, weakSeed, extInv int
	for _, meta := range queue {
		reasons, _ := meta["reasons"].([]string)
		if len(reasons) > 0 {
			coreAdmitted++
			continue
		}
		kind, _ := meta["diagnostic_kind"].(string)
		if kind == "seed_dependency" {
			weakSeed++
		} else if kind == "external_inventory" {
			extInv++
		}
	}
	admJSON, _ := json.Marshal(map[string]any{
		"admitted":             len(queue),
		"core_admitted":        coreAdmitted,
		"external_inventory":   extInv,
		"weak_seed_diagnostic": weakSeed,
	})
	fmt.Println("CORPORATE_RESEARCH_ADMISSION " + string(admJSON))
	colJSON, _ := json.Marshal(map[string]any{
		"compact_roots_skipped":   status["compact_roots_skipped"],
		"covered_dns_skipped":     status["covered_dns_skipped"],
		"errors":                  status["errors"],
		"reviewed_policy_skipped": status["reviewed_policy_skipped"],
		"state":                   stateStr,
	})
	fmt.Println("CORPORATE_COLLECTION_STATUS " + string(colJSON))

	reportPath := "geosite_RU_discovered_candidates.md"
	rawReport, err := os.ReadFile(reportPath)
	if err != nil {
		return err
	}
	title, rest, _ := strings.Cut(string(rawReport), "\n")
	rest = fmt.Sprintf("**Excluded before candidate ranking/DNS: %v unique compact-root names; %v unique names already in RU/BLOCK; %v reviewed exclusions.**\n\n%s",
		status["compact_roots_skipped"], status["covered_dns_skipped"], status["reviewed_policy_skipped"], rest)
	if warnings, ok := status["ct_warnings"].([]any); ok && len(warnings) > 0 {
		rest = fmt.Sprintf("**CT unavailable for %d seed queries; verified SAN/seed and other observations retained.**\n\n%s", len(warnings), rest)
		for _, w := range warnings {
			if wm, ok := w.(map[string]any); ok {
				fmt.Printf("::warning::%v: %v\n", wm["seed"], wm["error"])
			}
		}
	}
	if stateStr != "complete" {
		rest = fmt.Sprintf("**Collection incomplete. %v/%v curated HTTPS seeds returned verified metadata. An empty queue is not evidence of complete coverage.**\n\n%s",
			status["seeds_successful"], status["seeds_configured"], rest)
	}
	return os.WriteFile(reportPath, []byte(title+"\n\n"+rest), 0644)
}
