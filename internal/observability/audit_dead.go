package observability

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	retirementdata "github.com/SpeedeMiner/Geosite-ru-light/data"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
)

const deadDomainStateSchemaVersion = 1

type auditDeadOptions struct {
	Input            string
	State            string
	RetireThreshold  int
	Concurrency      int
	Timeout          time.Duration
	BudgetSeconds    int
	ReportMD         string
	ApplyRetire      bool
	Assertions       string
	MaxRetire        int
	ApprovedManifest string
	RetiredRegistry  string
}

type deadDomainStrike struct {
	Strikes   int    `json:"strikes"`
	FirstSeen string `json:"first_seen"`
	LastSeen  string `json:"last_seen"`
}

type deadDomainState struct {
	SchemaVersion int                         `json:"schema_version"`
	Domains       map[string]deadDomainStrike `json:"domains"`
}

type deadDomainCandidate struct {
	Domain    string
	Strikes   int
	FirstSeen string
	LastSeen  string
}

type auditDeadSummary struct {
	TotalInputDomains int
	Checked           int
	Alive             int
	TransientErrors   int
	ConfirmedNXDOMAIN int
	NewStrikes        int
	Incremented       int
	ClearedStrikes    int
	BudgetSkipped     int
	TrackedStrikes    int
	RetireCandidates  int
	Retired           int
	RetireProtected   int
	RetireSkippedCap  int
}

type auditDeadReport struct {
	Input            string
	StatePath        string
	RetireThreshold  int
	RunDate          string
	Summary          auditDeadSummary
	RetireCandidates []deadDomainCandidate
	TrackedBelow     []deadDomainCandidate
	State            deadDomainState
	ApplyRetire      bool
	RetiredDomains   []string
	ProtectedDomains []string
}

type deadDomainCheckStatus int

const (
	deadCheckAlive deadDomainCheckStatus = iota
	deadCheckNXDOMAIN
	deadCheckTransient
	deadCheckBudgetSkipped
)

// deadDomainDNSResolver abstracts DNS lookups for unit testing.
type deadDomainDNSResolver interface {
	LookupIP(ctx context.Context, host string) ([]netip.Addr, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
}

type netDeadDomainDNSResolver struct {
	resolver *net.Resolver
}

func newNetDeadDomainDNSResolver() *netDeadDomainDNSResolver {
	return &netDeadDomainDNSResolver{
		resolver: &net.Resolver{
			PreferGo:     true,
			StrictErrors: true,
		},
	}
}

func (r *netDeadDomainDNSResolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return r.resolver.LookupNetIP(ctx, "ip", ensureFQDN(host))
}

func (r *netDeadDomainDNSResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	return r.resolver.LookupCNAME(ctx, ensureFQDN(host))
}

func (r *netDeadDomainDNSResolver) LookupNS(ctx context.Context, name string) ([]*net.NS, error) {
	return r.resolver.LookupNS(ctx, ensureFQDN(name))
}

func ensureFQDN(host string) string {
	host = strings.TrimSpace(host)
	if host == "" || strings.HasSuffix(host, ".") {
		return host
	}
	return host + "."
}

func AuditDeadCommand(args []string) error {
	fs := flag.NewFlagSet("audit-dead", flag.ContinueOnError)
	opts := auditDeadOptions{}
	fs.StringVar(&opts.Input, "input", filepath.Join("local", "ru.txt"), "input rule file to audit (read-only)")
	fs.StringVar(&opts.State, "state", filepath.Join("data", "dead-domain-strikes.json"), "path to JSON strike state file")
	fs.IntVar(&opts.RetireThreshold, "retire-threshold", 3, "consecutive NXDOMAIN runs required to flag as retirement candidate")
	fs.IntVar(&opts.Concurrency, "concurrency", 64, "number of concurrent DNS workers")
	fs.DurationVar(&opts.Timeout, "timeout", 4*time.Second, "per-domain DNS lookup timeout")
	fs.IntVar(&opts.BudgetSeconds, "budget-seconds", 240, "soft time budget in seconds for DNS checks (0 = unlimited)")
	fs.StringVar(&opts.ReportMD, "report-md", "", "optional output path for Markdown report")
	fs.BoolVar(&opts.ApplyRetire, "apply-retire", false, "remove confirmed dead rules from input and state")
	fs.StringVar(&opts.Assertions, "assertions", filepath.Join("tests", "routing_assertions.yaml"), "routing assertions JSON path (empty disables protection)")
	fs.IntVar(&opts.MaxRetire, "max-retire", 10, "maximum domains retired in one run")
	fs.StringVar(&opts.ApprovedManifest, "approved-manifest", "", "optional approved effective RU manifest to update")
	fs.StringVar(&opts.RetiredRegistry, "retired-registry", "", "optional retirement registry to update")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
	}
	if opts.MaxRetire < 1 {
		return fmt.Errorf("--max-retire must be >= 1, got %d", opts.MaxRetire)
	}

	report, err := runAuditDead(context.Background(), opts, newNetDeadDomainDNSResolver(), time.Now().UTC())
	if err != nil {
		return err
	}

	if strings.TrimSpace(opts.State) != "" {
		if err := writeDeadDomainState(opts.State, report.State); err != nil {
			return err
		}
	}
	if strings.TrimSpace(opts.ReportMD) != "" {
		if err := writeAuditDeadMarkdown(opts.ReportMD, report); err != nil {
			return err
		}
	}

	fmt.Printf("AUDIT_DEAD input=%s total=%d checked=%d alive=%d transient=%d nxdomain=%d new_strikes=%d cleared=%d tracked=%d retire_candidates=%d budget_skipped=%d",
		report.Input,
		report.Summary.TotalInputDomains,
		report.Summary.Checked,
		report.Summary.Alive,
		report.Summary.TransientErrors,
		report.Summary.ConfirmedNXDOMAIN,
		report.Summary.NewStrikes,
		report.Summary.ClearedStrikes,
		report.Summary.TrackedStrikes,
		report.Summary.RetireCandidates,
		report.Summary.BudgetSkipped,
	)
	if opts.ApplyRetire {
		fmt.Printf(" retired=%d retire_protected=%d", report.Summary.Retired, report.Summary.RetireProtected)
	}
	fmt.Println()
	return nil
}

func validateAuditDeadOptions(opts auditDeadOptions) error {
	if strings.TrimSpace(opts.Input) == "" {
		return fmt.Errorf("--input must not be empty")
	}
	if opts.RetireThreshold < 1 {
		return fmt.Errorf("--retire-threshold must be >= 1, got %d", opts.RetireThreshold)
	}
	if opts.Concurrency < 1 || opts.Concurrency > 512 {
		return fmt.Errorf("--concurrency must be between 1 and 512, got %d", opts.Concurrency)
	}
	if opts.Timeout < 100*time.Millisecond || opts.Timeout > 60*time.Second {
		return fmt.Errorf("--timeout must be between 100ms and 60s, got %s", opts.Timeout)
	}
	if opts.BudgetSeconds < 0 {
		return fmt.Errorf("--budget-seconds must be >= 0, got %d", opts.BudgetSeconds)
	}
	if opts.MaxRetire < 1 {
		return fmt.Errorf("--max-retire must be >= 1, got %d", opts.MaxRetire)
	}
	return nil
}

func runAuditDead(ctx context.Context, opts auditDeadOptions, resolver deadDomainDNSResolver, now time.Time) (*auditDeadReport, error) {
	if opts.MaxRetire == 0 {
		opts.MaxRetire = 10
	}
	if err := validateAuditDeadOptions(opts); err != nil {
		return nil, err
	}
	if resolver == nil {
		resolver = newNetDeadDomainDNSResolver()
	}

	domains, err := parseDeadAuditInputFile(opts.Input)
	if err != nil {
		return nil, err
	}

	prevState, err := loadDeadDomainState(opts.State)
	if err != nil {
		return nil, err
	}

	// Prioritize previously struck domains first (deterministically sorted),
	// then remaining domains (sorted), so tight budgets always re-check active strikes.
	ordered := make([]string, 0, len(domains))
	var struckFirst, freshRest []string
	for _, d := range domains {
		if entry, ok := prevState.Domains[d]; ok && entry.Strikes > 0 {
			struckFirst = append(struckFirst, d)
		} else {
			freshRest = append(freshRest, d)
		}
	}
	ordered = append(ordered, struckFirst...)
	ordered = append(ordered, freshRest...)

	runCtx := ctx
	var cancelRun context.CancelFunc
	if opts.BudgetSeconds > 0 {
		runCtx, cancelRun = context.WithTimeout(ctx, time.Duration(opts.BudgetSeconds)*time.Second)
		defer cancelRun()
	}

	results := make([]deadDomainCheckStatus, len(ordered))
	workers := opts.Concurrency
	if workers > len(ordered) {
		workers = len(ordered)
	}
	if workers < 1 {
		workers = 1
	}

	jobs := make(chan int, len(ordered))
	for i := range ordered {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if runCtx.Err() != nil {
					results[idx] = deadCheckBudgetSkipped
					continue
				}
				results[idx] = checkDeadDomain(runCtx, resolver, ordered[idx], opts.Timeout)
			}
		}()
	}
	wg.Wait()

	runDate := now.UTC().Format("2006-01-02")
	nextState := deadDomainState{
		SchemaVersion: deadDomainStateSchemaVersion,
		Domains:       make(map[string]deadDomainStrike),
	}
	summary := auditDeadSummary{
		TotalInputDomains: len(ordered),
	}

	for i, domain := range ordered {
		prev, hadPrev := prevState.Domains[domain]
		if hadPrev && prev.Strikes < 1 {
			hadPrev = false
		}

		switch results[i] {
		case deadCheckBudgetSkipped:
			summary.BudgetSkipped++
			if hadPrev {
				nextState.Domains[domain] = prev
			}
		case deadCheckAlive:
			summary.Checked++
			summary.Alive++
			if hadPrev {
				summary.ClearedStrikes++
			}
			// Alive domain is omitted from nextState (strikes reset to 0).
		case deadCheckTransient:
			summary.Checked++
			summary.TransientErrors++
			// Transient error: never add a strike, never reset existing strikes.
			if hadPrev {
				nextState.Domains[domain] = prev
			}
		case deadCheckNXDOMAIN:
			summary.Checked++
			summary.ConfirmedNXDOMAIN++
			if hadPrev {
				firstSeen := prev.FirstSeen
				if firstSeen == "" {
					firstSeen = runDate
				}
				strikes := prev.Strikes
				if prev.LastSeen != runDate {
					strikes++
					summary.Incremented++
				}
				nextState.Domains[domain] = deadDomainStrike{
					Strikes:   strikes,
					FirstSeen: firstSeen,
					LastSeen:  runDate,
				}
			} else {
				nextState.Domains[domain] = deadDomainStrike{
					Strikes:   1,
					FirstSeen: runDate,
					LastSeen:  runDate,
				}
				summary.NewStrikes++
			}
		}
	}

	var retireCandidates []deadDomainCandidate
	var trackedBelow []deadDomainCandidate
	for domain, entry := range nextState.Domains {
		if entry.Strikes < 1 {
			delete(nextState.Domains, domain)
			continue
		}
		item := deadDomainCandidate{
			Domain:    domain,
			Strikes:   entry.Strikes,
			FirstSeen: entry.FirstSeen,
			LastSeen:  entry.LastSeen,
		}
		if entry.Strikes >= opts.RetireThreshold {
			retireCandidates = append(retireCandidates, item)
		} else {
			trackedBelow = append(trackedBelow, item)
		}
	}

	sortDeadCandidates(retireCandidates)
	sortDeadCandidates(trackedBelow)

	summary.TrackedStrikes = len(nextState.Domains)
	summary.RetireCandidates = len(retireCandidates)
	var retired, protected []string
	if opts.ApplyRetire {
		assertions, err := readRoutingAssertions(opts.Assertions)
		if err != nil {
			return nil, err
		}
		ruleKinds, err := deadAuditRuleKinds(opts.Input, retireCandidates)
		if err != nil {
			return nil, err
		}
		retired, protected, err = applyDeadRetirements(opts.Input, retireCandidates, assertions.MustMatchRU, opts.MaxRetire, ruleKinds)
		if err != nil {
			return nil, err
		}
		for _, host := range retired {
			if opts.RetiredRegistry != "" {
				kind := ruleKinds[host]
				if err := addRetiredDomain(opts.RetiredRegistry, host, kind+":"+host, now.UTC().Format("2006-01-02")); err != nil {
					return nil, err
				}
			}
		}
		if opts.ApprovedManifest != "" {
			retiredSet := make(map[string]bool, len(retired))
			for _, host := range retired {
				retiredSet[host] = true
			}
			if err := updateApprovedManifest(opts.ApprovedManifest, nil, func(kind, host string) bool { return retiredSet[host] && kind == ruleKinds[host] }); err != nil {
				return nil, err
			}
		}
		for _, d := range retired {
			delete(nextState.Domains, d)
		}
		summary.Retired = len(retired)
		summary.RetireProtected = len(protected)
		summary.RetireSkippedCap = len(retireCandidates) - len(retired) - len(protected)
		summary.TrackedStrikes = len(nextState.Domains)
	}

	return &auditDeadReport{
		Input:            opts.Input,
		StatePath:        opts.State,
		RetireThreshold:  opts.RetireThreshold,
		RunDate:          runDate,
		Summary:          summary,
		RetireCandidates: retireCandidates,
		TrackedBelow:     trackedBelow,
		State:            nextState,
		ApplyRetire:      opts.ApplyRetire,
		RetiredDomains:   retired,
		ProtectedDomains: protected,
	}, nil
}

type routingAssertions struct {
	MustMatchRU    []string `json:"must_match_ru"`
	MustNotMatchRU []string `json:"must_not_match_ru"`
}

func readRoutingAssertions(path string) (routingAssertions, error) {
	if strings.TrimSpace(path) == "" {
		return routingAssertions{}, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return routingAssertions{}, fmt.Errorf("read assertions %s: %w", path, err)
	}
	var result routingAssertions
	if err := json.Unmarshal(raw, &result); err != nil {
		return routingAssertions{}, fmt.Errorf("parse assertions %s: %w", path, err)
	}
	for i := range result.MustMatchRU {
		result.MustMatchRU[i] = normalizeCollapseDomain(result.MustMatchRU[i])
	}
	for i := range result.MustNotMatchRU {
		result.MustNotMatchRU[i] = normalizeCollapseDomain(result.MustNotMatchRU[i])
	}
	return result, nil
}

func ruleTarget(raw string) (kind, target string) {
	line := strings.TrimSpace(raw)
	if i := strings.IndexByte(line, '#'); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	lower := strings.ToLower(line)
	switch {
	case strings.HasPrefix(lower, "full:"):
		return "full", normalizeCollapseDomain(line[len("full:"):])
	case strings.HasPrefix(lower, "domain:"):
		return "domain", normalizeCollapseDomain(line[len("domain:"):])
	case strings.HasPrefix(lower, "domain-suffix,"):
		return "domain", normalizeCollapseDomain(line[len("domain-suffix,"):])
	case strings.HasPrefix(lower, "domain-full,"):
		return "full", normalizeCollapseDomain(line[len("domain-full,"):])
	case !strings.Contains(line, ":") && !strings.Contains(line, ","):
		return "domain", normalizeCollapseDomain(line)
	}
	return "", ""
}

func deadAuditRuleKinds(path string, candidates []deadDomainCandidate) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read input %s: %w", path, err)
	}
	wanted := make(map[string]bool, len(candidates))
	for _, c := range candidates {
		wanted[c.Domain] = true
	}
	kinds := make(map[string]string, len(candidates))
	for _, line := range strings.Split(string(raw), "\n") {
		kind, host := ruleTarget(line)
		if wanted[host] && kinds[host] == "" && (kind == "full" || kind == "domain") {
			kinds[host] = kind
		}
	}
	return kinds, nil
}

func applyDeadRetirements(path string, candidates []deadDomainCandidate, protectedHosts []string, max int, ruleKinds map[string]string) ([]string, []string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read input %s: %w", path, err)
	}
	lines := strings.Split(string(data), "\n")
	candidateSet := map[string]bool{}
	for _, c := range candidates {
		candidateSet[c.Domain] = true
	}
	protectedSet := map[string]bool{}
	for _, c := range candidates {
		if retirementdata.IsProtectedTLD(c.Domain) {
			protectedSet[c.Domain] = true
		}
	}
	for _, line := range lines {
		kind, target := ruleTarget(line)
		if !candidateSet[target] {
			continue
		}
		for _, raw := range protectedHosts {
			host := normalizeCollapseDomain(raw)
			if (kind == "full" && host == target) || (kind == "domain" && (host == target || strings.HasSuffix(host, "."+target))) {
				protectedSet[target] = true
			}
		}
	}
	eligible := make([]string, 0, len(candidateSet))
	for d := range candidateSet {
		if !protectedSet[d] && !retirementdata.IsProtectedTLD(d) {
			eligible = append(eligible, d)
		}
	}
	sort.Strings(eligible)
	if len(eligible) > max {
		eligible = eligible[:max]
	}
	retireSet := make(map[string]bool, len(eligible))
	for _, d := range eligible {
		retireSet[d] = true
	}
	protectedList := make([]string, 0, len(protectedSet))
	for d := range protectedSet {
		protectedList = append(protectedList, d)
	}
	sort.Strings(protectedList)
	retired := eligible
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		kind, target := ruleTarget(line)
		if target != "" && retireSet[target] && kind == ruleKinds[target] {
			continue
		}
		out = append(out, line)
	}
	if err := atomicReplace(path, []byte(strings.Join(out, "\n"))); err != nil {
		return nil, nil, err
	}
	return retired, protectedList, nil
}

func sortDeadCandidates(items []deadDomainCandidate) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Strikes != items[j].Strikes {
			return items[i].Strikes > items[j].Strikes
		}
		return items[i].Domain < items[j].Domain
	})
}

// checkDeadDomain performs conservative DNS checks across A/AAAA, CNAME, and NS.
// A domain is classified as NXDOMAIN only when no records resolve and both
// A/AAAA and NS lookups return confirmed NotFound (NXDOMAIN) without timeouts,
// SERVFAIL, or other transient/network errors.
func checkDeadDomain(runCtx context.Context, resolver deadDomainDNSResolver, host string, timeout time.Duration) deadDomainCheckStatus {
	if runCtx.Err() != nil {
		return deadCheckBudgetSkipped
	}

	domCtx, cancel := context.WithTimeout(runCtx, timeout)
	defer cancel()

	// 1. Check A / AAAA.
	ips, ipErr := resolver.LookupIP(domCtx, host)
	if len(ips) > 0 {
		return deadCheckAlive
	}
	if runCtx.Err() != nil {
		return deadCheckBudgetSkipped
	}

	// 2. Check CNAME.
	cname, cnameErr := resolver.LookupCNAME(domCtx, host)
	if cnameErr == nil && strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cname)), ".") != "" {
		return deadCheckAlive
	}
	if runCtx.Err() != nil {
		return deadCheckBudgetSkipped
	}

	// 3. Check NS.
	nsRecords, nsErr := resolver.LookupNS(domCtx, host)
	if len(nsRecords) > 0 {
		return deadCheckAlive
	}
	if runCtx.Err() != nil {
		return deadCheckBudgetSkipped
	}

	// Conservative NXDOMAIN confirmation:
	// Both A/AAAA and NS must return confirmed NotFound (not timeout/SERVFAIL/temporary).
	// If CNAME returned a non-NotFound error (e.g., timeout/SERVFAIL), treat as transient.
	if !common.IsConfirmedDNSNotFound(ipErr) || !common.IsConfirmedDNSNotFound(nsErr) {
		return deadCheckTransient
	}
	if cnameErr != nil && !common.IsConfirmedDNSNotFound(cnameErr) {
		return deadCheckTransient
	}

	return deadCheckNXDOMAIN
}

func parseDeadAuditInputFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open input %s: %w", path, err)
	}
	defer f.Close()

	seen := make(map[string]bool)
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
			if line == "" {
				continue
			}
		}

		lower := strings.ToLower(line)
		var domain string
		switch {
		case strings.HasPrefix(lower, "domain:"):
			domain = normalizeCollapseDomain(line[len("domain:"):])
		case strings.HasPrefix(lower, "full:"):
			domain = normalizeCollapseDomain(line[len("full:"):])
		case strings.HasPrefix(lower, "domain-suffix,"):
			domain = normalizeCollapseDomain(line[len("domain-suffix,"):])
		case strings.HasPrefix(lower, "domain-full,"):
			domain = normalizeCollapseDomain(line[len("domain-full,"):])
		default:
			if !strings.Contains(line, ":") && !strings.Contains(line, ",") {
				domain = normalizeCollapseDomain(line)
			}
		}

		if domain != "" && strings.Contains(domain, ".") {
			seen[domain] = true
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read input %s: %w", path, err)
	}

	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out, nil
}

func loadDeadDomainState(path string) (deadDomainState, error) {
	empty := deadDomainState{
		SchemaVersion: deadDomainStateSchemaVersion,
		Domains:       make(map[string]deadDomainStrike),
	}
	if strings.TrimSpace(path) == "" {
		return empty, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return empty, nil
		}
		return deadDomainState{}, fmt.Errorf("read state %s: %w", path, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return empty, nil
	}
	var st deadDomainState
	if err := json.Unmarshal(raw, &st); err != nil {
		return deadDomainState{}, fmt.Errorf("parse state %s: %w", path, err)
	}
	if st.SchemaVersion == 0 {
		st.SchemaVersion = deadDomainStateSchemaVersion
	}
	if st.Domains == nil {
		st.Domains = make(map[string]deadDomainStrike)
	}
	cleaned := make(map[string]deadDomainStrike, len(st.Domains))
	for k, v := range st.Domains {
		norm := normalizeCollapseDomain(k)
		if norm == "" || v.Strikes < 1 {
			continue
		}
		cleaned[norm] = v
	}
	st.Domains = cleaned
	return st, nil
}

func writeDeadDomainState(path string, st deadDomainState) error {
	if err := ensureParentDir(path); err != nil {
		return err
	}
	if st.SchemaVersion == 0 {
		st.SchemaVersion = deadDomainStateSchemaVersion
	}
	if st.Domains == nil {
		st.Domains = make(map[string]deadDomainStrike)
	}
	// encoding/json sorts map keys lexicographically, guaranteeing deterministic output.
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}

func atomicReplace(path string, data []byte) error {
	dir := filepath.Dir(path)
	info, statErr := os.Stat(path)
	mode := os.FileMode(0o644)
	if statErr == nil {
		mode = info.Mode().Perm()
	} else if !os.IsNotExist(statErr) {
		return fmt.Errorf("stat %s: %w", path, statErr)
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary file for %s: %w", path, err)
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return fmt.Errorf("chmod temporary file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("write temporary file: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync temporary file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temporary file: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}

func renderAuditDeadMarkdown(report *auditDeadReport) string {
	var b strings.Builder
	fmt.Fprintln(&b, "# Audit Dead Domains (NXDOMAIN Strike Tracker)")
	fmt.Fprintln(&b, "")
	if report.ApplyRetire {
		fmt.Fprintln(&b, "## Applied retirements")
		fmt.Fprintln(&b, "")
		fmt.Fprintf(&b, "- Retired: `%d`; protected: `%d`; skipped by cap: `%d`\n", report.Summary.Retired, report.Summary.RetireProtected, report.Summary.RetireSkippedCap)
		for _, d := range report.RetiredDomains {
			fmt.Fprintf(&b, "- Retired `%s`\n", d)
		}
		for _, d := range report.ProtectedDomains {
			fmt.Fprintf(&b, "- Protected, kept `%s`\n", d)
		}
		fmt.Fprintln(&b, "")
	}
	if report.ApplyRetire {
		fmt.Fprintf(&b, "- Input: `%s` (retirements applied)\n", report.Input)
	} else {
		fmt.Fprintf(&b, "- Input: `%s` (read-only; `local/ru.txt` is never modified automatically)\n", report.Input)
	}
	if strings.TrimSpace(report.StatePath) != "" {
		fmt.Fprintf(&b, "- Strike state: `%s`\n", report.StatePath)
	}
	fmt.Fprintf(&b, "- Run date (UTC): `%s`\n", report.RunDate)
	fmt.Fprintf(&b, "- Retire threshold (`--retire-threshold`): `%d` consecutive `NXDOMAIN` runs\n", report.RetireThreshold)
	fmt.Fprintf(&b, "- Checked: `%d` / `%d` unique domains", report.Summary.Checked, report.Summary.TotalInputDomains)
	if report.Summary.BudgetSkipped > 0 {
		fmt.Fprintf(&b, " (budget skipped: `%d`)", report.Summary.BudgetSkipped)
	}
	fmt.Fprintln(&b, "")
	fmt.Fprintf(&b, "- Alive: `%d` (strikes reset to 0: `%d`)\n", report.Summary.Alive, report.Summary.ClearedStrikes)
	fmt.Fprintf(&b, "- Transient errors (no strike added): `%d`\n", report.Summary.TransientErrors)
	fmt.Fprintf(&b, "- Confirmed `NXDOMAIN`: `%d` (new strikes: `%d`, incremented: `%d`)\n",
		report.Summary.ConfirmedNXDOMAIN,
		report.Summary.NewStrikes,
		report.Summary.Incremented,
	)
	fmt.Fprintf(&b, "- Active struck domains in state: `%d`\n", report.Summary.TrackedStrikes)
	fmt.Fprintf(&b, "- Candidates for `data/retired-domains.json` (`strikes >= %d`): `%d`\n",
		report.RetireThreshold,
		report.Summary.RetireCandidates,
	)
	fmt.Fprintln(&b, "")

	fmt.Fprintf(&b, "## Candidates for `data/retired-domains.json` (`strikes >= %d`)\n\n", report.RetireThreshold)
	if len(report.RetireCandidates) == 0 {
		fmt.Fprintln(&b, "No domains have reached the retirement threshold yet.")
	} else {
		fmt.Fprintln(&b, "| Domain | Strikes | First seen | Last seen |")
		fmt.Fprintln(&b, "|---|---:|---|---|")
		for _, c := range report.RetireCandidates {
			fmt.Fprintf(&b, "| `%s` | %d | `%s` | `%s` |\n",
				strings.ReplaceAll(c.Domain, "|", "/"),
				c.Strikes,
				c.FirstSeen,
				c.LastSeen,
			)
		}
	}

	if len(report.TrackedBelow) > 0 {
		fmt.Fprintln(&b, "")
		fmt.Fprintf(&b, "## Watchlist (`1 <= strikes < %d`)\n\n", report.RetireThreshold)
		fmt.Fprintln(&b, "| Domain | Strikes | First seen | Last seen |")
		fmt.Fprintln(&b, "|---|---:|---|---|")
		const maxWatchlistRows = 50
		limit := len(report.TrackedBelow)
		if limit > maxWatchlistRows {
			limit = maxWatchlistRows
		}
		for _, c := range report.TrackedBelow[:limit] {
			fmt.Fprintf(&b, "| `%s` | %d | `%s` | `%s` |\n",
				strings.ReplaceAll(c.Domain, "|", "/"),
				c.Strikes,
				c.FirstSeen,
				c.LastSeen,
			)
		}
		if len(report.TrackedBelow) > maxWatchlistRows {
			fmt.Fprintf(&b, "\n_Showing first %d of %d watchlist domains. See `%s` for the full list._\n",
				maxWatchlistRows, len(report.TrackedBelow), report.StatePath)
		}
	}

	return b.String()
}

func writeAuditDeadMarkdown(path string, report *auditDeadReport) error {
	if err := ensureParentDir(path); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(renderAuditDeadMarkdown(report)), 0o644)
}
