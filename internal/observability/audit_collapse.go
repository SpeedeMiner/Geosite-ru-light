package observability

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/net/publicsuffix"
)

const defaultAuditCollapseSampleLimit = 5

// Built-in shared multi-tenant hosting/cloud platforms and project exclusions
// that must never be collapsed into a broad domain: suffix rule.
var defaultCollapseSharedDenylist = []string{
	"github.io",
	"gitlab.io",
	"pages.dev",
	"workers.dev",
	"netlify.app",
	"vercel.app",
	"herokuapp.com",
	"appspot.com",
	"amazonaws.com",
	"cloudfront.net",
	"azurewebsites.net",
	"firebaseapp.com",
	"web.app",
	"tilda.ws",
	"wordpress.com",
	"blogspot.com",
	"bitbucket.io",
	"storage.googleapis.com",
	"s3.amazonaws.com",
	// Project-specific exclusions.
	"4pda.to",
	"habr.com",
}

type auditCollapseOptions struct {
	Input            string
	MinSubdomains    int
	SharedDenylist   string
	OutJSON          string
	ReportMD         string
	Apply            bool
	Assertions       string
	MaxCollapse      int
	ApprovedManifest string
}

type collapseCandidate struct {
	ETLD1      string   `json:"etld1"`
	FullCount  int      `json:"full_count"`
	LinesSaved int      `json:"lines_saved"`
	Hosts      []string `json:"hosts"`
	Samples    []string `json:"samples"`
}

type auditCollapseSummary struct {
	TotalFullRules        int `json:"total_full_rules"`
	UniqueFullHosts       int `json:"unique_full_hosts"`
	ExistingDomainRules   int `json:"existing_domain_rules"`
	SkippedAlreadyCovered int `json:"skipped_already_covered"`
	SkippedRegionalTLD    int `json:"skipped_regional_tld"`
	SkippedSharedPlatform int `json:"skipped_shared_platform"`
	SkippedInvalidPSL     int `json:"skipped_invalid_psl"`
	CandidateCount        int `json:"candidate_count"`
	TotalCandidateRules   int `json:"total_candidate_rules"`
	TotalLinesSaved       int `json:"total_lines_saved"`
	AppliedRoots          int `json:"applied_roots,omitempty"`
	AppliedLinesSaved     int `json:"applied_lines_saved,omitempty"`
	SkippedAssertionRoots int `json:"skipped_assertion_roots,omitempty"`
}

type auditCollapseReport struct {
	Input          string               `json:"input"`
	MinSubdomains  int                  `json:"min_subdomains"`
	SharedDenylist string               `json:"shared_denylist,omitempty"`
	Summary        auditCollapseSummary `json:"summary"`
	Candidates     []collapseCandidate  `json:"candidates"`
	Apply          bool                 `json:"apply,omitempty"`
	Applied        []string             `json:"applied,omitempty"`
	SkippedRoots   []string             `json:"skipped_roots,omitempty"`
}

func AuditCollapseCommand(args []string, deps ...Deps) error {
	fs := flag.NewFlagSet("audit-collapse", flag.ContinueOnError)
	opts := auditCollapseOptions{}
	fs.StringVar(&opts.Input, "input", filepath.Join("local", "ru.txt"), "input rule file to audit (read-only)")
	fs.IntVar(&opts.MinSubdomains, "min-subdomains", 5, "minimum unique full: hosts per eTLD+1 to report as collapse candidate")
	fs.StringVar(&opts.SharedDenylist, "shared-denylist", "", "optional path to shared infrastructure/hosting denylist file")
	fs.StringVar(&opts.OutJSON, "out-json", "", "optional output path for machine-readable JSON report")
	fs.StringVar(&opts.ReportMD, "report-md", "", "optional output path for Markdown report")
	fs.BoolVar(&opts.Apply, "apply", false, "collapse eligible full rules into domain rules")
	fs.StringVar(&opts.Assertions, "assertions", filepath.Join("tests", "routing_assertions.yaml"), "routing assertions JSON path (empty disables protection)")
	fs.IntVar(&opts.MaxCollapse, "max-collapse", 5, "maximum roots collapsed in one run")
	fs.StringVar(&opts.ApprovedManifest, "approved-manifest", "", "optional approved effective RU manifest to update")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
	}
	if opts.MinSubdomains < 1 {
		return fmt.Errorf("--min-subdomains must be >= 1, got %d", opts.MinSubdomains)
	}
	if opts.MaxCollapse < 1 {
		return fmt.Errorf("--max-collapse must be >= 1, got %d", opts.MaxCollapse)
	}

	report, err := runAuditCollapse(opts, deps...)
	if err != nil {
		return err
	}

	if opts.OutJSON != "" {
		if err := writeAuditCollapseJSON(opts.OutJSON, report); err != nil {
			return err
		}
	}
	if opts.ReportMD != "" {
		if err := writeAuditCollapseMarkdown(opts.ReportMD, report); err != nil {
			return err
		}
	}

	fmt.Printf("AUDIT_COLLAPSE input=%s min_subdomains=%d unique_full=%d candidates=%d candidate_rules=%d lines_saved=%d skipped_domain=%d skipped_regional=%d skipped_shared=%d",
		report.Input,
		report.MinSubdomains,
		report.Summary.UniqueFullHosts,
		report.Summary.CandidateCount,
		report.Summary.TotalCandidateRules,
		report.Summary.TotalLinesSaved,
		report.Summary.SkippedAlreadyCovered,
		report.Summary.SkippedRegionalTLD,
		report.Summary.SkippedSharedPlatform,
	)
	if opts.Apply {
		fmt.Printf(" applied_roots=%d applied_lines_saved=%d", report.Summary.AppliedRoots, report.Summary.AppliedLinesSaved)
	}
	fmt.Println()
	return nil
}

func runAuditCollapse(opts auditCollapseOptions, deps ...Deps) (*auditCollapseReport, error) {
	d := firstDeps(deps)
	if opts.MinSubdomains < 1 {
		return nil, fmt.Errorf("min-subdomains must be >= 1, got %d", opts.MinSubdomains)
	}
	if opts.MaxCollapse == 0 {
		opts.MaxCollapse = 5
	}
	if opts.MaxCollapse < 1 {
		return nil, fmt.Errorf("max-collapse must be >= 1, got %d", opts.MaxCollapse)
	}

	denylist, err := buildCollapseDenylist(opts.SharedDenylist, d)
	if err != nil {
		return nil, err
	}

	domainRules, fullHosts, totalFullLines, err := parseCollapseInputFile(opts.Input)
	if err != nil {
		return nil, err
	}

	summary := auditCollapseSummary{
		TotalFullRules:      totalFullLines,
		UniqueFullHosts:     len(fullHosts),
		ExistingDomainRules: len(domainRules.roots),
	}

	groups := make(map[string][]string)
	for _, host := range fullHosts {
		if isCollapseDenied(host, denylist, d) {
			summary.SkippedSharedPlatform++
			continue
		}

		etld1, err := publicsuffix.EffectiveTLDPlusOne(host)
		if err != nil || etld1 == "" {
			summary.SkippedInvalidPSL++
			continue
		}
		etld1 = strings.ToLower(strings.TrimSuffix(etld1, "."))

		if isCollapseDenied(etld1, denylist, d) {
			summary.SkippedSharedPlatform++
			continue
		}
		if d.CompactTarget != nil && d.CompactTarget(etld1) {
			summary.SkippedRegionalTLD++
			continue
		}
		if d.Covered != nil && d.Covered(RuleSet{Roots: domainRules.roots, Full: domainRules.full, Opaque: domainRules.opaque}, etld1, true) {
			summary.SkippedAlreadyCovered++
			continue
		}

		groups[etld1] = append(groups[etld1], host)
	}

	candidates := make([]collapseCandidate, 0)
	for etld1, hosts := range groups {
		if len(hosts) < opts.MinSubdomains {
			continue
		}
		sort.Strings(hosts)
		sampleCount := len(hosts)
		if sampleCount > defaultAuditCollapseSampleLimit {
			sampleCount = defaultAuditCollapseSampleLimit
		}
		samples := append([]string(nil), hosts[:sampleCount]...)
		linesSaved := len(hosts) - 1
		candidates = append(candidates, collapseCandidate{
			ETLD1:      etld1,
			FullCount:  len(hosts),
			LinesSaved: linesSaved,
			Hosts:      hosts,
			Samples:    samples,
		})
		summary.TotalCandidateRules += len(hosts)
		summary.TotalLinesSaved += linesSaved
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].FullCount != candidates[j].FullCount {
			return candidates[i].FullCount > candidates[j].FullCount
		}
		return candidates[i].ETLD1 < candidates[j].ETLD1
	})
	summary.CandidateCount = len(candidates)
	var applied, skipped []string
	if opts.Apply {
		assertions, err := readRoutingAssertions(opts.Assertions)
		if err != nil {
			return nil, err
		}
		for _, c := range candidates {
			conflict := false
			for _, host := range assertions.MustNotMatchRU {
				if host == c.ETLD1 || strings.HasSuffix(host, "."+c.ETLD1) {
					conflict = true
					break
				}
			}
			if conflict {
				skipped = append(skipped, c.ETLD1)
			}
		}
		eligible := make([]collapseCandidate, 0, len(candidates))
		for _, c := range candidates {
			if !containsString(skipped, c.ETLD1) {
				eligible = append(eligible, c)
			}
		}
		if len(eligible) > opts.MaxCollapse {
			eligible = eligible[:opts.MaxCollapse]
		}
		applied = make([]string, 0, len(eligible))
		for _, c := range eligible {
			applied = append(applied, c.ETLD1)
		}
		saved := 0
		if len(applied) > 0 {
			var err error
			saved, err = applyCollapseCandidates(opts.Input, applied)
			if err != nil {
				return nil, err
			}
			if opts.ApprovedManifest != "" {
				rootSet := make(map[string]bool, len(applied))
				add := make([]string, 0, len(applied))
				for _, root := range applied {
					rootSet[root] = true
					add = append(add, "domain:"+root)
				}
				if err := updateApprovedManifest(opts.ApprovedManifest, add, func(kind, host string) bool {
					if kind != "full" {
						return false
					}
					for root := range rootSet {
						if host == root || strings.HasSuffix(host, "."+root) {
							return true
						}
					}
					return false
				}); err != nil {
					return nil, err
				}
			}
		}
		summary.AppliedRoots = len(applied)
		summary.AppliedLinesSaved = saved
		summary.SkippedAssertionRoots = len(skipped)
	}

	return &auditCollapseReport{
		Input:          opts.Input,
		MinSubdomains:  opts.MinSubdomains,
		SharedDenylist: opts.SharedDenylist,
		Summary:        summary,
		Candidates:     candidates,
		Apply:          opts.Apply,
		Applied:        applied,
		SkippedRoots:   skipped,
	}, nil
}

func containsString(values []string, target string) bool {
	for _, v := range values {
		if v == target {
			return true
		}
	}
	return false
}

func applyCollapseCandidates(path string, roots []string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, fmt.Errorf("read input %s: %w", path, err)
	}
	rootSet := map[string]bool{}
	for _, r := range roots {
		rootSet[r] = true
	}
	lines := strings.Split(string(data), "\n")
	existing := map[string]bool{}
	for _, line := range lines {
		kind, target := ruleTarget(line)
		if kind == "domain" {
			existing[target] = true
		}
	}
	fullCounts := make(map[string]int, len(rootSet))
	for _, line := range lines {
		kind, target := ruleTarget(line)
		if kind == "full" {
			for r := range rootSet {
				if target == r || strings.HasSuffix(target, "."+r) {
					fullCounts[r]++
					break
				}
			}
		}
	}
	saved := 0
	for root, count := range fullCounts {
		if existing[root] {
			saved += count
		} else if count > 0 {
			saved += count - 1
		}
	}
	inserted := map[string]bool{}
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		kind, target := ruleTarget(line)
		root := ""
		if kind == "full" {
			for r := range rootSet {
				if target == r || strings.HasSuffix(target, "."+r) {
					root = r
					break
				}
			}
		}
		if root == "" {
			out = append(out, line)
			continue
		}
		if existing[root] {
			continue
		}
		if !inserted[root] {
			comment := ""
			if i := strings.IndexByte(line, '#'); i >= 0 {
				prefix := line[:i]
				trimmed := strings.TrimRight(prefix, " \t")
				comment = prefix[len(trimmed):] + line[i:]
			}
			out = append(out, "domain:"+root+comment)
			inserted[root] = true
		}
	}
	if err := atomicReplace(path, []byte(strings.Join(out, "\n"))); err != nil {
		return 0, err
	}
	return saved, nil
}

func buildCollapseDenylist(extraPath string, deps ...Deps) ([]string, error) {
	seen := make(map[string]bool, len(defaultCollapseSharedDenylist))
	out := make([]string, 0, len(defaultCollapseSharedDenylist))
	add := func(raw string) {
		v := normalizeCollapseDomain(raw)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	for _, d := range defaultCollapseSharedDenylist {
		add(d)
	}
	if strings.TrimSpace(extraPath) != "" {
		if len(deps) == 0 || deps[0].DiscoveryDeny == nil {
			return nil, fmt.Errorf("read shared denylist %s: dependency unavailable", extraPath)
		}
		extra, err := deps[0].DiscoveryDeny(extraPath)
		if err != nil {
			return nil, fmt.Errorf("read shared denylist %s: %w", extraPath, err)
		}
		for _, d := range extra {
			add(d)
		}
	}
	sort.Strings(out)
	return out, nil
}

func isCollapseDenied(host string, denylist []string, deps ...Deps) bool {
	if len(deps) > 0 && deps[0].DiscoveryShared != nil {
		return deps[0].DiscoveryShared(host, denylist)
	}
	for _, suffix := range denylist {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

func normalizeCollapseDomain(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	return s
}

type collapseRules struct{ roots, full, opaque map[string]bool }

func parseCollapseInputFile(path string) (collapseRules, []string, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return collapseRules{}, nil, 0, fmt.Errorf("open input %s: %w", path, err)
	}
	defer f.Close()

	domainRules := collapseRules{
		roots:  make(map[string]bool),
		full:   make(map[string]bool),
		opaque: make(map[string]bool),
	}
	fullSet := make(map[string]bool)
	totalFullLines := 0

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
		switch {
		case strings.HasPrefix(lower, "full:"):
			host := normalizeCollapseDomain(line[len("full:"):])
			if host != "" {
				totalFullLines++
				fullSet[host] = true
			}
		case strings.HasPrefix(lower, "domain-full,"):
			host := normalizeCollapseDomain(line[len("domain-full,"):])
			if host != "" {
				totalFullLines++
				fullSet[host] = true
			}
		case strings.HasPrefix(lower, "domain:"):
			dom := normalizeCollapseDomain(line[len("domain:"):])
			if dom != "" {
				domainRules.roots[dom] = true
			}
		case strings.HasPrefix(lower, "domain-suffix,"):
			dom := normalizeCollapseDomain(line[len("domain-suffix,"):])
			if dom != "" {
				domainRules.roots[dom] = true
			}
		default:
			// Ignore other rule types (e.g. regexp:, keyword:, include:);
			// treat bare domain names as domain: suffixes matching local/ru.txt syntax.
			if !strings.Contains(line, ":") && !strings.Contains(line, ",") {
				dom := normalizeCollapseDomain(line)
				if dom != "" {
					domainRules.roots[dom] = true
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return collapseRules{}, nil, 0, fmt.Errorf("read input %s: %w", path, err)
	}

	fullHosts := make([]string, 0, len(fullSet))
	for host := range fullSet {
		fullHosts = append(fullHosts, host)
	}
	sort.Strings(fullHosts)
	return domainRules, fullHosts, totalFullLines, nil
}

func writeAuditCollapseJSON(path string, report *auditCollapseReport) error {
	if err := ensureParentDir(path); err != nil {
		return err
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}

func renderAuditCollapseMarkdown(report *auditCollapseReport) string {
	var b strings.Builder
	if report.Apply {
		fmt.Fprintln(&b, "# Audit Collapse Candidates (applied)")
	} else {
		fmt.Fprintln(&b, "# Audit Collapse Candidates (read-only)")
	}
	fmt.Fprintln(&b, "")
	if report.Apply {
		fmt.Fprintln(&b, "## Applied collapses")
		fmt.Fprintln(&b, "")
		fmt.Fprintf(&b, "- Applied roots: `%d`; lines saved: `%d`; assertion conflicts skipped: `%d`\n", report.Summary.AppliedRoots, report.Summary.AppliedLinesSaved, report.Summary.SkippedAssertionRoots)
		for _, root := range report.Applied {
			fmt.Fprintf(&b, "- Applied `%s`\n", root)
		}
		for _, root := range report.SkippedRoots {
			fmt.Fprintf(&b, "- Skipped protected root `%s`\n", root)
		}
		fmt.Fprintln(&b, "")
	}
	fmt.Fprintf(&b, "- Input: `%s`\n", report.Input)
	fmt.Fprintf(&b, "- Threshold (`--min-subdomains`): `%d`\n", report.MinSubdomains)
	if report.SharedDenylist != "" {
		fmt.Fprintf(&b, "- Shared denylist: `%s`\n", report.SharedDenylist)
	}
	fmt.Fprintf(&b, "- Unique `full:` hosts: `%d` (total `full:` lines: `%d`)\n", report.Summary.UniqueFullHosts, report.Summary.TotalFullRules)
	fmt.Fprintf(&b, "- Existing `domain:` rules: `%d`\n", report.Summary.ExistingDomainRules)
	fmt.Fprintf(&b, "- Skipped: already covered by `domain:`=`%d`, 18 regional suffixes=`%d`, shared/excluded platforms=`%d`, invalid PSL=`%d`\n",
		report.Summary.SkippedAlreadyCovered,
		report.Summary.SkippedRegionalTLD,
		report.Summary.SkippedSharedPlatform,
		report.Summary.SkippedInvalidPSL,
	)
	fmt.Fprintf(&b, "- Collapse candidates: `%d` (`%d` `full:` rules -> potential savings: `%d` lines)\n",
		report.Summary.CandidateCount,
		report.Summary.TotalCandidateRules,
		report.Summary.TotalLinesSaved,
	)
	fmt.Fprintln(&b, "")

	if len(report.Candidates) == 0 {
		fmt.Fprintln(&b, "No collapse candidates found.")
		return b.String()
	}

	fmt.Fprintln(&b, "| eTLD+1 | `full:` rules | Lines saved | Sample subdomains |")
	fmt.Fprintln(&b, "|---|---:|---:|---|")
	for _, c := range report.Candidates {
		sampleParts := make([]string, 0, len(c.Samples))
		for _, s := range c.Samples {
			sampleParts = append(sampleParts, "`"+strings.ReplaceAll(s, "|", "/")+"`")
		}
		samplesStr := strings.Join(sampleParts, ", ")
		if extra := c.FullCount - len(c.Samples); extra > 0 {
			samplesStr += fmt.Sprintf(" (+%d more)", extra)
		}
		fmt.Fprintf(&b, "| `%s` | %d | %d | %s |\n",
			strings.ReplaceAll(c.ETLD1, "|", "/"),
			c.FullCount,
			c.LinesSaved,
			samplesStr,
		)
	}
	return b.String()
}

func writeAuditCollapseMarkdown(path string, report *auditCollapseReport) error {
	if err := ensureParentDir(path); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(renderAuditCollapseMarkdown(report)), 0o644)
}

func ensureParentDir(path string) error {
	dir := filepath.Dir(path)
	if dir == "" || dir == "." {
		return nil
	}
	return os.MkdirAll(dir, 0o755)
}
