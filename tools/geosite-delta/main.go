// Command geosite-delta compares actual decoded GeoSite protobufs.
// It reports semantic coverage differences, not merely the number of entries.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

type rules struct {
	roots  map[string]bool
	full   map[string]bool
	opaque map[string]bool
}

// decodeWithProto returns both views from the same immutable input bytes.
func decodeWithProto(path string) (map[string]rules, *router.GeoSiteList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var db router.GeoSiteList
	if err = proto.Unmarshal(data, &db); err != nil {
		return nil, nil, err
	}
	out := make(map[string]rules)
	for _, site := range db.Entry {
		if site == nil {
			continue
		}
		cat := strings.ToUpper(strings.TrimSpace(site.CountryCode))
		if cat == "" {
			return nil, nil, fmt.Errorf("empty category in %s", path)
		}
		if _, duplicate := out[cat]; duplicate {
			return nil, nil, fmt.Errorf("duplicate category %s in %s", cat, path)
		}
		r := rules{roots: make(map[string]bool), full: make(map[string]bool), opaque: make(map[string]bool)}
		for _, d := range site.Domain {
			if d == nil {
				continue
			}
			name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d.Value)), ".")
			switch d.Type {
			case router.Domain_RootDomain:
				r.roots[name] = true
			case router.Domain_Full:
				r.full[name] = true
			default:
				// Regex / Plain / future types cannot be reduced to suffix semantics.
				// Preserve their exact original encoding as a conservative regression gate.
				r.opaque[fmt.Sprintf("%v:%s", d.Type, strings.TrimSpace(d.Value))] = true
			}
		}
		out[cat] = r
	}
	return out, &db, nil
}
func decode(path string) (map[string]rules, error) {
	indexed, _, err := decodeWithProto(path)
	return indexed, err
}
func covered(r rules, domain string, isRoot bool) bool {
	if !isRoot && r.full[domain] {
		return true
	}
	v := domain
	for {
		if r.roots[v] {
			return true
		}
		ix := strings.IndexByte(v, '.')
		if ix < 0 {
			return false
		}
		v = v[ix+1:]
	}
}
func differences(from, to rules) []string {
	var out []string
	for d := range from.roots {
		if !covered(to, d, true) {
			out = append(out, "domain:"+d)
		}
	}
	for d := range from.full {
		if !covered(to, d, false) {
			out = append(out, "full:"+d)
		}
	}
	for d := range from.opaque {
		if !to.opaque[d] {
			out = append(out, "opaque:"+d)
		}
	}
	sort.Strings(out)
	return out
}

// rejectedSubtreeConflict catches any RU rule under a specifically forbidden
// apex (e.g. forum.4pda.to). Do not apply it to generic foreign CDN roots:
// independently approved RU services can use foreign shared CDN domains.
func rejectedSubtreeConflict(r rules, zone string) string {
	if covered(r, zone, false) {
		return "parent or apex covers " + zone
	}
	suffix := "." + zone
	for root := range r.roots {
		if strings.HasSuffix(root, suffix) {
			return "domain:" + root
		}
	}
	for full := range r.full {
		if strings.HasSuffix(full, suffix) {
			return "full:" + full
		}
	}
	return ""
}

// A pinned manifest is not an exact delta against the floating release.
// Every newly added effective RU rule must be pinned, while a previously
// approved rule may already be in latest-optimized. It must nevertheless
// remain covered by the candidate (and RootDomain may not degrade to Full).
func ruleCoveredByCandidate(candidate rules, rule string) bool {
	if strings.HasPrefix(rule, "domain:") {
		return covered(candidate, strings.TrimPrefix(rule, "domain:"), true)
	}
	if strings.HasPrefix(rule, "full:") {
		return covered(candidate, strings.TrimPrefix(rule, "full:"), false)
	}
	return false
}

type pendingRUReview struct{ rules []string }

func (e *pendingRUReview) Error() string {
	return fmt.Sprintf("%d unreviewed effective new RU rule(s): %s", len(e.rules), strings.Join(e.rules, ", "))
}

func verifyReviewedAdditions(path string, actual []string, candidate rules) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	approved := make(map[string]bool)
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, "domain:") && !strings.HasPrefix(line, "full:") {
			return fmt.Errorf("invalid approved RU rule at line %d: %s", i+1, line)
		}
		if approved[line] {
			return fmt.Errorf("duplicate approved rule at line %d: %s", i+1, line)
		}
		approved[line] = true
	}
	if len(approved) == 0 {
		return fmt.Errorf("empty approved RU manifest")
	}
	actualSeen := make(map[string]bool)
	var pending []string
	for _, rule := range actual {
		if actualSeen[rule] {
			return fmt.Errorf("duplicate effective new RU rule %s", rule)
		}
		actualSeen[rule] = true
		if !approved[rule] {
			// An unsupported rule type is a hard error, not an ordinary
			// upstream addition awaiting review.
			if !strings.HasPrefix(rule, "domain:") && !strings.HasPrefix(rule, "full:") {
				return fmt.Errorf("unsupported new effective RU rule: %q", rule)
			}
			pending = append(pending, rule)
		}
	}
	for rule := range approved {
		if !ruleCoveredByCandidate(candidate, rule) {
			return fmt.Errorf("previously approved RU rule no longer effectively covered: %s", rule)
		}
	}
	if len(pending) > 0 {
		return &pendingRUReview{rules: pending}
	}
	return nil
}

// External candidate inventories are only reviewed here; they are NEVER imported.
type externalCandidate struct {
	Sources []string `json:"sources"`
	Reason  string   `json:"reason"`
}
type externalInventory struct {
	Domains map[string]externalCandidate `json:"domains"`
}
type reviewDecision struct {
	status    string
	rationale string
}

func loadReviewDecisions(path string) (map[string]reviewDecision, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	reviews := make(map[string]reviewDecision)
	for n, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.SplitN(line, "\t", 3)
		if len(fields) != 3 {
			return nil, fmt.Errorf("invalid review row %d", n+1)
		}
		domain := strings.ToLower(strings.TrimSpace(fields[0]))
		decision := strings.TrimSpace(fields[1])
		rationale := strings.TrimSpace(fields[2])
		if !validDiscoveryDomain(domain) || rationale == "" {
			return nil, fmt.Errorf("invalid review domain/evidence at row %d", n+1)
		}
		if decision != "reject" && decision != "hold" && decision != "confirmed" {
			return nil, fmt.Errorf("invalid decision at row %d: %s", n+1, decision)
		}
		if _, ok := reviews[domain]; ok {
			return nil, fmt.Errorf("duplicate review: %s", domain)
		}
		reviews[domain] = reviewDecision{decision, rationale}
	}
	return reviews, nil
}
func reportExternalCandidates(input, path, reviewPath string, categories map[string]rules) error {
	contents, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var inventory externalInventory
	if err := json.Unmarshal(contents, &inventory); err != nil {
		return err
	}
	if len(inventory.Domains) == 0 {
		return fmt.Errorf("empty candidate inventory")
	}
	reviews, err := loadReviewDecisions(reviewPath)
	if err != nil {
		return err
	}
	ru := categories["RU"]
	block := categories["BLOCK"]
	if err := verifyRoutingDecisions(ru, reviews); err != nil {
		return err
	}
	names := make([]string, 0, len(inventory.Domains))
	for domain := range inventory.Domains {
		names = append(names, domain)
	}
	sort.Strings(names)
	var b strings.Builder
	fmt.Fprintln(&b, "# External domain candidates — audit only (no automatic DIRECT import)")
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "Source: w1zardz/amnezia-vpn-russia-split-tunneling data/external-candidates.json; upstream metadata may be stale.")
	fmt.Fprintln(&b, "DNS/ownership is **not** verified by this report. Review every uncovered candidate manually.")
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "| Domain | Coverage status | Review decision | Sources | Upstream rejection reason | Review rationale |")
	fmt.Fprintln(&b, "|---|---|---|---|---|---|")
	count := map[string]int{}
	for _, raw := range names {
		d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if d == "" || strings.ContainsAny(d, " |\\\t\r\n") {
			continue
		}
		candidate := inventory.Domains[raw]
		status := "manual_review_uncovered"
		if covered(ru, d, false) {
			status = "already_covered_RU"
		} else if covered(block, d, false) {
			status = "covered_BLOCK_review_conflict"
		} else if candidate.Reason != "" {
			status = "uncovered_with_upstream_warning"
		}
		count[status]++
		review := reviews[d]
		reviewLabel := review.status
		if reviewLabel == "" {
			reviewLabel = "unreviewed"
		}
		count["decision_"+reviewLabel]++
		if status == "manual_review_uncovered" && reviewLabel == "unreviewed" {
			count["needs_unreviewed_manual_triage"]++
		}
		if status == "uncovered_with_upstream_warning" && reviewLabel == "unreviewed" {
			count["needs_unreviewed_warning_triage"]++
		}
		if status == "manual_review_uncovered" {
			fmt.Printf("CANDIDATE_REVIEW %s sources=%s\n", d, strings.Join(candidate.Sources, ","))
		}
		why := strings.ReplaceAll(candidate.Reason, "|", "/")
		sources := strings.Join(candidate.Sources, ", ")
		rationale := strings.ReplaceAll(review.rationale, "|", "/")
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | %s |\n", d, status, reviewLabel, sources, why, rationale)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0644); err != nil {
		return err
	}
	fmt.Printf("EXTERNAL_CANDIDATES total=%d", len(inventory.Domains))
	for _, k := range []string{"already_covered_RU", "covered_BLOCK_review_conflict", "uncovered_with_upstream_warning", "manual_review_uncovered"} {
		fmt.Printf(" %s=%d", k, count[k])
	}
	for _, k := range []string{"decision_confirmed", "decision_hold", "decision_reject", "decision_unreviewed"} {
		fmt.Printf(" %s=%d", k, count[k])
	}
	for _, k := range []string{"needs_unreviewed_manual_triage", "needs_unreviewed_warning_triage"} {
		fmt.Printf(" %s=%d", k, count[k])
	}
	fmt.Println()
	return nil
}
func main() {
	if len(os.Args) > 1 && os.Args[1] == "discover-feeds" {
		if err := discoverFeedsCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "discover-crux" {
		if err := discoverCruxCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "discover-san" {
		if err := discoverSanCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "discover-deps" {
		if err := discoverDepsCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "discover-apk" {
		if err := discoverApkCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "discover-ip-leaks" {
		if err := discoverIpLeaksCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && (os.Args[1] == "import-candidates" || os.Args[1] == "passive-probe" || os.Args[1] == "score-candidates") {
		if err := candidateIntakeCommand(os.Args[1], os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "endpoint-audit" {
		if err := endpointAuditCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "audit-collapse" {
		if err := auditCollapseCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "audit-dead" {
		if err := auditDeadCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "vpn-tunnel" {
		if err := vpnTunnelCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "vpn-toolkit" {
		if err := vpnToolkitCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "journal-release" {
		if err := journalReleaseCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "state-codec" {
		if err := stateCodecCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "promotion-receipts" {
		if err := promotionReceiptsCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "promotion-validation" {
		if err := promotionValidationCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "discovery-graph" {
		if err := discoveryProducerCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "official-intake" {
		if err := officialIntakeCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "discovery-artifact" {
		if err := discoveryArtifactCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "corporate-core" {
		if err := corporateCoreCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "corporate-intake" {
		if err := corporateIntakeCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "corporate-discover" {
		if err := corporateDiscoverCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "corporate-audit-report" {
		if err := corporateAuditReportCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "discovery-cursor" {
		if err := discoveryCursorCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "corporate-source" {
		if err := corporateSourceCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "corporate-ct" {
		if err := corporateCTCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "corporate-shodan" {
		if err := corporateShodanCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "vpn-evidence" {
		if err := vpnEvidenceCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "vpn-effective-plan" {
		if err := vpnEffectiveCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "vpn-plan" {
		if err := vpnPlanCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "research-queue" {
		if len(os.Args) != 4 {
			fmt.Fprintln(os.Stderr, "usage: geosite-delta research-queue AUDIT OUTPUT")
			os.Exit(1)
		}
		if err := researchQueue(os.Args[2], os.Args[3]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "paired-benchmark" {
		if err := pairedBenchmarkCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "schedule-watchdog" {
		if err := scheduleWatchdogCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "schedule-incidents" {
		if err := scheduleIncidentsCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "cycle-metrics" {
		if err := cycleMetricsCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "pipeline-metrics" {
		if err := pipelineMetricsCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "parking-audit" {
		if err := parkingAuditCLICommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "parking-followup" {
		if err := parkingFollowupCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "registration-check" {
		if err := registrationCheckCLICommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "vpn-cycle-date" {
		if err := vpnCycleDateCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "vpn-partition" {
		if err := vpnPartitionCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "vpn-collect-run" {
		if err := vpnCollectRunCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "vpn-replay-incident" {
		if err := vpnReplayIncidentCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "vpn-augment-plan" {
		if err := vpnAugmentPlanCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "vpn-measure" {
		if err := vpnMeasureCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "numbered-recovery" {
		if err := numberedRecoveryCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "category-graph" {
		if err := categoryGraphCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "fingerprint" {
		if err := fingerprintCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "reviewed-tree" {
		if err := reviewedTreeCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "lock-validate" {
		if err := inputLockCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "locked-materialize" {
		if err := lockedMaterializeCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "source-fetch" {
		if err := liveFetchCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "srs-build" {
		if err := srsCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "GeoSite SRS:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "mrs-build" {
		if err := mrsCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "GeoSite MRS:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "dat-inventory" {
		if err := datInventoryCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "dat-assertions" {
		if err := datAssertionsCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "delivery" {
		if err := deliveryCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "format-verify-assets" {
		if err := formatVerifyCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "attribution" {
		if err := attributionCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "asn-discovery" {
		if err := asnDiscoveryCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 8 && os.Args[1] == "project-release" {
		if err := projectRelease(os.Args[2], os.Args[3], os.Args[4], os.Args[5], os.Args[6], os.Args[7]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 4 && os.Args[1] == "research-feed" {
		cats, err := decode(os.Args[2])
		if err != nil {
			panic(err)
		}
		ru, ok := cats["CATEGORY-RU"]
		if !ok {
			panic("research feed missing category-ru")
		}
		seen := map[string]bool{}
		for _, names := range []map[string]bool{ru.roots, ru.full} {
			for name := range names {
				if validDiscoveryDomain(name) && !compactDiscoveryTarget(name) && !excludedDiscoveryPolicy(name) {
					seen[name] = true
				}
			}
		}
		out := make([]string, 0, len(seen))
		for name := range seen {
			out = append(out, name)
		}
		sort.Strings(out)
		if err := os.WriteFile(os.Args[3], []byte(strings.Join(out, "\n")+"\n"), 0644); err != nil {
			panic(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "run-py-tests" {
		if err := runPyTestsCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "state-persist" {
		if err := statePersistCLICommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "p03-state-replay" {
		if err := p03StateReplayCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "publish-weekly-review" {
		if err := publishWeeklyReviewCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "auto-promotion" {
		if err := autoPromotionCLICommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "maintenance-prs" {
		if err := maintenancePRsCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "maintenance-rehearse" {
		if err := maintenanceRehearseCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 5 && os.Args[1] == "promotion-check" {
		if err := checkPromotion(os.Args[2], os.Args[3], os.Args[4]); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && (os.Args[1] == "release-check" || os.Args[1] == "release-check-live") {
		if len(os.Args) != 8 {
			fmt.Fprintln(os.Stderr, "usage: geosite-delta release-check rolling.dat locked.dat candidate.dat report.md approvals.txt decisions.tsv")
			os.Exit(2)
		}
		check := checkRelease
		if os.Args[1] == "release-check-live" {
			check = checkLiveRelease
		}
		outcome := gateOutcome(os.Args[1], check(os.Args[2:]))
		// Diagnostic only. The existing exit code remains the gate contract.
		payload, err := json.Marshal(outcome)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
		fmt.Printf("SEMANTIC_GATE_RESULT %s\n", payload)
		if outcome.ExitCode != 0 {
			fmt.Fprintln(os.Stderr, outcome.Prefix, outcome.Reason)
			os.Exit(outcome.ExitCode)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "discovery-review" {
		if len(os.Args) != 6 && len(os.Args) != 7 {
			fmt.Fprintln(os.Stderr, "usage: geosite-delta discovery-review evidence.tsv candidate.dat decisions.tsv report.md [queue.tsv]")
			os.Exit(2)
		}
		if err := discoveryReport(os.Args[2], os.Args[3], os.Args[4], os.Args[5], os.Args[6:]...); err != nil {
			panic(err)
		}
		return
	}
	if len(os.Args) == 6 && os.Args[1] == "discovery-inventory" {
		if err := pendingDiscoveryInventory(os.Args[2], os.Args[3], os.Args[4], os.Args[5]); err != nil {
			panic(err)
		}
		return
	}
	if len(os.Args) != 4 && len(os.Args) != 5 && len(os.Args) != 8 {
		fmt.Fprintln(os.Stderr, "usage: geosite-delta release.dat candidate.dat report.md [approved-effective-RU.txt | external-candidates.json external-review.md decisions.tsv approved-effective-RU.txt]")
		os.Exit(2)
	}
	old, err := decode(os.Args[1])
	if err != nil {
		panic(err)
	}
	now, err := decode(os.Args[2])
	if err != nil {
		panic(err)
	}
	addedRU, lostRU, changedNonRU, err := writeSemanticDelta(os.Args[3], old, now)
	if err != nil {
		panic(err)
	}
	if err := verifyCategoryTransition(old, now, addedRU, lostRU, changedNonRU); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
	if len(os.Args) == 5 {
		if err := verifyReviewedAdditions(os.Args[4], addedRU, now["RU"]); err != nil {
			handleReviewedAdditionsError(err)
		}
	}
	if len(os.Args) == 8 {
		if err := reportExternalCandidates(os.Args[4], os.Args[5], os.Args[6], now); err != nil {
			panic(err)
		}
		if err := verifyReviewedAdditions(os.Args[7], addedRU, now["RU"]); err != nil {
			handleReviewedAdditionsError(err)
		}
	}
}

func handleReviewedAdditionsError(err error) {
	var pending *pendingRUReview
	if errors.As(err, &pending) {
		fmt.Fprintf(os.Stderr, "PENDING_RU_REVIEW: %v\n", pending)
		os.Exit(3)
	}
	fmt.Fprintln(os.Stderr, "ERROR:", err)
	os.Exit(1)
}
