package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
)

type candidateTriageStateDomain struct {
	QuarantineStatus         string `json:"quarantine_status"`
	LastStatus               string `json:"last_status"`
	VPNSuspended             bool   `json:"vpn_suspended"`
	ConsecutiveSuccessCycles int    `json:"consecutive_success_cycles"`
	ConsecutiveFailureCycles int    `json:"consecutive_failure_cycles"`
	EligibilityReason        string `json:"eligibility_reason"`
	SuccessReceipts          []struct {
		Reasons []string `json:"reasons"`
	} `json:"success_receipts"`
}

type candidateTriageState struct {
	Domains       map[string]candidateTriageStateDomain
	ResearchQueue map[string]bool
}

type candidateTriageOptions struct {
	LocalRU    map[string]bool
	LocalBlock map[string]bool
	DATRU      rules
	DATBlock   rules
	HasDAT     bool
	Reviews    map[string]reviewDecision
	Denylist   []string
	State      *candidateTriageState
}

type candidateTriageResult struct {
	Domain        string
	PrimarySource string
	PriorityTier  discoverySourceTier
	Reason        string
	Detail        string
}

func readCandidateTriageState(path string) (*candidateTriageState, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	type envelopeDoc struct {
		Encoding string `json:"encoding"`
		State    struct {
			Domains       map[string]candidateTriageStateDomain `json:"domains"`
			ResearchQueue map[string]json.RawMessage            `json:"research_queue"`
		} `json:"state"`
		Domains       map[string]candidateTriageStateDomain `json:"domains"`
		ResearchQueue map[string]json.RawMessage            `json:"research_queue"`
	}
	var env envelopeDoc
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("invalid domain verification state: %w", err)
	}
	domains := env.Domains
	rq := env.ResearchQueue
	if domains == nil && (env.Encoding == stateCodecEncoding || env.State.Domains != nil) {
		domains = env.State.Domains
		rq = env.State.ResearchQueue
	}
	if domains == nil {
		return nil, fmt.Errorf("invalid domain verification state: missing domains map")
	}
	out := &candidateTriageState{
		Domains:       make(map[string]candidateTriageStateDomain, len(domains)),
		ResearchQueue: make(map[string]bool, len(rq)),
	}
	for host, dom := range domains {
		out.Domains[strings.ToLower(strings.TrimSuffix(host, "."))] = dom
	}
	for host := range rq {
		out.ResearchQueue[strings.ToLower(strings.TrimSuffix(host, "."))] = true
	}
	return out, nil
}

func triageCandidateReason(row discoveredDomainRow, opts candidateTriageOptions) (string, string) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(row.Domain), "."))
	var (
		stateDom candidateTriageStateDomain
		inState  bool
		inRQ     bool
	)
	if opts.State != nil {
		stateDom, inState = opts.State.Domains[host]
		inRQ = opts.State.ResearchQueue[host]
	}

	if inState && strings.EqualFold(stateDom.QuarantineStatus, "promoted") {
		return "already_promoted_stale_queue", "quarantine_status=promoted"
	}
	if candidateRuleBlocked(host, opts.LocalRU) || (opts.HasDAT && covered(opts.DATRU, host, false)) {
		return "already_covered_ru", "covered by RU rules"
	}
	if candidateRuleBlocked(host, opts.LocalBlock) || (opts.HasDAT && covered(opts.DATBlock, host, false)) {
		return "blocked_policy", "covered by BLOCK rules"
	}
	if rev, ok := opts.Reviews[host]; ok {
		switch rev.status {
		case "reject":
			return "review_reject", rev.rationale
		case "hold":
			return "review_hold", rev.rationale
		}
	}
	if asnDenied(host, opts.Denylist) {
		return "shared_infra_denylist", "matched shared infrastructure denylist"
	}
	if compactDiscoveryTarget(host) || excludedDiscoveryPolicy(host) {
		return "retired_or_policy_excluded", "compact root or excluded policy"
	}
	if candidateNoiseHost(host) {
		return "non_production_host", "non-production prefix or numbered env label"
	}
	if inState {
		qStatus := strings.ToLower(strings.TrimSpace(stateDom.QuarantineStatus))
		last := strings.ToUpper(strings.TrimSpace(stateDom.LastStatus))
		if qStatus == "excluded" {
			return "terminal_state_excluded", "quarantine_status=excluded"
		}
		if qStatus == "evicted" {
			return "terminal_state_evicted", "quarantine_status=evicted"
		}
		if stateDom.VPNSuspended {
			return "vpn_suspended", "vpn_suspended=true"
		}
		if qStatus == "active" && (last == "ALIVE_RU" || last == "INFRA_EXPECTED") {
			hasDirectReason := false
			if len(stateDom.SuccessReceipts) > 0 {
				latest := stateDom.SuccessReceipts[len(stateDom.SuccessReceipts)-1]
				hasDirectReason = len(latest.Reasons) > 0
			}
			if !hasDirectReason {
				return "verified_no_direct_reason", fmt.Sprintf("last=%s succ=%d reasons=none", last, stateDom.ConsecutiveSuccessCycles)
			}
			return "awaiting_promotion_cycles", fmt.Sprintf("last=%s succ=%d", last, stateDom.ConsecutiveSuccessCycles)
		}
		if qStatus == "quarantined" && last != "" {
			return "vpn_probe_" + strings.ToLower(last), fmt.Sprintf("quarantine_status=quarantined last=%s fail=%d", last, stateDom.ConsecutiveFailureCycles)
		}
		if last != "" {
			return "state_" + strings.ToLower(last), fmt.Sprintf("quarantine_status=%s last=%s", qStatus, last)
		}
		return "state_unclassified_" + qStatus, "state entry without last_status"
	}
	if inRQ {
		return "pending_initial_vpn_measurement", "present in state.research_queue"
	}
	if strings.TrimSpace(row.Signals) == "external_import" && strings.TrimSpace(row.ASNs) == "" {
		return "diagnostic_external_import_no_direct_reason", "no CORE_CORPORATE ASN or direct promotion proof"
	}
	return "awaiting_state_intake", "not yet present in verification state"
}

func triageCandidateQueue(rows []discoveredDomainRow, opts candidateTriageOptions) ([]candidateTriageResult, map[string]int, error) {
	results := make([]candidateTriageResult, 0, len(rows))
	counts := make(map[string]int)
	for _, row := range rows {
		src, tier := discoveryRowPrimarySource(row)
		reason, detail := triageCandidateReason(row, opts)
		if strings.TrimSpace(reason) == "" {
			return nil, nil, fmt.Errorf("candidate %q produced empty triage reason", row.Domain)
		}
		results = append(results, candidateTriageResult{
			Domain:        row.Domain,
			PrimarySource: src,
			PriorityTier:  tier,
			Reason:        reason,
			Detail:        detail,
		})
		counts[reason]++
	}
	sort.Slice(results, func(i, j int) bool {
		if results[i].PriorityTier != results[j].PriorityTier {
			return results[i].PriorityTier < results[j].PriorityTier
		}
		if results[i].Reason != results[j].Reason {
			return results[i].Reason < results[j].Reason
		}
		return results[i].Domain < results[j].Domain
	})
	return results, counts, nil
}

func triageCandidatesCommand(args []string) error {
	fs := flag.NewFlagSet("triage-candidates", flag.ContinueOnError)
	queuePath := fs.String("queue", "data/research-queue.tsv", "discovery TSV queue to triage")
	datPath := fs.String("dat", "", "optional compiled GeoSite DAT")
	reviewsPath := fs.String("reviews", "data/v11-external-domain-review.tsv", "optional review decisions TSV")
	denyPath := fs.String("denylist", "data/shared-infra-denylist.txt", "optional shared infrastructure denylist")
	localRUPath := fs.String("local-ru", "local/ru.txt", "optional local/ru.txt rules")
	localBlockPath := fs.String("local-block", "local/block.txt", "optional local/block.txt rules")
	statePath := fs.String("state", "", "optional domain-verification-state.json (v1/v2 or v3 envelope)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("usage: triage-candidates [-queue FILE.tsv] [-state FILE.json] [options]")
	}
	rows, err := readDiscoveryTSV(*queuePath)
	if err != nil {
		return err
	}
	var opts candidateTriageOptions
	if *datPath != "" {
		cats, err := decode(*datPath)
		if err != nil {
			return err
		}
		opts.DATRU = cats["RU"]
		opts.DATBlock = cats["BLOCK"]
		opts.HasDAT = true
	}
	if *reviewsPath != "" {
		if _, err := os.Stat(*reviewsPath); err == nil {
			opts.Reviews, err = loadReviewDecisions(*reviewsPath)
			if err != nil {
				return err
			}
		}
	}
	if *denyPath != "" {
		if raw, err := os.ReadFile(*denyPath); err == nil {
			opts.Denylist = asnDenylist(string(raw))
		}
	}
	if *localRUPath != "" {
		opts.LocalRU, err = readCandidateRules(*localRUPath)
		if err != nil {
			return err
		}
	}
	if *localBlockPath != "" {
		opts.LocalBlock, err = readCandidateRules(*localBlockPath)
		if err != nil {
			return err
		}
	}
	if *statePath != "" {
		opts.State, err = readCandidateTriageState(*statePath)
		if err != nil {
			return err
		}
	}
	results, counts, err := triageCandidateQueue(rows, opts)
	if err != nil {
		return err
	}
	tierCounts := make(map[discoverySourceTier]int)
	for _, r := range results {
		tierCounts[r.PriorityTier]++
	}
	fmt.Printf("TRIAGE_SUMMARY total=%d unclassified=0\n", len(results))
	var reasons []string
	for k := range counts {
		reasons = append(reasons, k)
	}
	sort.Slice(reasons, func(i, j int) bool {
		if counts[reasons[i]] != counts[reasons[j]] {
			return counts[reasons[i]] > counts[reasons[j]]
		}
		return reasons[i] < reasons[j]
	})
	for _, k := range reasons {
		fmt.Printf("REASON %s=%d\n", k, counts[k])
	}
	for tier := discoveryTierGeoIPRU; tier <= discoveryTierExternal; tier++ {
		if n := tierCounts[tier]; n > 0 {
			fmt.Printf("TIER %d (%s)=%d\n", tier, discoveryTierName(tier), n)
		}
	}
	return nil
}
