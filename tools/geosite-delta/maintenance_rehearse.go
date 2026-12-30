package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	maintenanceHeader    = "# Geosite RU maintenance dossier\n"
	maintenanceMaxChecks = 4
)

var maintenanceChildLabels = []string{"api", "auth", "cdn", "mail", "update", "www"}
var maintenanceDNSResolvers = []string{"1.1.1.1", "8.8.8.8"}

func loadApprovedRules(path string) (rules, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return rules{}, err
	}
	r := rules{roots: map[string]bool{}, full: map[string]bool{}, opaque: map[string]bool{}}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 || parts[1] == "" {
			return rules{}, fmt.Errorf("invalid approved rule")
		}
		switch parts[0] {
		case "full":
			r.full[parts[1]] = true
		case "domain":
			r.roots[parts[1]] = true
		default:
			return rules{}, fmt.Errorf("invalid approved rule")
		}
	}
	return r, nil
}

func loadReviewedWeeklyHolds(root string) (map[string]bool, error) {
	holds, err := loadReviewedWeeklyHoldsList(root)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(holds))
	for _, h := range holds {
		out[strings.ToLower(h)] = true
	}
	return out, nil
}

func maintenanceWorkflowIdentity() (base, runID, attempt, rollingSHA string, err error) {
	base = os.Getenv("GITHUB_SHA")
	runID = os.Getenv("GITHUB_RUN_ID")
	attempt = os.Getenv("GITHUB_RUN_ATTEMPT")
	rollingSHA = os.Getenv("OFFICIAL_ROLLING_SHA")
	if !stateOIDRe.MatchString(base) || !journalPosInt.MatchString(runID) ||
		!journalPosInt.MatchString(attempt) || !stateSHARe.MatchString(rollingSHA) {
		return "", "", "", "", fmt.Errorf("invalid maintenance workflow identity")
	}
	return base, runID, attempt, rollingSHA, nil
}

func maintenanceProvenance(cycle map[string]any) map[string]any {
	reasonsSet := map[string]bool{}
	for _, r := range vpnAdmissionList(cycle["reasons"]) {
		if s := journalString(r); s != "" {
			reasonsSet[s] = true
		}
	}
	reasons := make([]string, 0, len(reasonsSet))
	for r := range reasonsSet {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)

	cKey := journalString(cycle["cycle_key"])
	if cKey == "" {
		cKey = journalString(cycle["week_key"])
	}
	res := map[string]any{
		"run_id":     vpnAdmissionText(cycle["run_id"]),
		"source_sha": journalString(cycle["source_sha"]),
		"cycle":      cKey,
		"verdict":    journalString(cycle["verdict"]),
		"reasons":    reasons,
		"asns":       []any{},
	}
	if b, _ := cycle["manual_hold"].(bool); b {
		res["manual_hold"] = true
	}
	asnsMap := journalObject(cycle["asns"])
	asnKeys := make([]string, 0, len(asnsMap))
	for k := range asnsMap {
		asnKeys = append(asnKeys, k)
	}
	sort.Slice(asnKeys, func(i, j int) bool {
		ai, _ := strconv.Atoi(asnKeys[i])
		aj, _ := strconv.Atoi(asnKeys[j])
		return ai < aj
	})
	asnsOut := make([]any, 0, len(asnKeys))
	for _, k := range asnKeys {
		proof := journalObject(asnsMap[k])
		item := map[string]any{
			"asn":             k,
			"evidence_sha256": journalString(proof["sha256"]),
		}
		if pk := journalObject(proof["parking"]); pk != nil && journalString(cycle["verdict"]) == "PARKED" {
			item["signal_categories"] = pk["categories"]
			item["fingerprints"] = pk["fingerprints"]
			item["registry_sha256"] = pk["registry_sha256"]
		}
		if sc, ok := proof["service_closed"]; ok {
			item["service_closed"] = sc
		}
		asnsOut = append(asnsOut, item)
	}
	res["asns"] = asnsOut
	if research := journalObject(cycle["research"]); research != nil {
		res["research_sha256"] = sha256CanonicalJSON(research)
	}
	if snap := journalObject(cycle["core_snapshot"]); snap != nil {
		res["core_snapshot_sha256"] = sha256CanonicalJSON(snap)
	}
	return res
}

func maintenanceKnownNames(state map[string]any, cats map[string]rules, approved rules, reviews map[string]reviewDecision, official map[string]any) map[string]bool {
	names := map[string]bool{}
	for h := range journalObject(state["domains"]) {
		names[strings.ToLower(h)] = true
	}
	for h := range journalObject(state["research_queue"]) {
		names[strings.ToLower(h)] = true
	}
	for h := range reviews {
		names[strings.ToLower(h)] = true
	}
	for _, r := range cats {
		for h := range r.roots {
			names[strings.ToLower(h)] = true
		}
		for h := range r.full {
			names[strings.ToLower(h)] = true
		}
	}
	for h := range approved.roots {
		names[strings.ToLower(h)] = true
	}
	for h := range approved.full {
		names[strings.ToLower(h)] = true
	}
	for _, cRaw := range vpnAdmissionList(official["candidates"]) {
		if h := journalString(journalObject(cRaw)["host"]); h != "" {
			names[strings.ToLower(h)] = true
		}
	}
	for _, hRaw := range vpnAdmissionList(official["observed_hosts"]) {
		if h := journalString(hRaw); h != "" {
			names[strings.ToLower(h)] = true
		}
	}
	return names
}

func maintenancePSLResolvers(hosts map[string]bool) (func(string) string, func(string) bool, error) {
	list := make([]string, 0, len(hosts))
	for h := range hosts {
		list = append(list, h)
	}
	rows, err := registrationPSLResolveAll(list)
	if err != nil {
		return nil, nil, err
	}
	missing := []string{}
	for _, rec := range rows {
		if rec.Root != nil && *rec.Root != "" {
			if _, ok := rows[*rec.Root]; !ok {
				missing = append(missing, *rec.Root)
			}
		}
	}
	if len(missing) > 0 {
		extra, err := registrationPSLResolveAll(missing)
		if err != nil {
			return nil, nil, err
		}
		for k, v := range extra {
			rows[k] = v
		}
	}
	return func(h string) string {
			if rows[h].Root != nil {
				return *rows[h].Root
			}
			return ""
		},
		func(r string) bool { return rows[r].SharedZone }, nil
}

func maintenanceAbsentChildren(host string, rows []registrationRow) bool {
	expected := map[string]bool{}
	for _, lbl := range maintenanceChildLabels {
		for _, srv := range maintenanceDNSResolvers {
			expected[lbl+"."+host+"|"+srv] = true
		}
	}
	if len(rows) != len(expected) {
		return false
	}
	seen := map[string]bool{}
	for _, r := range rows {
		h, _ := r["host"].(string)
		res, _ := r["resolver"].(string)
		st, _ := r["status"].(string)
		if st != "nxdomain_soa" {
			return false
		}
		seen[h+"|"+res] = true
	}
	return len(seen) == len(expected)
}

func maintenanceParkingDossier(
	state map[string]any,
	cats map[string]rules,
	approved rules,
	reviews map[string]reviewDecision,
	banned map[string]bool,
	names map[string]bool,
	cycle string,
	rootFor func(string) string,
	scopeChecker func([]string) map[string]map[string]any,
	childChecker func(string) []registrationRow,
	golden map[string]bool,
) ([]map[string]any, []map[string]any) {
	candidates := []map[string]any{}
	holds := []map[string]any{}
	type pendItem struct {
		host string
		row  map[string]any
		item map[string]any
	}
	pending := []pendItem{}
	ru := cats["RU"]
	domains := journalObject(state["domains"])
	hosts := make([]string, 0, len(domains))
	for h := range domains {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	for _, host := range hosts {
		row := journalObject(domains[host])
		if row == nil {
			continue
		}
		prohibited := vpnAdmissionList(row["prohibited_receipts"])
		parkingRecs := vpnAdmissionList(row["parking_receipts"])
		manualRev, _ := row["manual_removal_review"].(bool)
		hasProhibited := false
		for _, pRaw := range prohibited {
			v := journalString(journalObject(pRaw)["verdict"])
			if v == "PARKED" || v == "SERVICE_CLOSED" {
				hasProhibited = true
				break
			}
		}
		if !manualRev && len(parkingRecs) == 0 && !hasProhibited {
			continue
		}
		item := map[string]any{
			"host":                host,
			"last_status":         journalString(row["last_status"]),
			"evidence_kind":       "PARKED",
			"closure_receipts":    []any{},
			"state_row_sha256":    sha256CanonicalJSON(row),
			"decision":            "hold",
			"prohibited_receipts": []any{},
		}
		reason := ""
		if journalString(row["last_status"]) != "PARKED" {
			reason = "service_closed_or_other_prohibited_without_current_verified_receipt"
		} else if journalString(row["quarantine_status"]) != "ready_for_parked_exclusion" ||
			row["parking_shadow_only"] != true || len(parkingRecs) == 0 ||
			journalString(row["cycle_key"]) != cycle {
			reason = "need_current_verified_parking_receipt"
		}
		if reason != "" {
			item["reason"] = reason
			holds = append(holds, item)
			continue
		}
		if !statePublished(row) || journalString(row["rule_type"]) != "domain:" || !ru.roots[host] {
			reason = "not_a_published_suffix_for_parked_go"
		} else if !approved.roots[host] || rootFor(host) != host {
			reason = "unapproved_or_non_apex_scope"
		} else if compactDiscoveryTarget(host) || !vpnValidHost(host) || reviews[host].status != "" || autoPromoOverlaps(host, cats, reviews, banned) {
			reason = "protected_or_reviewed_scope"
		} else {
			for g := range golden {
				if g == host || strings.HasSuffix(g, "."+host) {
					reason = "protected_or_reviewed_scope"
					break
				}
			}
			if reason == "" {
				for r := range ru.roots {
					if host != r && strings.HasSuffix(host, "."+r) {
						reason = "covered_by_parent_suffix"
						break
					}
				}
			}
			if reason == "" {
				var children []string
				for n := range names {
					if strings.HasSuffix(n, "."+host) {
						children = append(children, n)
					}
				}
				sort.Strings(children)
				if len(children) > 0 {
					item["known_descendants"] = children
					reason = "known_descendants_require_independent_review"
				}
			}
		}
		if reason != "" {
			item["reason"] = reason
			holds = append(holds, item)
			continue
		}
		cycles := make([]any, 0, len(parkingRecs))
		for _, cRaw := range parkingRecs {
			cycles = append(cycles, maintenanceProvenance(journalObject(cRaw)))
		}
		item["cycles"] = cycles
		pending = append(pending, pendItem{host: host, row: row, item: item})
	}

	selected := pending
	if len(selected) > maintenanceMaxChecks {
		selected = selected[:maintenanceMaxChecks]
	}
	var regs map[string]map[string]any
	if len(selected) > 0 && scopeChecker != nil {
		selHosts := make([]string, len(selected))
		for i, s := range selected {
			selHosts[i] = s.host
		}
		regs = scopeChecker(selHosts)
	}
	for _, p := range pending {
		reg, ok := regs[p.host]
		if !ok {
			p.item["reason"] = "scope_budget_or_missing_registration"
			holds = append(holds, p.item)
			continue
		}
		scope := map[string]any{
			"cycle_key":    cycle,
			"run_id":       p.row["last_run_id"],
			"registration": reg,
		}
		if !journalParkingScopeEvidence(p.host, cycle, vpnAdmissionText(p.row["last_run_id"]), scope) {
			p.item["reason"] = "current_registry_scope_unconfirmed"
			holds = append(holds, p.item)
			continue
		}
		dns := childChecker(p.host)
		p.item["descendant_dns"] = dns
		p.item["registry_scope_sha256"] = sha256CanonicalJSON(scope)
		if !maintenanceAbsentChildren(p.host, dns) {
			p.item["reason"] = "live_or_unconfirmed_standard_descendant"
			holds = append(holds, p.item)
			continue
		}
		p.item["decision"] = "manual_review_only"
		p.item["target"] = "internal/ruretired/parked.go"
		p.item["rule"] = "domain:" + p.host
		p.item["known_descendants"] = []any{}
		p.item["descendant_scope"] = "known inventories plus six standard labels, two public DNS resolvers; not exhaustive"
		candidates = append(candidates, p.item)
	}
	return candidates, holds
}

func maintenanceSuffixDossier(
	cats map[string]rules,
	approved rules,
	reviews map[string]reviewDecision,
	banned map[string]bool,
	promotion map[string]any,
	rootFor func(string) string,
	sharedZone func(string) bool,
	weeklyHolds map[string]bool,
	goldenForbidden []string,
) []map[string]any {
	approvedFull := map[string]bool{}
	for h := range cats["RU"].full {
		if approved.full[h] {
			approvedFull[h] = true
		}
	}
	requested := map[string]bool{}
	for _, pRaw := range vpnAdmissionList(promotion["suffix_proposals"]) {
		if r := journalString(journalObject(pRaw)["rule"]); r != "" {
			requested[r] = true
		}
	}
	result := []map[string]any{}
	for _, row := range autoPromoProposals(approvedFull, cats, reviews, banned, rootFor) {
		rule := journalString(row["rule"])
		if !requested[rule] {
			continue
		}
		root := strings.TrimPrefix(rule, "domain:")
		if autoPromoMatches(root, cats["RU"]) {
			continue
		}
		shared := sharedZone(root)
		conflictSet := map[string]bool{}
		for h := range weeklyHolds {
			if h == root || strings.HasSuffix(h, "."+root) {
				conflictSet[h] = true
			}
		}
		for _, h := range goldenForbidden {
			if h == root || strings.HasSuffix(h, "."+root) {
				conflictSet[h] = true
			}
		}
		conflicts := make([]string, 0, len(conflictSet))
		for h := range conflictSet {
			conflicts = append(conflicts, h)
		}
		sort.Strings(conflicts)
		risk := "ownership_and_shared_tenancy_not_proven"
		if shared {
			risk = "known_private_public_suffix"
		}
		decision := "manual_review_only"
		if len(conflicts) > 0 {
			decision = "hold_protected_scope"
		} else if shared {
			decision = "hold_shared_zone"
		}
		row["shared_zone_risk"] = risk
		row["review_scope_conflicts"] = conflicts
		row["decision"] = decision
		row["required_review"] = []string{"first-party ownership", "shared tenant/CDN scope", "unseen descendants", "semantic floor and protected categories"}
		result = append(result, row)
	}
	return result
}

func maintenanceHoldDossier(state map[string]any, reviews map[string]reviewDecision, cycle string, weeklyHolds map[string]bool) ([]map[string]any, []map[string]any) {
	confirmed := []map[string]any{}
	unconfirmed := []map[string]any{}
	hostSet := map[string]bool{}
	for h := range weeklyHolds {
		hostSet[h] = true
	}
	for h, rev := range reviews {
		if rev.status == "hold" {
			hostSet[h] = true
		}
	}
	hosts := make([]string, 0, len(hostSet))
	for h := range hostSet {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	domains := journalObject(state["domains"])
	cycleDay, _ := time.Parse("2006-01-02", cycle)

	for _, host := range hosts {
		if reviews[host].status == "reject" {
			continue
		}
		origin := "external_review_tsv"
		if weeklyHolds[host] {
			origin = "reviewedWeeklyHeldRoots"
		}
		row := journalObject(domains[host])
		reason := "missing_two_verified_positive_cycles"
		if row != nil && row["source"] == "external_candidate" {
			st := journalString(row["last_status"])
			if st == "ALIVE_RU" || st == "ALIVE_RU_DIRECT_ONLY" {
				ips := stateRowIPs(row, "success_receipts")
				okStreak := journalAdmissionRequest("evidence-streak", map[string]any{
					"row":        row,
					"key":        "success_receipts",
					"count":      json.Number("2"),
					"interval":   json.Number("1"),
					"allowed":    []any{"ALIVE_RU", "ALIVE_RU_DIRECT_ONLY"},
					"positive":   true,
					"daily":      true,
					"public_ips": toAnySlice(ips),
				})
				if okStreak == true {
					recs := vpnAdmissionList(row["success_receipts"])
					allManual := len(recs) > 0
					for _, rRaw := range recs {
						rc := journalObject(rRaw)
						if rc["manual_hold"] != true || len(vpnAdmissionList(rc["reasons"])) != 0 {
							allManual = false
							break
						}
					}
					if allManual {
						rowDay, err := time.Parse("2006-01-02", journalString(row["cycle_key"]))
						age := int(cycleDay.Sub(rowDay).Hours() / 24)
						if err == nil && age >= 0 && age <= 30 {
							firstObs := map[string]any{}
							for _, k := range []string{"first_seen_at", "first_source", "first_seen_quality"} {
								if v, ok := row[k]; ok {
									firstObs[k] = v
								}
							}
							cycles := make([]any, 0, len(recs))
							for _, rRaw := range recs {
								cycles = append(cycles, maintenanceProvenance(journalObject(rRaw)))
							}
							confirmed = append(confirmed, map[string]any{
								"host":              host,
								"review_origin":     origin,
								"decision":          "hold_remains_manual",
								"evidence_age_days": age,
								"first_observation": firstObs,
								"cycles":            cycles,
								"state_row_sha256":  sha256CanonicalJSON(row),
								"note":              "Verified availability is not ownership or DIRECT authorization.",
							})
							continue
						}
						reason = "stale_positive_evidence"
					}
				}
			}
		}
		unconfirmed = append(unconfirmed, map[string]any{
			"host":          host,
			"review_origin": origin,
			"reason":        reason,
		})
	}
	return confirmed, unconfirmed
}

func maintenanceMarkdown(dossier map[string]any) (string, error) {
	lines := []string{
		strings.TrimRight(maintenanceHeader, "\n"),
		"",
		"Report only. No rules, exclusions, State, floor or release are changed.",
		"Merging this report does not approve a rule. Use the bound evidence directly in a reviewed policy PR; no report-only PR is required.",
		"Known-descendant and DNS checks are bounded; absence of all possible children is not asserted.",
		"",
	}
	if prov := journalObject(dossier["input_provenance"]); prov != nil && journalString(prov["mode"]) == "read_only_pr_rehearsal" {
		lines = append(lines, "READ-ONLY REHEARSAL \u2014 synthetic State; not scheduled evidence.", "")
	}
	sections := []struct {
		key   string
		title string
	}{
		{"parking_candidates", "PARKED suffix candidates"},
		{"parking_holds", "Parking and closure holds"},
		{"service_closed", "SERVICE_CLOSED evidence contract"},
		{"suffix_proposals", "Approved Full to suffix proposals (5+)"},
		{"weekly_hold_confirmed", "Confirmed weekly HOLD availability"},
		{"weekly_hold_pending", "Unconfirmed weekly HOLD"},
		{"official_endpoint_candidates", "Official endpoint research"},
		{"official_source_health", "Source health"},
		{"input_provenance", "Input provenance"},
	}
	fence := "```"
	for _, s := range sections {
		val := dossier[s.key]
		if list, ok := val.([]map[string]any); ok {
			lines = append(lines, fmt.Sprintf("## %s (%d)", s.title, len(list)), "")
			if len(list) == 0 {
				lines = append(lines, "None.", "")
				continue
			}
		} else if list, ok := val.([]any); ok {
			lines = append(lines, fmt.Sprintf("## %s (%d)", s.title, len(list)), "")
			if len(list) == 0 {
				lines = append(lines, "None.", "")
				continue
			}
		} else {
			lines = append(lines, "## "+s.title, "")
		}
		raw, err := json.MarshalIndent(val, "", "  ")
		if err != nil {
			return "", err
		}
		safe := strings.ReplaceAll(string(raw), "`", `\u0060`)
		lines = append(lines, fence+"json", safe, fence, "")
	}
	report := strings.Join(lines, "\n")
	if len(report) > reviewMaxReportBytes {
		return "", fmt.Errorf("maintenance dossier exceeds report limit")
	}
	return report, nil
}

func maintenanceReceiptMatchesIdentity(receipt map[string]any, base, runID, attempt, event string) bool {
	version, valid := vpnEvidenceInt(receipt["evidence_contract"])
	return receipt["receipt_version"] == json.Number("2") &&
		valid && version == vpnEvidenceVersion &&
		journalString(receipt["cycle_kind"]) == "daily" &&
		journalString(receipt["event"]) == event &&
		journalString(receipt["base"]) == base &&
		vpnAdmissionText(receipt["run"]) == runID &&
		vpnAdmissionText(receipt["attempt"]) == attempt
}

func maintenanceLoadBoundDossier(quarantineDir, promotionDir, officialPath, base, runID, attempt, officialRollingSHA, event string) (map[string]any, error) {
	rcptRaw, err := os.ReadFile(filepath.Join(quarantineDir, "receipt.json"))
	if err != nil {
		return nil, err
	}
	receipt, err := stateParseRaw(rcptRaw)
	if err != nil {
		return nil, err
	}
	stateRaw, err := os.ReadFile(filepath.Join(quarantineDir, "state.json"))
	if err != nil {
		return nil, err
	}
	promoRaw, err := os.ReadFile(filepath.Join(promotionDir, "auto-promotion.json"))
	if err != nil {
		return nil, err
	}
	promotion, err := stateParseRaw(promoRaw)
	if err != nil {
		return nil, err
	}
	officialRaw, err := os.ReadFile(officialPath)
	if err != nil {
		return nil, err
	}
	official, err := stateParseRaw(officialRaw)
	if err != nil {
		return nil, err
	}
	rollingPath := filepath.Join(promotionDir, "maintenance-rolling.dat")
	rollingBytes, err := os.ReadFile(rollingPath)
	if err != nil {
		return nil, err
	}
	rollingSum := sha256.Sum256(rollingBytes)
	stateSum := sha256.Sum256(stateRaw)

	state, err := stateReadLogical(stateRaw)
	if err != nil {
		return nil, err
	}
	cycle := journalString(receipt["cycle"])
	dayT, dayErr := time.Parse("2006-01-02", cycle)
	if !maintenanceReceiptMatchesIdentity(receipt, base, runID, attempt, event) ||
		hex.EncodeToString(stateSum[:]) != journalString(receipt["sha256"]) ||
		state["schema_version"] != json.Number("2") ||
		journalString(journalObject(state["daily_plan"])["cycle_key"]) != cycle ||
		dayErr != nil || dayT.Format("2006-01-02") != cycle ||
		promotion["schema_version"] != json.Number("1") ||
		journalString(promotion["base_main"]) != base ||
		journalString(promotion["source_sha"]) != base ||
		vpnAdmissionText(promotion["source_run"]) != runID ||
		vpnAdmissionText(promotion["source_attempt"]) != attempt ||
		journalString(promotion["cycle_key"]) != cycle ||
		!stateOIDRe.MatchString(journalString(promotion["state_tip"])) ||
		journalString(promotion["state_sha256"]) != sha256CanonicalJSON(state) ||
		journalString(promotion["rolling_sha256"]) != hex.EncodeToString(rollingSum[:]) {
		return nil, fmt.Errorf("unbound maintenance input")
	}

	regRaw, err := os.ReadFile("data/official-endpoint-sources.json")
	if err != nil {
		return nil, err
	}
	reg, err := officialRegistry(regRaw)
	if err != nil {
		return nil, err
	}
	if _, err := validateOfficialReport(officialRaw, officialIdentity{
		Base:    base,
		Run:     runID,
		Attempt: attempt,
		Event:   event,
		Rolling: officialRollingSHA,
	}, reg); err != nil {
		return nil, err
	}

	cats, err := decode(rollingPath)
	if err != nil {
		return nil, err
	}
	if err := checkPublishedCategories(cats); err != nil {
		return nil, fmt.Errorf("unexpected DAT category inventory: %w", err)
	}
	approved, err := loadApprovedRules("data/v11-approved-effective-ru.txt")
	if err != nil {
		return nil, err
	}
	reviews, err := loadReviewDecisions("data/v11-external-domain-review.tsv")
	if err != nil {
		return nil, err
	}
	banned, err := loadExcludedNames(".")
	if err != nil {
		return nil, err
	}
	assertions, err := loadRoutingAssertionsFile("tests/routing_assertions.yaml")
	if err != nil {
		return nil, err
	}
	weeklyHolds, err := loadReviewedWeeklyHolds(".")
	if err != nil {
		return nil, err
	}

	names := maintenanceKnownNames(state, cats, approved, reviews, official)
	for h := range weeklyHolds {
		names[h] = true
	}
	pslHosts := map[string]bool{}
	for h := range names {
		pslHosts[h] = true
	}
	for _, pRaw := range vpnAdmissionList(promotion["suffix_proposals"]) {
		if r := journalString(journalObject(pRaw)["rule"]); strings.HasPrefix(r, "domain:") {
			pslHosts[strings.TrimPrefix(r, "domain:")] = true
		}
	}
	rootFor, sharedZone, err := maintenancePSLResolvers(pslHosts)
	if err != nil {
		return nil, err
	}

	goldenSet := map[string]bool{}
	for _, g := range assertions.MustMatchRU {
		goldenSet[g] = true
	}
	for h := range weeklyHolds {
		goldenSet[h] = true
	}

	scopeChecker := func(hosts []string) map[string]map[string]any {
		if event != "schedule" {
			return nil
		}
		return statePersistRunRegBatch(hosts, true, 100)
	}
	childChecker := func(host string) []registrationRow {
		if event != "schedule" {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		counts := registrationCounts{}
		return registrationChildren(ctx, host, func(ctx context.Context, srv, name string) (dnsmessage.Message, error) {
			return registrationDNSExchange(ctx, srv+":53", name, dnsmessage.TypeA, true, 5*time.Second, counts)
		})
	}

	parked, parkingHolds := maintenanceParkingDossier(state, cats, approved, reviews, banned, names, cycle, rootFor, scopeChecker, childChecker, goldenSet)
	confirmed, holdPending := maintenanceHoldDossier(state, reviews, cycle, weeklyHolds)

	// Filter official candidates through officialLevel0.
	polCats := map[string]officialCategory{}
	for cat, r := range cats {
		full := make([]string, 0, len(r.full))
		for h := range r.full {
			full = append(full, h)
		}
		suf := make([]string, 0, len(r.roots))
		for h := range r.roots {
			suf = append(suf, h)
		}
		polCats[cat] = officialCategory{Full: full, Suffix: suf}
	}
	polRevs := map[string]string{}
	for h, rev := range reviews {
		polRevs[h] = rev.status
	}
	polBanned := make([]string, 0, len(banned))
	for h := range banned {
		polBanned = append(polBanned, h)
	}
	polHolds := make([]string, 0, len(weeklyHolds))
	for h := range weeklyHolds {
		polHolds = append(polHolds, h)
	}
	level0, err := officialLevel0(officialPolicy{
		Categories: polCats,
		Reviews:    polRevs,
		Banned:     polBanned,
		Holds:      polHolds,
	})
	if err != nil {
		return nil, err
	}
	endpoints := []any{}
	for _, cRaw := range vpnAdmissionList(official["candidates"]) {
		c := journalObject(cRaw)
		if level0(journalString(c["host"])) == "" {
			endpoints = append(endpoints, c)
		}
	}

	parkedCands := []map[string]any{}
	closedCands := []map[string]any{}
	for _, p := range parked {
		if p["evidence_kind"] == "SERVICE_CLOSED" {
			closedCands = append(closedCands, p)
		} else {
			parkedCands = append(parkedCands, p)
		}
	}
	modeLabel := "read_only_pr_rehearsal"
	if event == "schedule" {
		modeLabel = "scheduled"
	}
	return map[string]any{
		"schema_version":           1,
		"production_authorization": false,
		"parking_candidates":       parkedCands,
		"parking_holds":            parkingHolds,
		"service_closed": map[string]any{
			"candidates": closedCands,
			"status":     "report_only_typed_closure_receipts",
			"note":       "One scheduled cycle with verified exact HTTPS 410, explicit shutdown text and independent strong DNS fingerprints on each of two RU ASNs; production verdict remains UNKNOWN.",
		},
		"suffix_proposals":             maintenanceSuffixDossier(cats, approved, reviews, banned, promotion, rootFor, sharedZone, weeklyHolds, assertions.MustNotMatchRU),
		"weekly_hold_confirmed":        confirmed,
		"weekly_hold_pending":          holdPending,
		"official_endpoint_candidates": endpoints,
		"official_source_health":       official["sources"],
		"input_provenance": map[string]any{
			"base_main":               base,
			"state_sha256":            promotion["state_sha256"],
			"state_tip":               promotion["state_tip"],
			"rolling_sha256":          promotion["rolling_sha256"],
			"official_rolling_sha256": official["rolling_sha256"],
			"cycle":                   cycle,
			"run_id":                  runID,
			"attempt":                 attempt,
			"mode":                    modeLabel,
		},
	}, nil
}

func maintenancePRsCommand(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: maintenance-prs generate|publish ...")
	}
	switch args[0] {
	case "generate":
		var pos []string
		for i := 1; i < len(args); i++ {
			if args[i] == "--dat-decoder" {
				i++
				continue
			}
			pos = append(pos, args[i])
		}
		if len(pos) != 4 {
			return fmt.Errorf("usage: maintenance-prs generate <quarantine> <promotion> <official.json> <output> [--dat-decoder <bin>]")
		}
		if os.Getenv("GITHUB_EVENT_NAME") != "schedule" || os.Getenv("GITHUB_REF") != "refs/heads/main" {
			return fmt.Errorf("maintenance generation requires main schedule")
		}
		base, runID, attempt, rollingSHA, err := maintenanceWorkflowIdentity()
		if err != nil {
			return err
		}
		dossier, err := maintenanceLoadBoundDossier(pos[0], pos[1], pos[2], base, runID, attempt, rollingSHA, "schedule")
		if err != nil {
			return err
		}
		if err := os.MkdirAll(pos[3], 0755); err != nil {
			return err
		}
		rawJSON, err := json.MarshalIndent(dossier, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(pos[3], "maintenance.json"), append(rawJSON, '\n'), 0644); err != nil {
			return err
		}
		md, err := maintenanceMarkdown(dossier)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(pos[3], "maintenance.md"), []byte(md), 0644)

	case "publish":
		if len(args) != 2 {
			return fmt.Errorf("usage: maintenance-prs publish <maintenance.md>")
		}
		if os.Getenv("GITHUB_REF") != "refs/heads/main" || os.Getenv("GITHUB_EVENT_NAME") != "schedule" {
			return fmt.Errorf("maintenance write is restricted to the main schedule")
		}
		repo := os.Getenv("GITHUB_REPOSITORY")
		workflowSHA := os.Getenv("GITHUB_SHA")
		overrideSHA := os.Getenv("MAINTENANCE_BASE_SHA")
		runID := os.Getenv("GITHUB_RUN_ID")
		if !reviewRepoRe.MatchString(repo) || !reviewRunIDRe.MatchString(runID) {
			return fmt.Errorf("invalid workflow identity")
		}
		base, err := maintenanceResolvePublishBase(workflowSHA, overrideSHA, func(ancestor, descendant string) error {
			_, err := reviewGit(nil, "", true, "merge-base", "--is-ancestor", ancestor, descendant)
			return err
		})
		if err != nil {
			return err
		}
		report, err := reviewReadBounded(args[1])
		if err != nil {
			return err
		}
		if !strings.HasPrefix(report, maintenanceHeader) || strings.Contains(report, "READ-ONLY REHEARSAL") {
			return fmt.Errorf("invalid maintenance report or rehearsal artifact")
		}
		cfg := maintenanceDraftConfig
		if mSHA, err := reviewRemoteSHA("refs/heads/main"); err != nil || mSHA != base {
			return fmt.Errorf("main advanced; report remains an artifact")
		}
		pr, err := reviewLookupPR(repo, cfg)
		if err != nil {
			return err
		}
		tip, err := reviewRemoteSHA(cfg.branchRef())
		if err != nil {
			return err
		}
		if pr != nil && pr.HeadRefOid != tip {
			return fmt.Errorf("maintenance PR and branch out of sync")
		}
		if tip != "" {
			if _, err := reviewRemote(false, "fetch", "--no-tags", "origin", cfg.branchRef()); err != nil {
				return err
			}
			if fh, err := reviewGit(nil, "", true, "rev-parse", "FETCH_HEAD"); err != nil || fh != tip {
				return fmt.Errorf("maintenance branch moved")
			}
			if _, err := reviewReportCommit(tip, cfg); err != nil {
				return err
			}
		}
		repoURL := "https://github.com/" + repo
		var linked string
		if pr != nil {
			linked, err = reviewVerifyBody(repoURL, pr, tip, cfg, func(rep, origRun, cmt string) (string, error) {
				if origRun == "" {
					return "", fmt.Errorf("maintenance draft body contains manual edits")
				}
				return reviewMakeMaintenanceBody(rep, repoURL, origRun, cmt), nil
			})
			if err != nil {
				return err
			}
		}
		commit, err := reviewUpdateBranch(base, tip, report, runID, cfg)
		if err != nil {
			return err
		}
		var url string
		if pr != nil && linked == commit {
			url = pr.URL
		} else {
			orig, err := reviewOriginalRun(commit)
			if err != nil || orig == "" {
				return fmt.Errorf("maintenance report lacks run provenance")
			}
			url, err = reviewFinishDraft(repo, base, pr, commit, reviewMakeMaintenanceBody(report, repoURL, orig, commit), cfg)
			if err != nil {
				return err
			}
		}
		fmt.Println(url)
		return nil
	default:
		return fmt.Errorf("usage: maintenance-prs generate|publish ...")
	}
}

func maintenanceResolvePublishBase(workflowSHA, overrideSHA string, isAncestor func(ancestor, descendant string) error) (string, error) {
	if !stateOIDRe.MatchString(workflowSHA) {
		return "", fmt.Errorf("invalid workflow identity")
	}
	overrideSHA = strings.TrimSpace(overrideSHA)
	if overrideSHA == "" || overrideSHA == workflowSHA {
		return workflowSHA, nil
	}
	if !stateOIDRe.MatchString(overrideSHA) {
		return "", fmt.Errorf("invalid workflow identity")
	}
	if err := isAncestor(workflowSHA, overrideSHA); err != nil {
		return "", fmt.Errorf("maintenance base SHA is not a descendant of GITHUB_SHA")
	}
	return overrideSHA, nil
}

func maintenanceRehearseCommand(args []string) error {
	var pos []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--dat-decoder" {
			i++
			continue
		}
		pos = append(pos, args[i])
	}
	if len(pos) != 3 {
		return fmt.Errorf("usage: maintenance-rehearse <rolling.dat> <official.json> <output-dir> [--dat-decoder <bin>]")
	}
	if os.Getenv("GITHUB_EVENT_NAME") != "pull_request" {
		return fmt.Errorf("rehearsal only in read-only PR")
	}
	base, runID, attempt, expected, err := maintenanceWorkflowIdentity()
	if err != nil {
		return err
	}
	rollingBytes, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	rSum := sha256.Sum256(rollingBytes)
	if hex.EncodeToString(rSum[:]) != expected {
		return fmt.Errorf("wrong rolling anchor")
	}
	cycle := time.Now().UTC().Format("2006-01-02")
	state := map[string]any{
		"schema_version": json.Number("2"),
		"domains":        map[string]any{},
		"daily_plan":     map[string]any{"cycle_key": cycle, "candidates": []any{}},
	}
	encoded, err := stateCodecEncode(state)
	if err != nil {
		return err
	}
	rawState, err := stateCodecCanonical(encoded)
	if err != nil {
		return err
	}
	cats, err := decode(pos[0])
	if err != nil {
		return err
	}
	reviews, err := loadReviewDecisions("data/v11-external-domain-review.tsv")
	if err != nil {
		return err
	}
	banned, err := loadExcludedNames(".")
	if err != nil {
		return err
	}
	assertions, err := loadRoutingAssertionsFile("tests/routing_assertions.yaml")
	if err != nil {
		return err
	}
	pslHosts := map[string]bool{}
	for h := range cats["RU"].full {
		pslHosts[h] = true
	}
	rootFor, _, err := maintenancePSLResolvers(pslHosts)
	if err != nil {
		return err
	}
	promotion, err := autoPromotionPlan(state, cats, reviews, banned, map[string]bool{}, map[string]bool{}, cycle, rootFor, assertions.MustMatchRU, true)
	if err != nil {
		return err
	}
	promotion["base_main"] = base
	promotion["source_sha"] = base
	promotion["source_run"] = runID
	promotion["source_attempt"] = attempt
	promotion["state_tip"] = base
	promotion["state_sha256"] = sha256CanonicalJSON(state)
	promotion["rolling_sha256"] = expected
	promotion["dry_run"] = true

	stSum := sha256.Sum256(rawState)
	receipt := map[string]any{
		"receipt_version":   2,
		"evidence_contract": vpnEvidenceVersion,
		"cycle_kind":        "daily",
		"event":             "pull_request",
		"base":              base,
		"run":               runID,
		"attempt":           attempt,
		"cycle":             cycle,
		"sha256":            hex.EncodeToString(stSum[:]),
	}
	officialRaw, err := os.ReadFile(pos[1])
	if err != nil {
		return err
	}
	official, err := stateParseRaw(officialRaw)
	if err != nil {
		return err
	}

	tmpDir, err := os.MkdirTemp("", "maintenance-rehearsal-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	qDir := filepath.Join(tmpDir, "quarantine")
	pDir := filepath.Join(tmpDir, "promotion")
	if err := os.MkdirAll(qDir, 0755); err != nil {
		return err
	}
	if err := os.MkdirAll(pDir, 0755); err != nil {
		return err
	}
	writeJSON := func(p string, v any) error {
		b, e := json.MarshalIndent(v, "", "  ")
		if e != nil {
			return e
		}
		return os.WriteFile(p, append(b, '\n'), 0644)
	}
	if err := os.WriteFile(filepath.Join(qDir, "state.json"), rawState, 0644); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(qDir, "receipt.json"), receipt); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(pDir, "auto-promotion.json"), promotion); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(pDir, "maintenance-rolling.dat"), rollingBytes, 0644); err != nil {
		return err
	}
	srcPath := filepath.Join(tmpDir, "official.json")
	if err := writeJSON(srcPath, official); err != nil {
		return err
	}

	assemble := func() (map[string]any, error) {
		return maintenanceLoadBoundDossier(qDir, pDir, srcPath, base, runID, attempt, expected, "pull_request")
	}
	result, err := assemble()
	if err != nil {
		return err
	}
	if result["production_authorization"] != false || journalString(journalObject(result["input_provenance"])["mode"]) != "read_only_pr_rehearsal" {
		return fmt.Errorf("rehearsal not report-only")
	}
	// Negative binding tamper checks.
	checkRejected := func(label string, fn func() error) error {
		if err := fn(); err == nil {
			return fmt.Errorf("accepted invalid %s", label)
		}
		fmt.Println("Rejected", label)
		return nil
	}
	if err := checkRejected("production entrypoint on PR", func() error {
		return maintenancePRsCommand([]string{"generate", qDir, pDir, srcPath, filepath.Join(tmpDir, "out-fail")})
	}); err != nil {
		return err
	}
	for _, pair := range [][2]string{{"attempt", "99999999"}, {"base", strings.Repeat("0", 40)}, {"cycle", "2000-01-01"}, {"sha256", strings.Repeat("0", 64)}} {
		bad := map[string]any{}
		for k, v := range receipt {
			bad[k] = v
		}
		bad[pair[0]] = pair[1]
		_ = writeJSON(filepath.Join(qDir, "receipt.json"), bad)
		if err := checkRejected("quarantine "+pair[0], func() error { _, e := assemble(); return e }); err != nil {
			return err
		}
	}
	_ = writeJSON(filepath.Join(qDir, "receipt.json"), receipt)

	for _, pair := range [][2]string{{"source_attempt", "99999999"}, {"state_sha256", strings.Repeat("0", 64)}, {"rolling_sha256", strings.Repeat("0", 64)}} {
		bad := map[string]any{}
		for k, v := range promotion {
			bad[k] = v
		}
		bad[pair[0]] = pair[1]
		_ = writeJSON(filepath.Join(pDir, "auto-promotion.json"), bad)
		if err := checkRejected("promotion "+pair[0], func() error { _, e := assemble(); return e }); err != nil {
			return err
		}
	}
	_ = writeJSON(filepath.Join(pDir, "auto-promotion.json"), promotion)

	for _, pair := range []struct {
		k string
		v any
	}{{"source_run", "99999999"}, {"source_attempt", "99999999"}, {"production_authorization", true}} {
		bad := map[string]any{}
		for k, v := range official {
			bad[k] = v
		}
		bad[pair.k] = pair.v
		_ = writeJSON(srcPath, bad)
		if err := checkRejected("official "+pair.k, func() error { _, e := assemble(); return e }); err != nil {
			return err
		}
	}
	_ = writeJSON(srcPath, official)

	if err := os.MkdirAll(pos[2], 0755); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(pos[2], "maintenance-rehearsal.json"), result); err != nil {
		return err
	}
	md, err := maintenanceMarkdown(result)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(pos[2], "maintenance-rehearsal.md"), []byte(md), 0644); err != nil {
		return err
	}
	sources := vpnAdmissionList(result["official_source_health"])
	endpoints := vpnAdmissionList(result["official_endpoint_candidates"])
	holds, _ := result["weekly_hold_pending"].([]map[string]any)
	props, _ := result["suffix_proposals"].([]map[string]any)
	fmt.Printf("Read-only dossier rehearsal: sources %d endpoints %d pending holds %d suffix proposals %d\n",
		len(sources), len(endpoints), len(holds), len(props))
	for _, rRaw := range endpoints {
		fmt.Println("Dossier research candidate:", journalString(journalObject(rRaw)["rule"]))
	}
	return nil
}
