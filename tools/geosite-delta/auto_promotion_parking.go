package main

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"
)

func autoPromoCapExceeded(promotions, exclusions int, consumed map[string]int) bool {
	return promotions+consumed["promotions"] > autoPromoCap || exclusions+consumed["exclusions"] > autoExcludeCap
}

func parkingRequiredCycles(cycles []any) bool {
	if len(cycles) == 0 {
		return false
	}
	last := journalObject(cycles[len(cycles)-1])
	verdict := last["verdict"]
	return (len(cycles) == 3 && verdict == "PARKED") ||
		(len(cycles) == 1 && verdict == "UNKNOWN") ||
		(len(cycles) == 1 && journalParkingCycleConfirmedExpiration(last))
}

func parkingHasActiveChild(host string, cats map[string]rules, domains map[string]any) bool {
	suffix := "." + host
	for _, r := range cats {
		for sub := range r.full {
			if strings.HasSuffix(sub, suffix) {
				return true
			}
		}
		for sub := range r.roots {
			if strings.HasSuffix(sub, suffix) {
				return true
			}
		}
	}
	for sub, raw := range domains {
		if !strings.HasSuffix(sub, suffix) {
			continue
		}
		row := journalObject(raw)
		qs := journalString(row["quarantine_status"])
		ls := journalString(row["last_status"])
		if qs == "active" || qs == "promoted" || ((ls == "ALIVE_RU" || ls == "INFRA_EXPECTED") && qs != "excluded" && qs != "evicted") {
			return true
		}
	}
	return false
}

func parkingRetirementEntry(host, cycle string, cycles []any, scope any, sources []any) (map[string]any, error) {
	day, err := time.Parse("2006-01-02", cycle)
	if err != nil || day.Year() < 1 || len(cycles) == 0 || !vpnValidHost(host) {
		return nil, fmt.Errorf("invalid parking retirement identity")
	}
	evidence, err := journalLogicalDigest(map[string]any{"cycles": cycles, "scope": scope})
	if err != nil {
		return nil, err
	}
	rule := "full:" + host
	id, err := journalLogicalDigest(map[string]any{"host": host, "rule": rule, "excluded_on": cycle, "evidence_sha256": evidence})
	if err != nil {
		return nil, err
	}
	reason := "confirmed_parked"
	if journalObject(cycles[len(cycles)-1])["verdict"] == "UNKNOWN" {
		reason = "confirmed_service_closed"
	}
	entry := map[string]any{"rule": rule, "reason": reason, "status": "retired", "excluded_on": cycle,
		"next_review_on": day.AddDate(0, 0, 14).Format("2006-01-02"), "evidence_sha256": evidence,
		"operation_id": id, "original_sources": sources, "history": []any{}}
	if err := journalMutationRegistry(map[string]any{"schema_version": 1, "domains": map[string]any{host: entry}}); err != nil {
		return nil, err
	}
	return entry, nil
}

func parkingRecoveryReasons(host string, cycles []any, seeds, traffic map[string]bool) []string {
	if len(cycles) != 2 {
		return nil
	}
	return journalReasonIntersection(journalReasonSet(host, journalObject(cycles[0]), "corporate_audit", seeds, traffic),
		journalReasonSet(host, journalObject(cycles[1]), "corporate_audit", seeds, traffic))
}

// Shadow proposals never enter the operation lists until the scheduled validation
// gate is satisfied. Files and registry are the reconciled base snapshots.
func autoPromoParkingShadow(state map[string]any, cats map[string]rules, reviews map[string]reviewDecision,
	banned, seeds, traffic map[string]bool, cycle, base string, rootFor func(string) string, golden []string,
	reg map[string]any, fingerprints *parkingRegistry, files map[string]any) (map[string]any, map[string]any) {
	retire := map[string]any{"authorization": false, "proposals": []any{}, "holds": []any{}}
	recover := map[string]any{"authorization": false, "proposals": []any{}, "holds": []any{}}
	addHold := func(report map[string]any, host, reason string) {
		report["holds"] = append(report["holds"].([]any), map[string]any{"host": host, "reason": reason})
	}
	domains := journalObject(state["domains"])
	names := make([]string, 0, len(domains))
	for host := range domains {
		names = append(names, host)
	}
	sort.Strings(names)
	for _, host := range names {
		row := journalObject(domains[host])
		if row["quarantine_status"] != "ready_for_parked_exclusion" {
			continue
		}
		cycles := vpnAdmissionList(row["parking_receipts"])
		scope := journalObject(row["parking_scope"])
		rowCycle := journalString(row["cycle_key"])
		reason := ""
		switch {
		case !autoPromoCarryoverCycleAllowed(rowCycle, cycle):
			reason = "parking_stale_cycle"
		case !journalAdmissionPublished(row) || row["parking_shadow_only"] != true || fingerprints == nil || !parkingRequiredCycles(cycles) ||
			!journalLifecycleEvidence("evidence-parking", map[string]any{"host": host, "cycles": cycles, "row": row, "public_ips": journalCollectCyclePublicIPs(cycles)}, fingerprints):
			reason = "parking_missing_current_verified_receipts"
		case row["rule_type"] != "full:":
			reason = "parking_suffix_requires_scope_review"
		default:
			ru := cats["RU"]
			if !ru.full[host] || autoPromoParentCovered(host, ru) {
				reason = "parking_not_exact_published_or_covered_by_parent"
			} else if _, reviewed := reviews[host]; reviewed || parkingBanned(host, banned) || parkingContains(golden, host) {
				reason = "parking_protected_or_reviewed"
			} else if parkingOtherCoverage(host, cats, true) {
				reason = "parking_protected_category"
			} else if rootFor == nil || rootFor(host) == "" {
				reason = "parking_registrable_scope_unknown"
			} else if len(journalMutationConflicts(reg, host)) != 0 {
				reason = "parking_registry_conflict"
			} else if len(cycles) == 1 && parkingHasActiveChild(host, cats, domains) {
				reason = "parking_active_child_service"
			} else if !journalParkingScopeEvidence(host, rowCycle, vpnAdmissionText(row["last_run_id"]), scope) ||
				journalString(journalObject(scope["registration"])["registrable_domain"]) != rootFor(host) {
				reason = "parking_scope_requires_fresh_dns_and_rdap"
			}
		}
		prior := journalObject(journalObject(reg["domains"])[host])
		if reason == "" && prior != nil && prior["status"] == "restored" {
			history := vpnAdmissionList(prior["history"])
			archive := journalObject(state["retirement_archive"])
			if len(history) != 1 || archive[journalString(prior["operation_id"])] == nil ||
				len(cycles) == 0 || journalString(journalObject(cycles[0])["cycle_key"]) <= journalString(journalObject(history[0])["restored_on"]) {
				reason = "parking_requires_new_post_recovery_receipts"
			}
		}
		if reason != "" {
			addHold(retire, host, reason)
			continue
		}
		sources, ok := journalMutationSources(files, host)
		if !ok {
			addHold(retire, host, "parking_missing_original_sources")
			continue
		}
		entry, err := parkingRetirementEntry(host, cycle, cycles, scope, sources)
		digest, digestErr := journalLogicalDigest(row)
		if err != nil || digestErr != nil {
			addHold(retire, host, "parking_invalid_identity")
			continue
		}
		retire["proposals"] = append(retire["proposals"].([]any), map[string]any{"host": host, "rule": "full:" + host,
			"state_row_sha256": digest, "cycles": cycles, "scope": scope, "registry_entry": entry,
			"decision": "shadow_only_pending_scope_and_transaction_acceptance"})
	}
	observations := journalObject(state["recovery_observations"])
	names = names[:0]
	for host := range observations {
		names = append(names, host)
	}
	sort.Strings(names)
	for _, host := range names {
		obs := journalObject(observations[host])
		if obs["status"] != "ready_for_recovery" {
			continue
		}
		entry := journalObject(journalObject(reg["domains"])[host])
		row := journalObject(domains[host])
		cycles := vpnAdmissionList(obs["receipts"])
		obsCycle := journalString(obs["last_cycle"])
		reason := ""
		switch {
		case !autoPromoCarryoverCycleAllowed(obsCycle, cycle):
			reason = "recovery_stale_cycle"
		case entry == nil || entry["status"] != "retired" || entry["rule"] != "full:"+host ||
			row["quarantine_status"] != "excluded" || row["parking_shadow_only"] != false ||
			row["retirement_operation_id"] != entry["operation_id"] || obs["operation_id"] != entry["operation_id"] ||
			journalObject(state["recovery_applied"])[journalString(entry["operation_id"])] != nil:
			reason = "recovery_registry_mismatch"
		case parkingBanned(host, banned) || reviews[host].status == "reject" || reviews[host].status == "hold":
			reason = "recovery_policy_conflict"
		case parkingOtherCoverage(host, cats, false):
			reason = "recovery_existing_or_protected_coverage"
		case !journalLifecycleEvidence("evidence-recovery", map[string]any{"host": host, "cycles": cycles, "public_ips": journalCollectCyclePublicIPs(cycles)}, nil) || len(cycles) != 2:
			reason = "recovery_missing_receipts"
		}
		reasons := parkingRecoveryReasons(host, cycles, seeds, traffic)
		if reason == "" && len(reasons) == 0 {
			reason = "recovery_no_current_consistent_ru_reason"
		}
		if reason != "" {
			addHold(recover, host, reason)
			continue
		}
		recover["proposals"] = append(recover["proposals"].([]any), map[string]any{"host": host, "rule": "full:" + host,
			"operation_id": entry["operation_id"], "reasons": toAnySlice(reasons), "cycles": cycles,
			"decision": "shadow_only_pending_recovery_transaction"})
	}
	return retire, recover
}

func parkingBanned(host string, banned map[string]bool) bool {
	for h := range banned {
		if host == h || strings.HasSuffix(host, "."+h) {
			return true
		}
	}
	return false
}
func parkingContains(values []string, host string) bool {
	for _, v := range values {
		if v == host {
			return true
		}
	}
	return false
}
func autoPromoParentCovered(host string, r rules) bool {
	for h := range r.roots {
		if host == h || strings.HasSuffix(host, "."+h) {
			return true
		}
	}
	return false
}
func parkingOtherCoverage(host string, cats map[string]rules, exceptRU bool) bool {
	for cat, r := range cats {
		if (!exceptRU || cat != "RU") && autoPromoMatches(host, r) {
			return true
		}
	}
	return false
}

func parkingMaterialize(candidate map[string]any) (map[string]any, error) {
	if candidate["decision"] != "shadow_only_pending_scope_and_transaction_acceptance" {
		return nil, fmt.Errorf("invalid parking shadow candidate")
	}
	op := map[string]any{}
	for k, v := range candidate {
		if k != "decision" {
			op[k] = v
		}
	}
	op["kind"] = autoPromoParkKind
	return op, nil
}

func parkingValidateRetirement(op, row map[string]any, cycle, base string, fingerprints *parkingRegistry) error {
	host := journalString(op["host"])
	cycles := vpnAdmissionList(op["cycles"])
	rowCycle := journalString(row["cycle_key"])
	digest, err := journalLogicalDigest(row)
	lastSHA := ""
	if len(cycles) > 0 {
		lastSHA = journalString(journalObject(cycles[len(cycles)-1])["source_sha"])
	}
	sourceSHAOK := true
	if base != "" {
		if rowCycle == cycle {
			sourceSHAOK = lastSHA == base
		} else {
			sourceSHAOK = stateOIDRe.MatchString(lastSHA)
		}
	}
	if err != nil || fingerprints == nil || !journalExactFields(op, "kind", "host", "rule", "state_row_sha256", "cycles", "scope", "registry_entry") ||
		op["kind"] != autoPromoParkKind || row["domain"] != host || op["rule"] != "full:"+host || row["rule_type"] != "full:" ||
		row["quarantine_status"] != "ready_for_parked_exclusion" || row["parking_shadow_only"] != true ||
		!journalAdmissionPublished(row) || !autoPromoCarryoverCycleAllowed(rowCycle, cycle) || op["state_row_sha256"] != digest ||
		!reflect.DeepEqual(op["cycles"], row["parking_receipts"]) || !reflect.DeepEqual(op["scope"], row["parking_scope"]) ||
		!parkingRequiredCycles(cycles) || !sourceSHAOK ||
		!journalLifecycleEvidence("evidence-parking", map[string]any{"host": host, "cycles": cycles, "row": row, "public_ips": journalCollectCyclePublicIPs(cycles)}, fingerprints) ||
		!journalParkingScopeEvidence(host, rowCycle, vpnAdmissionText(row["last_run_id"]), journalObject(op["scope"])) {
		return fmt.Errorf("parking operation missing current source-bound State proof")
	}
	entry := journalObject(op["registry_entry"])
	expected, err := parkingRetirementEntry(host, cycle, cycles, op["scope"], vpnAdmissionList(entry["original_sources"]))
	if err != nil || !reflect.DeepEqual(entry, expected) {
		return fmt.Errorf("parking operation registry entry mismatch")
	}
	return nil
}

func parkingMaterializeRecovery(candidate, state, reg map[string]any) (map[string]any, error) {
	if candidate["decision"] != "shadow_only_pending_recovery_transaction" {
		return nil, fmt.Errorf("invalid parking recovery candidate")
	}
	host := journalString(candidate["host"])
	row := journalObject(journalObject(state["domains"])[host])
	obs := journalObject(journalObject(state["recovery_observations"])[host])
	entry := journalObject(journalObject(reg["domains"])[host])
	if row == nil || obs == nil || entry == nil {
		return nil, fmt.Errorf("missing recovery state or registry")
	}
	rowHash, e1 := journalLogicalDigest(row)
	obsHash, e2 := journalLogicalDigest(obs)
	entryHash, e3 := journalLogicalDigest(entry)
	evidence, e4 := journalLogicalDigest(map[string]any{"cycles": candidate["cycles"], "reasons": candidate["reasons"]})
	event := map[string]any{"operation_id": entry["operation_id"], "restored_on": obs["last_cycle"], "evidence_sha256": evidence}
	id, e5 := journalLogicalDigest(event)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil {
		return nil, fmt.Errorf("invalid recovery digest")
	}
	event["recovery_id"] = id
	return map[string]any{"kind": autoPromoRecKind, "host": host, "rule": "full:" + host, "operation_id": entry["operation_id"],
		"state_row_sha256": rowHash, "recovery_state_sha256": obsHash, "registry_entry_sha256": entryHash,
		"cycles": candidate["cycles"], "reasons": candidate["reasons"], "recovery_event": event}, nil
}

func parkingValidateRecovery(op, state, reg map[string]any, cycle, base string, seeds, traffic map[string]bool) error {
	host := journalString(op["host"])
	row := journalObject(journalObject(state["domains"])[host])
	obs := journalObject(journalObject(state["recovery_observations"])[host])
	entry := journalObject(journalObject(reg["domains"])[host])
	cycles := vpnAdmissionList(op["cycles"])
	obsCycle := journalString(obs["last_cycle"])
	lastSHA := ""
	if len(cycles) > 0 {
		lastSHA = journalString(journalObject(cycles[len(cycles)-1])["source_sha"])
	}
	sourceSHAOK := true
	if base != "" {
		if obsCycle == cycle {
			sourceSHAOK = lastSHA == base
		} else {
			sourceSHAOK = stateOIDRe.MatchString(lastSHA)
		}
	}
	if !journalExactFields(op, "kind", "host", "rule", "operation_id", "state_row_sha256",
		"recovery_state_sha256", "registry_entry_sha256", "cycles", "reasons", "recovery_event") ||
		op["kind"] != autoPromoRecKind || !vpnValidHost(host) || compactDiscoveryTarget(host) || op["rule"] != "full:"+host ||
		row["quarantine_status"] != "excluded" || row["parking_shadow_only"] != false || row["rule_type"] != "full:" ||
		row["retirement_operation_id"] != op["operation_id"] || entry["status"] != "retired" || entry["rule"] != "full:"+host ||
		entry["operation_id"] != op["operation_id"] || journalObject(state["recovery_applied"])[journalString(op["operation_id"])] != nil ||
		obs["status"] != "ready_for_recovery" || obs["operation_id"] != op["operation_id"] || !autoPromoCarryoverCycleAllowed(obsCycle, cycle) ||
		!reflect.DeepEqual(obs["receipts"], op["cycles"]) || len(cycles) != 2 ||
		!sourceSHAOK ||
		!journalLifecycleEvidence("evidence-recovery", map[string]any{"host": host, "cycles": cycles, "public_ips": journalCollectCyclePublicIPs(cycles)}, nil) {
		return fmt.Errorf("missing current recovery proof")
	}
	reasons := parkingRecoveryReasons(host, cycles, seeds, traffic)
	if len(reasons) == 0 || !reflect.DeepEqual(toAnySlice(reasons), op["reasons"]) {
		return fmt.Errorf("recovery relevance changed")
	}
	candidate := map[string]any{"host": host, "cycles": op["cycles"], "reasons": op["reasons"],
		"decision": "shadow_only_pending_recovery_transaction"}
	expected, err := parkingMaterializeRecovery(candidate, state, reg)
	if err != nil || !reflect.DeepEqual(op, expected) {
		return fmt.Errorf("recovery operation identity mismatch")
	}
	return nil
}

func parkingValidateShadow(receipt, state, reg map[string]any, cats map[string]rules, fingerprints *parkingRegistry,
	cycle, base string, seeds, traffic map[string]bool) error {
	seen := map[string]bool{}
	for _, raw := range vpnAdmissionList(journalObject(receipt["parking_retirement_shadow"])["proposals"]) {
		op, err := parkingMaterialize(journalObject(raw))
		if err != nil {
			return err
		}
		host := journalString(op["host"])
		if seen[host] {
			return fmt.Errorf("duplicate parking operation")
		}
		seen[host] = true
		if err := parkingValidateRetirement(op, journalObject(journalObject(state["domains"])[host]), cycle, base, fingerprints); err != nil {
			return err
		}
		if len(vpnAdmissionList(op["cycles"])) == 1 && parkingHasActiveChild(host, cats, journalObject(state["domains"])) {
			return fmt.Errorf("1-cycle parking retirement blocked by active child service: %s", host)
		}
		receipt["exclusions"] = append(vpnAdmissionList(receipt["exclusions"]), op)
	}
	for _, raw := range vpnAdmissionList(journalObject(receipt["parking_recovery_shadow"])["proposals"]) {
		op, err := parkingMaterializeRecovery(journalObject(raw), state, reg)
		if err != nil {
			return err
		}
		host := journalString(op["host"])
		if seen[host] {
			return fmt.Errorf("duplicate parking operation")
		}
		seen[host] = true
		if err := parkingValidateRecovery(op, state, reg, cycle, base, seeds, traffic); err != nil {
			return err
		}
		receipt["promotions"] = append(vpnAdmissionList(receipt["promotions"]), op)
	}
	return nil
}
