package journal

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
)

var journalReceiptPath = regexp.MustCompile(`^data/auto-promotion-receipts/([0-9a-f]{40})\.json$`)

// Reconcile immutable receipt history before selecting any candidates, including
// no-op plans. Registry mutation remains with the shared retirement policy API.
func JournalReceiptHistory(q map[string]any) (any, error) {
	state := JournalObject(q["state"])
	domains := JournalObject(state["domains"])
	if domains == nil {
		return nil, fmt.Errorf("invalid receipt State domains")
	}
	archive := JournalObject(state["retirement_archive"])
	promotions := JournalObject(state["promotion_archive"])
	applied := JournalObject(state["recovery_applied"])
	rows, ok := q["receipts"].([]any)
	if !ok {
		return nil, fmt.Errorf("invalid receipt inventory")
	}
	usage := map[string]map[string]int{}
	generations := map[string][]any{}
	events := map[string]any{}
	seenRetired, seenPromoted, seenPaths := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, v := range rows {
		item := JournalObject(v)
		path, commit := JournalString(item["path"]), JournalString(item["commit"])
		r := JournalObject(item["receipt"])
		match := journalReceiptPath.FindStringSubmatch(path)
		if match == nil || seenPaths[path] {
			return nil, fmt.Errorf("unexpected promotion receipt path; manual reconciliation required")
		}
		seenPaths[path] = true
		if !journalVersion(r["schema_version"], "1") || r["state_tip"] != match[1] || r["dry_run"] != false || r["validation"] != "full_build_and_semantic_gate_passed" || !liveSHA.MatchString(JournalString(r["validated_dat_sha256"])) || !officialOID.MatchString(commit) {
			return nil, fmt.Errorf("invalid main promotion receipt; manual reconciliation required: %s", path)
		}
		day := JournalString(r["cycle_key"])
		if day == "" {
			day = JournalString(r["week_key"])
		}
		if d, e := time.Parse("2006-01-02", day); e != nil || d.Year() < 1 {
			return nil, fmt.Errorf("invalid promotion receipt cycle")
		}
		if usage[day] == nil {
			usage[day] = map[string]int{"promotions": 0, "exclusions": 0}
		}
		for _, key := range []string{"promotions", "exclusions"} {
			ops, ok := r[key].([]any)
			if !ok {
				return nil, fmt.Errorf("invalid receipt operations")
			}
			usage[day][key] += len(ops)
			for _, value := range ops {
				op := JournalObject(value)
				host := JournalString(op["host"])
				if host == "" {
					return nil, fmt.Errorf("invalid receipt operation host")
				}
				status, special, field := "promoted", "parking_recovery", "recovery_event"
				if key == "exclusions" {
					status, special, field = "excluded", "parking_retirement", "registry_entry"
				}
				kind, hasKind := op["kind"]
				_, hasSpecial := op[field]
				_, hasDecision := op["decision"]
				if kind != special && (hasKind || hasSpecial || hasDecision) {
					return nil, fmt.Errorf("unrecognized or shadow-only %s operation", key)
				}
				row := JournalObject(domains[host])
				if key == "promotions" && kind == special {
					id := JournalString(op["operation_id"])
					if _, exists := events[id]; exists || id == "" || !journalRecoveryAppliedMatches(state, op, commit) {
						return nil, fmt.Errorf("incomplete or duplicate main -> state recovery: %s %s", path, host)
					}
					events[id] = map[string]any{"host": host, "event": op["recovery_event"]}
					continue
				}
				if key == "promotions" {
					if archived, exists := promotions[host]; exists {
						if seenPromoted[host] {
							return nil, fmt.Errorf("duplicate archived promotion receipt")
						}
						seenPromoted[host] = true
						row = JournalObject(archived)
					}
				}
				parking := key == "exclusions" && kind == special
				entry := JournalObject(op["registry_entry"])
				id := JournalString(entry["operation_id"])
				if parking && row["retirement_operation_id"] != id {
					row = JournalObject(archive[id])
				}
				if row["quarantine_status"] != status || row["applied_commit"] != commit {
					return nil, fmt.Errorf("incomplete main -> state promotion; manual reconciliation required: %s %s", path, host)
				}
				if parking {
					if id == "" || seenRetired[id] || row["retirement_operation_id"] != id || row["domain"] != host {
						return nil, fmt.Errorf("duplicate or mismatched historical retirement")
					}
					seenRetired[id] = true
					generations[host] = append(generations[host], entry)
				}
			}
		}
	}
	if !journalSameKeys(applied, events) {
		return nil, fmt.Errorf("orphan recovery State history")
	}
	if !journalSeenKeys(seenPromoted, promotions) {
		return nil, fmt.Errorf("orphan ordinary promotion archive")
	}
	observed := map[string]bool{}
	for _, v := range domains {
		if id := JournalString(JournalObject(v)["retirement_operation_id"]); id != "" {
			observed[id] = true
		}
	}
	for id := range archive {
		if observed[id] {
			return nil, fmt.Errorf("orphan retirement State history")
		}
		observed[id] = true
	}
	if !reflect.DeepEqual(observed, seenRetired) {
		return nil, fmt.Errorf("orphan retirement State history")
	}
	for host, entries := range generations {
		slices.SortStableFunc(entries, func(a, b any) int {
			return strings.Compare(JournalString(JournalObject(a)["excluded_on"]), JournalString(JournalObject(b)["excluded_on"]))
		})
		for _, v := range entries {
			id := JournalString(JournalObject(v)["operation_id"])
			if event, ok := events[id]; ok && JournalObject(event)["host"] != host {
				return nil, fmt.Errorf("recovery host mismatch")
			}
		}
	}
	for id := range events {
		if !seenRetired[id] {
			return nil, fmt.Errorf("orphan recovery State history")
		}
	}
	return map[string]any{"usage": usage, "generations": generations, "recoveries": events}, nil
}
func journalSameKeys(a, b map[string]any) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}
func journalSeenKeys(a map[string]bool, b map[string]any) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range b {
		if !a[k] {
			return false
		}
	}
	return true
}
func journalRecoveryAppliedMatches(state, op map[string]any, commit string) bool {
	result := JournalObject(JournalObject(state["recovery_applied"])[JournalString(op["operation_id"])])
	for _, k := range []string{"host", "rule", "recovery_event", "reasons"} {
		if !reflect.DeepEqual(result[k], op[k]) {
			return false
		}
	}
	return result["applied_commit"] == commit && reflect.DeepEqual(JournalObject(result["observation"])["receipts"], op["cycles"])
}

// Shared receipt binding and terminal State proof for the journal target. The
// exact transition replay and immutable policy checks remain independent.
func journalReceiptTarget(q map[string]any) (any, error) {
	r, receipt, target := JournalObject(q["record"]), JournalObject(q["receipt"]), JournalObject(q["state"])
	expected := map[string]any{"schema_version": json.Number("1"), "base_main": r["base_main"], "state_tip": r["base_state"], "dry_run": false, "validation": "full_build_and_semantic_gate_passed", "validated_bundle_sha256": r["bundle_sha256"], "validated_dat_sha256": r["dat_sha256"], "rolling_sha256": r["rolling_sha256"]}
	for k, v := range expected {
		if !reflect.DeepEqual(receipt[k], v) {
			return nil, fmt.Errorf("promotion receipt binding mismatch: %s", k)
		}
	}
	cycle := JournalString(receipt["cycle_key"])
	if cycle == "" {
		cycle = JournalString(receipt["week_key"])
	}
	if cycle != r["cycle"] {
		return nil, fmt.Errorf("promotion receipt cycle mismatch")
	}
	main := JournalString(r["target_main"])
	count := 0
	for _, key := range []string{"promotions", "exclusions"} {
		ops, ok := receipt[key].([]any)
		if !ok {
			return nil, fmt.Errorf("invalid receipt operations")
		}
		status := "promoted"
		if key == "exclusions" {
			status = "excluded"
		}
		for _, v := range ops {
			op := JournalObject(v)
			host := JournalString(op["host"])
			row := JournalObject(JournalObject(target["domains"])[host])
			if row == nil {
				return nil, fmt.Errorf("target state does not record the exact applied main")
			}
			if key == "promotions" && op["kind"] == "parking_recovery" {
				if !journalVersion(r["schema_version"], "2") || !journalRecoveryAppliedMatches(target, op, main) {
					return nil, fmt.Errorf("target state does not record the exact applied recovery")
				}
			} else if row["quarantine_status"] != status || row["applied_commit"] != main {
				return nil, fmt.Errorf("target state does not record the exact applied main")
			}
			count++
		}
	}
	if count == 0 {
		return nil, fmt.Errorf("empty promotion transaction")
	}
	return true, nil
}
