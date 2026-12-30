package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLifecycleTargetsPassStateUpdate(t *testing.T) {
	const retired, monitor = "retired.example.net", "monitor.example.net"
	operation := strings.Repeat("a", 64)
	prior := map[string]any{"domain": retired, "rule_type": "full:", "source": "external_candidate",
		"quarantine_status": "excluded", "parking_shadow_only": false, "retirement_operation_id": operation,
		"last_status": "PARKED", "last_run_id": "1", "last_asns": []any{"123", "456"},
		"consecutive_success_cycles": json.Number("0"), "consecutive_failure_cycles": json.Number("0"),
		"cycle_key": "2026-12-17", "last_checked_at": "2026-12-17T12:00:00Z"}
	entry := vpnLifecycleEntry{Status: "retired", Rule: "full:" + retired, Operation: operation, Review: "2026-12-19"}
	life, err := vpnLifecycleTargets(vpnLifecycleRequest{Day: "2026-12-19", Limit: vpnLifecycleCap,
		Entries: map[string]vpnLifecycleEntry{retired: entry}, Domains: map[string]vpnAdmissionRow{retired: prior},
		Categories: map[string]officialCategory{"RU": {Full: []string{monitor}}}})
	if err != nil || len(life.Recovery) != 1 || len(life.Monitor) != 1 {
		t.Fatalf("lifecycle targets: %+v %v", life, err)
	}
	rows := []any{}
	for _, host := range []string{retired, monitor} {
		target := life.Targets[host]
		row := map[string]any{"host": host, "cohort": target["cohort"], "rule_type": "full", "published_rule": target["published_rule"],
			"utls_complete": true, "last_checked_at": "2026-12-19T12:00:00Z", "asn_verdicts": map[string]any{"123": "VPN_EXIT_DEGRADED", "456": "ALIVE_RU"}}
		if host == retired {
			row["retirement_operation_id"] = target["retirement_operation_id"]
		} else {
			row["asn_verdicts"] = map[string]any{"123": "ALIVE_RU", "456": "ALIVE_RU"}
		}
		rows = append(rows, row)
	}
	state := stateEmpty()
	state["domains"] = map[string]any{retired: prior}
	report := map[string]any{"schema_version": json.Number("2"), "event": "schedule", "cycle_key": "2026-12-19", "source_run": "42", "source_sha": strings.Repeat("b", 40), "evidence_contract": json.Number("2"), "plan_sha256": strings.Repeat("c", 64), "targets": json.Number("2"), "utls_complete": json.Number("2"), "rows": rows}
	registry := map[string]any{"domains": map[string]any{retired: map[string]any{"status": "retired", "rule": "full:" + retired, "operation_id": operation, "next_review_on": "2026-12-19"}}}
	updated, _, err := stateUpdate(state, report, nil, registry, nil, nil, "../../data/parking-fingerprints.json")
	if err != nil {
		t.Fatalf("state update: %v", err)
	}
	if journalObject(journalObject(updated["domains"])[monitor])["source"] != vpnMonitorCohort {
		t.Fatalf("monitor observation not recorded: %v", updated["domains"])
	}
}
