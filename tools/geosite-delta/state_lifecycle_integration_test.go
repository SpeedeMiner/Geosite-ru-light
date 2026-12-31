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

func TestRecoveryStateUpdateFlowsToLifecycleAndParkingShadow(t *testing.T) {
	const host = "old.example.net"
	q, fingerprints := lifecycleFixtures(t, "ALIVE_RU")
	cycles := vpnAdmissionList(q["cycles"])
	operation := strings.Repeat("a", 64)
	prior := map[string]any{"domain": host, "rule_type": "full:", "source": "external_candidate",
		"quarantine_status": "excluded", "parking_shadow_only": false, "retirement_operation_id": operation,
		"last_status": "ALIVE_RU", "cycle_key": "2026-12-17", "last_run_id": "1",
		"last_checked_at": "2026-12-17T12:00:00Z", "last_asns": []any{"123", "456"},
		"consecutive_success_cycles": json.Number("0"), "consecutive_failure_cycles": json.Number("0")}
	// Seed one validated legacy receipt to exercise migration and the complete
	// stateUpdate -> lifecycle scheduling -> parking shadow path.
	first := journalObject(cycles[1])
	first["cycle_key"], first["checked_at"], first["run_id"] = "2026-12-17", "2026-12-17T12:00:00Z", "1"
	first["source_sha"] = strings.Repeat("b", 40)
	first["reasons"] = []any{"direct_traffic_candidate"}
	first["research"] = map[string]any{"signals": []any{}, "seeds": []any{}}
	for _, raw := range journalObject(first["asns"]) {
		journalObject(raw)["final_host"] = host
	}
	if !journalLifecycleEvidence("evidence-recovery", map[string]any{"host": host, "cycles": []any{first}, "public_ips": toAnySlice(stateReceiptIPs([]any{first}))}, nil) {
		t.Fatal("invalid seeded recovery receipt")
	}
	priorRecovery := map[string]any{"operation_id": operation, "status": "recovery_quarantine", "last_cycle": "2026-12-17",
		"last_run_id": "1", "next_check_on": "2026-12-18", "receipts": []any{first}}
	state := stateEmpty()
	state["domains"] = map[string]any{host: prior}
	state["recovery"] = map[string]any{host: priorRecovery}
	for _, version := range []string{"1", "2", "3"} {
		logical, err := stateDeepCopy(state)
		if err != nil {
			t.Fatal(err)
		}
		if version != "1" {
			logical["schema_version"] = json.Number("2")
		}
		var stored any = logical
		if version == "3" {
			stored, err = stateCodecEncode(logical)
			if err != nil {
				t.Fatal(err)
			}
		}
		raw, err := json.Marshal(stored)
		if err != nil {
			t.Fatal(err)
		}
		got, err := stateReadLogical(raw)
		if err != nil {
			t.Fatalf("schema %s: %v", version, err)
		}
		if _, ok := got["recovery"]; ok || journalObject(journalObject(got["recovery_observations"])[host])["status"] != "recovery_quarantine" {
			t.Fatalf("schema %s: recovery not migrated", version)
		}
	}
	registry := map[string]any{"domains": map[string]any{host: map[string]any{"status": "retired", "rule": "full:" + host,
		"operation_id": operation, "next_review_on": "2026-12-17"}}}

	entry := vpnLifecycleEntry{Status: "retired", Rule: "full:" + host, Operation: operation, Review: "2026-12-17"}
	obs := vpnLifecycleObservation{Operation: operation, Status: "recovery_quarantine", Next: "2026-12-18"}
	life, err := vpnLifecycleTargets(vpnLifecycleRequest{Day: "2026-12-18", Limit: vpnLifecycleCap,
		Entries: map[string]vpnLifecycleEntry{host: entry}, Domains: map[string]vpnAdmissionRow{host: prior},
		Observations: map[string]vpnLifecycleObservation{host: obs}, Categories: map[string]officialCategory{"RU": {}}})
	if err != nil || len(life.Recovery) != 1 {
		t.Fatalf("lifecycle recovery targets: %+v %v", life, err)
	}
	target := life.Targets[host]
	cycleEvidence := journalObject(first["asns"])
	row := map[string]any{"host": host, "cohort": target["cohort"], "rule_type": "full", "published_rule": false,
		"retirement_operation_id": operation, "utls_complete": true, "last_checked_at": "2026-12-18T12:00:00Z",
		"asn_verdicts": map[string]any{"1": "ALIVE_RU", "2": "ALIVE_RU"}, "cycle_evidence": cycleEvidence, "verdict": "ALIVE_RU",
		"direct_reasons": []any{"direct_traffic_candidate"}, "research": map[string]any{"signals": []any{}, "seeds": []any{}}}
	report := map[string]any{"schema_version": json.Number("2"), "event": "schedule", "cycle_key": "2026-12-18",
		"source_run": "2", "source_sha": strings.Repeat("c", 40), "evidence_contract": json.Number("2"),
		"plan_sha256": strings.Repeat("d", 64), "targets": json.Number("1"), "utls_complete": json.Number("1"), "rows": []any{row}}
	updated, _, err := stateUpdate(state, report, nil, registry, nil, map[string]bool{host: true}, "../../data/parking-fingerprints.json")
	if err != nil {
		t.Fatalf("state update: %v", err)
	}
	if _, ok := updated["recovery"]; ok {
		t.Fatal("legacy recovery key remains in updated state")
	}
	recovery := journalObject(journalObject(updated["recovery_observations"])[host])
	if recovery["status"] != "ready_for_recovery" {
		t.Fatalf("state update did not mark recovery ready: %v", recovery)
	}
	lifecycleAfterUpdate, err := vpnLifecycleTargets(vpnLifecycleRequest{Day: "2026-12-19", Limit: vpnLifecycleCap,
		Entries: map[string]vpnLifecycleEntry{host: entry}, Domains: map[string]vpnAdmissionRow{host: prior},
		Observations: map[string]vpnLifecycleObservation{host: {Operation: operation,
			Status: journalString(recovery["status"]), Next: journalString(recovery["next_check_on"])}},
		Categories: map[string]officialCategory{"RU": {}}})
	if err != nil || len(lifecycleAfterUpdate.Recovery) != 1 {
		t.Fatalf("lifecycle targets after state update: %+v %v", lifecycleAfterUpdate, err)
	}
	retire, parking := autoPromoParkingShadow(updated, map[string]rules{}, nil, nil, nil, map[string]bool{host: true},
		"2026-12-18", "", nil, nil, registry, fingerprints, nil)
	if len(vpnAdmissionList(retire["proposals"])) != 0 || len(vpnAdmissionList(parking["proposals"])) != 1 {
		t.Fatalf("parking shadow did not see ready recovery: retire=%v recovery=%v", retire, parking)
	}
}

func TestStateNormalizeRecoveryObservationsKeepsCanonicalEntry(t *testing.T) {
	canonical := map[string]any{"status": "ready_for_recovery", "last_cycle": "2026-12-19"}
	state := map[string]any{
		"recovery": map[string]any{"old.example.net": map[string]any{"status": "retired_waiting"}},
		"recovery_observations": map[string]any{
			"old.example.net":    canonical,
			"legacy.example.net": map[string]any{"status": "recovery_quarantine"},
		},
	}
	stateNormalizeRecoveryObservations(state)
	observations := journalObject(state["recovery_observations"])
	if _, ok := state["recovery"]; ok || journalObject(observations["old.example.net"])["status"] != "ready_for_recovery" ||
		journalObject(observations["legacy.example.net"])["status"] != "recovery_quarantine" {
		t.Fatalf("recovery key migration lost or replaced entries: %v", state)
	}
}

func TestStateReportTextEmptyChangedKeepsTableOrder(t *testing.T) {
	lines := strings.Split(stateReportText(stateEmpty(), nil), "\n")
	queue, header, separator, placeholder := -1, -1, -1, -1
	for i, line := range lines {
		switch line {
		case "scheduler_seen: 0 / 4000; vpn_pending: 0 / 4000":
			queue = i
		case "| Domain | Source | Status | Success cycles | Failure cycles | Decision |":
			header = i
		case "|---|---|---|---:|---:|---|":
			separator = i
		case "| — | — | No new cycles (idempotent) | — | — | — |":
			placeholder = i
		}
	}
	if !(queue >= 0 && queue < header && header < separator && separator < placeholder) {
		t.Fatalf("unexpected empty report table order: queue=%d header=%d separator=%d placeholder=%d\n%s", queue, header, separator, placeholder, stateReportText(stateEmpty(), nil))
	}
}
