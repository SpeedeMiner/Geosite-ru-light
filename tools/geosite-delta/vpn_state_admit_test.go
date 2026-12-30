package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func stateAdmitFixture() vpnStateAdmitRequest {
	return vpnStateAdmitRequest{
		Report: vpnAdmissionRow{"schema_version": json.Number("2"), "event": "schedule",
			"targets": json.Number("1"), "utls_complete": json.Number("1"),
			"source_run": "42", "cycle_key": "2026-12-19"},
		Rows: []vpnAdmissionRow{{"host": "example.com", "cohort": "weekly_delta",
			"rule_type": "full", "utls_complete": true, "last_checked_at": "2026-12-19T12:00:00Z",
			"asn_verdicts": map[string]any{"123": "ALIVE_RU", "456": "ALIVE_RU"}}},
		Prior: map[string]vpnAdmissionRow{}, HasDaily: true,
	}
}

func TestVPNStateAdmitCreditAndArchive(t *testing.T) {
	r := stateAdmitFixture()
	r.Prior["example.com"] = vpnAdmissionRow{"source": "external_candidate", "rule_type": "full:",
		"cycle_key": "2026-12-18", "last_checked_at": "2026-12-18T12:00:00Z",
		"consecutive_success_cycles": json.Number("1"), "quarantine_status": "active"}
	got, err := vpnStateAdmit(r)
	if err != nil || got[0].Action != "observe" || got[0].Credit.Good != 2 || !got[0].Credit.Continuous {
		t.Fatalf("credit: %+v, %v", got, err)
	}
	r.Prior["example.com"]["quarantine_status"] = "excluded"
	got, err = vpnStateAdmit(r)
	if err != nil || got[0].Action != "skip" {
		t.Fatalf("terminal: %+v, %v", got, err)
	}
	r.Rows[0]["cohort"] = "published_parking"
	r.Rows[0]["published_rule"] = true
	r.Report["evidence_contract"] = json.Number("2")
	r.Report["plan_sha256"] = strings.Repeat("a", 64)
	got, err = vpnStateAdmit(r)
	if err != nil || got[0].Action != "archive_observe" || got[0].Credit.Good != 1 {
		t.Fatalf("monitor: %+v, %v", got, err)
	}
	delete(r.Report, "plan_sha256")
	if _, err = vpnStateAdmit(r); err == nil {
		t.Fatal("accepted unbound monitor")
	}
}

func TestVPNMonitorPreservesRotationHistory(t *testing.T) {
	r := stateAdmitFixture()
	r.Rows[0]["cohort"] = vpnMonitorCohort
	r.Rows[0]["published_rule"] = true
	r.Report["evidence_contract"] = json.Number("2")
	r.Report["plan_sha256"] = strings.Repeat("a", 64)
	r.Report["rotation_days"] = json.Number("80")
	r.Prior["example.com"] = vpnAdmissionRow{"source": "unknown_rotation", "rule_type": "full:",
		"cycle_key": "2026-12-10", "last_checked_at": "2026-12-10T12:00:00Z",
		"consecutive_success_cycles": json.Number("1"), "quarantine_status": "active", "parking_receipts": []any{"receipt"}}
	got, err := vpnStateAdmit(r)
	if err != nil || got[0].Source != "unknown_rotation" || !got[0].Credit.Continuous {
		t.Fatalf("monitor did not preserve rotation history: %+v %v", got, err)
	}
	delete(r.Prior["example.com"], "parking_receipts")
	if _, err := vpnStateAdmit(r); err == nil {
		t.Fatal("monitor accepted unrelated rotation history without parking receipts")
	}
}

func TestVPNStateAdmitRejectsIncompleteAndSkipsDegraded(t *testing.T) {
	r := stateAdmitFixture()
	r.Report["utls_complete"] = json.Number("0")
	if _, err := vpnStateAdmit(r); err == nil {
		t.Fatal("accepted incomplete report")
	}
	r = stateAdmitFixture()
	r.Missing = append(r.Missing, r.Rows[0])
	r.Report["targets"] = json.Number("2")
	if _, err := vpnStateAdmit(r); err == nil {
		t.Fatal("accepted duplicate target")
	}
	r = stateAdmitFixture()
	r.Rows[0]["asn_verdicts"] = map[string]any{"123": "VPN_EXIT_DEGRADED", "456": "ALIVE_RU"}
	got, err := vpnStateAdmit(r)
	if err != nil || got[0].Action != "skip" {
		t.Fatalf("degraded: %+v, %v", got, err)
	}
	r.Rows[0]["asn_verdicts"] = map[string]any{"0": "ALIVE_RU", "456": "ALIVE_RU"}
	if _, err = vpnStateAdmit(r); err == nil {
		t.Fatal("accepted invalid ASN")
	}
}

func TestVPNStateAdmitRecoveryAndSameDay(t *testing.T) {
	r := stateAdmitFixture()
	r.Rows[0]["cohort"] = "retired_recovery"
	got, err := vpnStateAdmit(r)
	if err != nil || got[0].Action != "recover" {
		t.Fatalf("recovery: %+v, %v", got, err)
	}
	r.Rows[0]["cohort"] = "weekly_delta"
	r.Prior["example.com"] = vpnAdmissionRow{"source": "external_candidate", "rule_type": "full:",
		"cycle_key": "2026-12-19", "last_checked_at": "2026-12-19T13:00:00Z",
		"quarantine_status": "active"}
	got, err = vpnStateAdmit(r)
	if err != nil || got[0].Action != "skip" {
		t.Fatalf("older observation: %+v, %v", got, err)
	}
}
