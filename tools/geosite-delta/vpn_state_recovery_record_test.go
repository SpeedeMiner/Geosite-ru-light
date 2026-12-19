package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestVPNRecoveryRecordBinding(t *testing.T) {
	r := vpnRecoveryRecordRequest{
		Host: "api.example.com",
		Report: vpnAdmissionRow{"event": "schedule", "cycle_key": "2026-12-19",
			"evidence_contract": json.Number("2"), "plan_sha256": strings.Repeat("a", 64),
			"source_sha": strings.Repeat("b", 40), "source_run": "123"},
		Row: vpnAdmissionRow{"retirement_operation_id": "op", "rule_type": "full",
			"published_rule": false, "utls_complete": true, "last_checked_at": "2026-12-19T12:00:00Z",
			"asn_verdicts": map[string]any{"1": "VPN_EXIT_DEGRADED"}},
		Entry: vpnAdmissionRow{"status": "retired", "rule": "full:api.example.com",
			"operation_id": "op", "next_review_on": "2026-12-19"},
		Domain: vpnAdmissionRow{"quarantine_status": "excluded", "parking_shadow_only": false,
			"retirement_operation_id": "op"},
	}
	if patch, err := vpnRecoveryRecord(r); err != nil || patch != nil {
		t.Fatalf("degraded: %#v %v", patch, err)
	}
	r.Prior = vpnAdmissionRow{"last_cycle": "2026-12-19"}
	if patch, err := vpnRecoveryRecord(r); err != nil || patch != nil {
		t.Fatalf("replay: %#v %v", patch, err)
	}
	r.Applied = true
	if _, err := vpnRecoveryRecord(r); err == nil {
		t.Fatal("accepted applied retirement")
	}
	r.Applied = false
	r.Prior = nil
	r.Row["last_checked_at"] = "2026-12-18T12:00:00Z"
	if _, err := vpnRecoveryRecord(r); err == nil {
		t.Fatal("accepted observation outside cycle")
	}
}
