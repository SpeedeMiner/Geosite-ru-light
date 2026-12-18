package main

import (
	"encoding/json"
	"testing"
)

func TestVPNRegistrationCandidatePatch(t *testing.T) {
	row := vpnAdmissionRow{"source": "unknown_rotation", "rule_type": "full:", "last_status": "UNKNOWN",
		"quarantine_status": "quarantined", "consecutive_failure_cycles": json.Number("4"),
		"failure_receipts": []any{map[string]any{"checked_at": "2026-11-22T12:00:00Z"}, nil, nil, nil}}
	r := vpnRegistrationCandidate{Row: row, Daily: true, Day: "2026-12-19", Checked: "2026-12-19T12:00:00Z",
		Continuous: true, Prior: vpnAdmissionRow{"source": "unknown_rotation", "rule_type": "full:", "last_status": "UNKNOWN",
			"registration_retry": vpnAdmissionRow{"next_check_on": "2026-12-26"}}}
	patch, err := vpnRegistrationCandidatePatch(r)
	if err != nil || patch["registration_pending"] != true || patch["registration_retry"] == nil {
		t.Fatalf("%#v %v", patch, err)
	}
	r.Checked = "2026-12-19T11:59:59Z"
	patch, err = vpnRegistrationCandidatePatch(r)
	if err != nil || patch != nil {
		t.Fatalf("short streak: %#v %v", patch, err)
	}
	r.Daily = false
	row["source"] = "external_candidate"
	patch, err = vpnRegistrationCandidatePatch(r)
	if err != nil || patch["candidate_registration_pending"] != true || patch["registration_retry"] != nil {
		t.Fatalf("weekly candidate: %#v %v", patch, err)
	}
	row["source"] = "published_parking"
	patch, err = vpnRegistrationCandidatePatch(r)
	if err != nil || patch != nil {
		t.Fatalf("monitor: %#v %v", patch, err)
	}
}
