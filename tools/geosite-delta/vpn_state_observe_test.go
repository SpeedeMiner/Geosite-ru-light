package main

import (
	"encoding/json"
	"testing"
)

func TestVPNObserveTransitions(t *testing.T) {
	r := vpnObserveRequest{
		Report: vpnAdmissionRow{"cycle_key": "2026-12-19", "event": "schedule", "source_run": "42"},
		Row: vpnAdmissionRow{"host": "example.com", "rule_type": "full", "cohort": "weekly_delta",
			"asn_verdicts": map[string]any{"1": "ALIVE_RU", "2": "ALIVE_RU"}},
		Admission: vpnStateAdmitted{Action: "observe", Source: "external_candidate", ASNs: []string{"1", "2"},
			Credit: creditResult{Good: 1, Status: "active", Verdict: "ALIVE_RU"}},
		Checked: "2026-12-19T12:00:00+00:00",
		History: vpnHistoryRequest{Research: []vpnAdmissionRow{{}}, Source: "external_candidate"},
	}
	row, err := vpnObserve(r, nil)
	if err != nil || row["domain"] != "example.com" || row["quarantine_status"] != "active" || row["consecutive_success_cycles"] != json.Number("1") {
		t.Fatalf("%#v %v", row, err)
	}
	r.Admission.Action = "skip"
	if _, err = vpnObserve(r, nil); err == nil {
		t.Fatal("accepted skipped observation")
	}
	r.Admission.Action = "observe"
	r.Row["asn_verdicts"] = map[string]any{"1": "PARKED", "2": "PARKED"}
	r.Admission.Credit = creditResult{Status: "quarantined", Verdict: "PARKED"}
	row, err = vpnObserve(r, nil)
	if err != nil || row["consecutive_prohibited_cycles"] != 1 {
		t.Fatalf("prohibited: %#v %v", row, err)
	}
}

func TestVPNStateRegistrationPlanProtectsPending(t *testing.T) {
	row := func() vpnAdmissionRow {
		return vpnAdmissionRow{"source": "unknown_rotation", "cycle_key": "2026-12-19", "registration_pending": true, "consecutive_failure_cycles": json.Number("3"), "quarantine_status": "quarantined"}
	}
	r := vpnStateRegistrationPlan{Day: "2026-12-19", Daily: true, Credited: true,
		Domains: map[string]vpnAdmissionRow{"a.example": row(), "b.example": row(), "c.example": row()},
		Missing: []string{"b.example"}, Pending: []string{"c.example"}}
	got, err := vpnStateRegistrationSchedule(r)
	if err != nil || len(got.Due) != 1 || got.Due[0] != "a.example" || len(got.Retry) != 2 {
		t.Fatalf("%#v %v", got, err)
	}
	r.LastCycle = r.Day
	got, err = vpnStateRegistrationSchedule(r)
	if err != nil || len(got.Due) != 0 {
		t.Fatalf("same cycle: %#v %v", got, err)
	}
	r.LastCycle = ""
	r.Credited = false
	got, err = vpnStateRegistrationSchedule(r)
	if err != nil || len(got.Due) != 0 {
		t.Fatalf("no credit: %#v %v", got, err)
	}
}
