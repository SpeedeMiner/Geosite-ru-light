package main

import (
	"encoding/json"
	"testing"
)

func TestVPNRegistrationApply(t *testing.T) {
	const day = "2026-12-19"
	cases := []struct {
		name        string
		row, result vpnAdmissionRow
		daily       bool
		want        vpnAdmissionRow
	}{
		{"published exact", vpnAdmissionRow{"source": "unknown_rotation", "cycle_key": day}, vpnAdmissionRow{"status": "unregistered", "registrable_domain": "example.net"}, true, vpnAdmissionRow{"quarantine_status": "ready_for_unregistered_exclusion", "registration_pending": false, "last_status": "UNREGISTERED"}},
		{"parent scope", vpnAdmissionRow{"published_rule": true, "cycle_key": day}, vpnAdmissionRow{"status": "unregistered", "registrable_domain": "net"}, true, vpnAdmissionRow{"eligibility_reason": "unregistered_parent_scope", "manual_removal_review": true}},
		{"stale", vpnAdmissionRow{"published_rule": true, "cycle_key": "2026-12-18"}, vpnAdmissionRow{"status": "unregistered", "registrable_domain": "example.net"}, true, vpnAdmissionRow{"eligibility_reason": "registration_requires_fresh_cycle"}},
		{"candidate legacy", vpnAdmissionRow{"last_week_key": day}, vpnAdmissionRow{"status": "unregistered"}, false, vpnAdmissionRow{"quarantine_status": "evicted", "candidate_registration_pending": false, "registration_checked_week": day}},
		{"budget", vpnAdmissionRow{}, vpnAdmissionRow{"reason": "batch_budget_exhausted"}, true, nil},
		{"retry", vpnAdmissionRow{}, vpnAdmissionRow{"status": "inconclusive"}, true, vpnAdmissionRow{"registration_retry": map[string]any{"status": "inconclusive"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			const host = "example.net"
			got, err := vpnRegistrationApply(vpnRegistrationApplyRequest{Day: day, Run: "123", Daily: c.daily, Rows: map[string]vpnAdmissionRow{host: c.row}, Results: map[string]vpnAdmissionRow{host: c.result}, Retry: map[string]vpnAdmissionRow{"inconclusive": {"status": "inconclusive"}}})
			if err != nil {
				t.Fatal(err)
			}
			if c.want == nil {
				if len(got) != 0 {
					t.Fatal(got)
				}
				return
			}
			for k, v := range c.want {
				a, _ := json.Marshal(got[host][k])
				b, _ := json.Marshal(v)
				if string(a) != string(b) {
					t.Errorf("%s: %s != %s", k, a, b)
				}
			}
		})
	}
}

func TestVPNRegistrationApplyScope(t *testing.T) {
	host, day, run, scope := lifecycleScopeFixture()
	req := vpnRegistrationApplyRequest{Day: day, Run: run, Daily: true, Scope: true, Rows: map[string]vpnAdmissionRow{host: {"cycle_key": day, "last_run_id": json.Number(run)}}, Results: map[string]vpnAdmissionRow{host: journalObject(scope["registration"])}}
	got, err := vpnRegistrationApply(req)
	if err != nil || got[host]["parking_scope"] == nil {
		t.Fatalf("%v %v", got, err)
	}
	req.Rows[host]["last_run_id"] = "456"
	got, err = vpnRegistrationApply(req)
	if err != nil || len(got) != 0 {
		t.Fatalf("stale scope: %v %v", got, err)
	}
}
