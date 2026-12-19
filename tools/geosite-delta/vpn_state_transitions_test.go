package main

import "testing"

func TestVPNStateTransitionsBindings(t *testing.T) {
	r := vpnStateTransitionsRequest{Admission: stateAdmitFixture()}
	got, err := vpnStateTransitions(r)
	if err != nil || len(got) != 1 || got[0].Admission.Action != "observe" {
		t.Fatalf("ordinary: %+v %v", got, err)
	}
	r.Admission.Rows[0]["cohort"] = "retired_recovery"
	if _, err = vpnStateTransitions(r); err == nil {
		t.Fatal("accepted recovery without registry binding")
	}
	r.Recovery = map[string]vpnRecoveryRecordRequest{"example.com": {Host: "other.example"}}
	if _, err = vpnStateTransitions(r); err == nil {
		t.Fatal("accepted mismatched recovery host")
	}
	r = vpnStateTransitionsRequest{Admission: stateAdmitFixture(),
		Archive: map[string]vpnMonitorArchiveRequest{"example.com": {Host: "example.com"}}}
	if _, err = vpnStateTransitions(r); err == nil {
		t.Fatal("accepted unused archive binding")
	}
}

func TestVPNStateTransitionsRequiresCompletedMonitor(t *testing.T) {
	r := vpnStateTransitionsRequest{Admission: stateAdmitFixture()}
	r.Admission.Rows[0]["cohort"] = "published_parking"
	r.Admission.Rows[0]["published_rule"] = true
	r.Admission.Report["evidence_contract"] = 2
	r.Admission.Report["plan_sha256"] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	r.Admission.Prior["example.com"] = vpnAdmissionRow{"quarantine_status": "excluded"}
	r.Archive = map[string]vpnMonitorArchiveRequest{"example.com": {Host: "example.com",
		Day: "2026-12-19", Row: vpnAdmissionRow{"quarantine_status": "excluded"}}}
	if _, err := vpnStateTransitions(r); err == nil {
		t.Fatal("reopened an incomplete generation")
	}
}

func TestVPNObservationIPsUsesCreditedWindow(t *testing.T) {
	cycle := func(ip string) any {
		return map[string]any{"asns": map[string]any{"1": map[string]any{"exit_ip": ip}}}
	}
	proof := vpnAdmissionRow{"1": map[string]any{"exit_ip": "8.8.8.8", "ip": "127.0.0.1"}}
	history := []any{cycle("1.1.1.1"), cycle("9.9.9.9")}
	allowed := []string{"1.1.1.1", "9.9.9.9", "8.8.8.8"}
	got := vpnObservationIPs(history, proof, true, 2, allowed)
	if len(got) != 2 || got[0] != "8.8.8.8" || got[1] != "9.9.9.9" {
		t.Fatalf("two-cycle window: %v", got)
	}
	got = vpnObservationIPs(history, proof, false, 3, allowed)
	if len(got) != 1 || got[0] != "8.8.8.8" {
		t.Fatalf("discontinuous window: %v", got)
	}
}
func TestVPNStateTransitionsAssemblesWithAdmittedIdentity(t *testing.T) {
	r := vpnStateTransitionsRequest{
		Admission: stateAdmitFixture(),
		Registry:  "../../data/parking-fingerprints.json",
		Observe: map[string]vpnObserveRequest{
			"example.com": {
				Row: vpnAdmissionRow{"host": "example.com", "rule_type": "full",
					"asn_verdicts": map[string]any{"123": "ALIVE_RU", "456": "ALIVE_RU"}},
				Checked: "2026-12-19T12:00:00+00:00",
				History: vpnHistoryRequest{Research: []vpnAdmissionRow{{}}, Source: "external_candidate"},
				// These values must be replaced by the admitted report and decision.
				Report:    vpnAdmissionRow{"source_run": "999"},
				Admission: vpnStateAdmitted{Action: "skip"},
			},
		},
	}
	got, err := vpnStateTransitions(r)
	if err != nil || len(got) != 1 || got[0].Row["domain"] != "example.com" || got[0].Row["last_run_id"] != "42" {
		t.Fatalf("assembled transition: %+v %v", got, err)
	}
	delete(r.Observe, "example.com")
	if _, err = vpnStateTransitions(r); err == nil {
		t.Fatal("accepted missing observation context")
	}
	r.Observe["example.com"] = vpnObserveRequest{Row: vpnAdmissionRow{"host": "other.example"}}
	if _, err = vpnStateTransitions(r); err == nil {
		t.Fatal("accepted mismatched observation context")
	}
	r.Admission.Rows[0]["asn_verdicts"] = map[string]any{"123": "VPN_EXIT_DEGRADED", "456": "ALIVE_RU"}
	delete(r.Observe, "example.com")
	got, err = vpnStateTransitions(r)
	if err != nil || got[0].Admission.Action != "skip" || got[0].Row != nil {
		t.Fatalf("skip: %+v %v", got, err)
	}
}
