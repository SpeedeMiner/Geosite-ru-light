package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestVPNAssembleState(t *testing.T) {
	base := vpnAssemblyRequest{
		Host: "example.com", Source: "external_candidate", Rule: "full", Run: "123",
		Day: "2026-12-19", Checked: "2026-12-19T12:00:00+00:00", ASNs: []string{"1", "2"},
		Daily: true, Previous: vpnAdmissionRow{"consecutive_success_cycles": 1},
		Prior:   vpnAdmissionRow{"source": "external_candidate", "cycle_key": "2026-12-18"},
		Credit:  creditResult{Continuous: true, Good: 2, Status: "active", Verdict: "ALIVE_RU"},
		Cycle:   vpnAdmissionRow{"run_id": "123"},
		History: vpnHistoryRequest{Research: []vpnAdmissionRow{{}}, Checked: "2026-12-19T12:00:00+00:00", Source: "external_candidate"},
	}
	row, err := vpnAssemble(base)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]any{"domain": "example.com", "rule_type": "full:", "cycle_key": base.Day,
		"quarantine_status": "active", "consecutive_success_cycles": json.Number("2"), "first_seen_quality": "observed"} {
		if !reflect.DeepEqual(row[k], v) {
			t.Errorf("%s: got %#v want %#v", k, row[k], v)
		}
	}
	if !reflect.DeepEqual(row["success_receipts"], []any{base.Cycle}) {
		t.Fatal(row)
	}
	if _, ok := row["legacy_weekly"]; ok {
		t.Fatal("daily prior copied as weekly")
	}
	base.Prior = vpnAdmissionRow{"source": "external_candidate", "last_week_key": "2026-12-07"}
	base.Credit.Early = true
	base.ManualReview = true
	base.ExplicitPublished = true
	row, err = vpnAssemble(base)
	if err != nil || !reflect.DeepEqual(row["legacy_weekly"], base.Prior) || row["early_rehearsal"] != true ||
		row["manual_removal_review"] != true || row["published_rule"] != true {
		t.Fatalf("%#v %v", row, err)
	}
	base.Credit.Skip = true
	if _, err = vpnAssemble(base); err == nil {
		t.Fatal("accepted skipped credit")
	}
	base.Credit.Skip = false
	base.Host = "bad host"
	if _, err = vpnAssemble(base); err == nil {
		t.Fatal("accepted invalid host")
	}
}

func TestVPNAssemblePromotionProof(t *testing.T) {
	fixture, _ := admissionFixture()
	cycles := vpnAdmissionList(fixture["success_receipts"])
	r := vpnAssemblyRequest{Host: "api.example.net", Source: "external_candidate", Rule: "full",
		Run: "2", Day: "2026-12-17", Checked: "2026-12-17T12:00:00Z", ASNs: []string{"1", "2"},
		Daily: true, Previous: vpnAdmissionRow{"success_receipts": cycles[:1]},
		Credit: creditResult{Continuous: true, Good: 2, Status: "active", Verdict: "ALIVE_RU"},
		Cycle:  journalObject(cycles[1]), PublicIPs: []string{"1.1.1.1", "8.8.4.4", "8.8.8.8"},
		Seeds: []any{}, Traffic: []any{}}
	row, err := vpnAssemble(r)
	if err != nil || row["quarantine_status"] != "ready_for_promotion" {
		t.Fatalf("valid proof rejected: %#v %v", row, err)
	}
	r.PublicIPs = nil
	row, err = vpnAssemble(r)
	if err != nil || row["quarantine_status"] != "active" || row["eligibility_reason"] == nil {
		t.Fatalf("missing public proof accepted: %#v %v", row, err)
	}
}

func TestVPNAssembleAddsCoreReasonAndBacksOffNoReason(t *testing.T) {
	fixture, _ := admissionFixture()
	cycles := vpnAdmissionList(fixture["success_receipts"])
	first := journalObject(cycles[0])
	first["reasons"] = []any{}
	first["core_snapshot"] = map[string]any{"repository": "SpeedeMiner/Geoip-ru-server", "assets": map[string]any{
		"geoip_RU_company_asn_core_bgp_prefixes.txt": map[string]any{"sha256": strings.Repeat("e", 64)},
	}}
	for _, proof := range journalObject(first["asns"]) {
		journalObject(proof)["ru_core"] = true
	}
	first["reasons"] = journalCycleReasons(first)
	current := journalObject(cycles[1])
	current["reasons"] = []any{}
	current["core_snapshot"] = map[string]any{"repository": "SpeedeMiner/Geoip-ru-server", "assets": map[string]any{
		"geoip_RU_company_asn_core_bgp_prefixes.txt": map[string]any{"sha256": strings.Repeat("e", 64)},
	}}
	for _, proof := range journalObject(current["asns"]) {
		journalObject(proof)["ru_core"] = true
	}
	r := vpnAssemblyRequest{Host: "api.example.net", Source: "external_candidate", Rule: "full", Run: "2",
		Day: "2026-12-17", Checked: "2026-12-17T12:00:00Z", ASNs: []string{"1", "2"}, Daily: true,
		Previous: vpnAdmissionRow{"success_receipts": cycles[:1]}, Credit: creditResult{Continuous: true, Good: 2, Status: "active", Verdict: "ALIVE_RU"},
		Cycle: current, PublicIPs: []string{"1.1.1.1", "8.8.4.4", "8.8.8.8"}, Seeds: []any{}, Traffic: []any{}}
	row, err := vpnAssemble(r)
	if err != nil || row["quarantine_status"] != "ready_for_promotion" || !vpnAdmissionTruthy(row["success_receipts"]) {
		t.Fatalf("core reason not applied: %#v %v", row, err)
	}
	if got := vpnAdmissionReasons(journalObject(vpnAdmissionList(row["success_receipts"])[1])["reasons"]); len(got) != 1 || got[0] != "ru_asn_ip" {
		t.Fatalf("receipt did not persist automatic core reason: %#v", got)
	}
	current["core_snapshot"] = nil
	for _, proof := range journalObject(current["asns"]) {
		journalObject(proof)["ru_core"] = false
	}
	current["reasons"] = []any{}
	r.Cycle = current
	row, err = vpnAssemble(r)
	if err != nil || row["quarantine_status"] != "active" || row["vpn_suspended"] != nil || row["next_check_after"] != "2027-01-07" {
		t.Fatalf("no-reason success was not backed off: %#v %v", row, err)
	}
	if err := vpnHistoryValidateBackoff(row); err != nil {
		t.Fatalf("valid no-reason cooldown rejected: %v", err)
	}
	if err := vpnHistoryValidateState(map[string]any{"domains": map[string]any{"api.example.net": map[string]any(row)}}); err != nil {
		t.Fatalf("valid no-reason State rejected: %v", err)
	}
	r.Daily = false
	r.Day = "2026-W51"
	row, err = vpnAssemble(r)
	if err != nil || row["next_check_after"] != nil {
		t.Fatalf("weekly no-reason row failed or set daily cooldown: %#v %v", row, err)
	}
}

func TestVPNAssembleBackoff(t *testing.T) {
	r := vpnAssemblyRequest{Host: "example.com", Source: "external_candidate", Rule: "full", Run: "123",
		Day: "2026-12-19", Checked: "2026-12-19T12:00:00+00:00", ASNs: []string{"1", "2"}, Daily: true,
		Credit: creditResult{Bad: 1, Status: "quarantined", Verdict: "UNKNOWN"},
		Cycle:  vpnAdmissionRow{"run_id": "123"}, Backoff: true,
		Proof: map[string]vpnAdmissionRow{"1": {"http": json.Number("500")}}}
	row, err := vpnAssemble(r)
	if err != nil || row["vpn_failure_kind"] != "temporary" || row["next_check_after"] != "2026-12-21" {
		t.Fatalf("%#v %v", row, err)
	}
}
