package main

import (
	"encoding/json"
	"reflect"
	"strings"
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

func TestVPNObserveManualHoldRuCorePromotesAndTransitions(t *testing.T) {
	fixture, _ := admissionFixture()
	cycles := vpnAdmissionList(fixture["success_receipts"])
	first := journalObject(cycles[0])
	first["manual_hold"] = true
	first["core_snapshot"] = vpnAdmissionRow{"repository": "SpeedeMiner/Geoip-ru-server", "assets": vpnAdmissionRow{
		"geoip_RU_company_asn_core_bgp_prefixes.txt": vpnAdmissionRow{"sha256": strings.Repeat("e", 64)},
	}}
	for _, proof := range journalObject(first["asns"]) {
		journalObject(proof)["ru_core"] = true
	}
	first["reasons"] = journalCycleReasons(first)
	current := journalObject(cycles[1])
	current["core_snapshot"] = first["core_snapshot"]
	for _, proof := range journalObject(current["asns"]) {
		journalObject(proof)["ru_core"] = true
	}
	const host = "ivicdn.com"
	row, err := vpnObserve(vpnObserveRequest{
		Report: vpnAdmissionRow{"cycle_key": "2026-12-17", "event": "schedule", "source_run": "2",
			"source_sha": strings.Repeat("a", 40), "evidence_contract": "2", "plan_sha256": strings.Repeat("b", 64)},
		Row: vpnAdmissionRow{"host": host, "rule_type": "full", "cohort": "weekly_hold", "asn_verdicts": vpnAdmissionRow{"1": "ALIVE_RU", "2": "ALIVE_RU"},
			"cycle_evidence": current["asns"], "direct_reasons": []any{}, "core_snapshot": first["core_snapshot"], "manual_hold": true},
		Admission: vpnStateAdmitted{Action: "observe", Source: "external_candidate", ASNs: []string{"1", "2"},
			Credit: creditResult{Continuous: true, Good: 2, Status: "active", Verdict: "ALIVE_RU"}},
		Prior:   vpnAdmissionRow{"source": "external_candidate", "rule_type": "full:", "cycle_key": "2026-12-16", "success_receipts": []any{first}},
		Checked: "2026-12-17T12:00:00Z", PublicAllowed: []string{"1.1.1.1", "8.8.4.4", "8.8.8.8"}, Seeds: []any{}, Traffic: []any{},
	}, nil)
	if err != nil || row["quarantine_status"] != "ready_for_promotion" {
		t.Fatalf("verified manual hold core proof did not become ready: %#v %v", row, err)
	}
	receipts := vpnAdmissionList(row["success_receipts"])
	currentReceipt := journalObject(receipts[len(receipts)-1])
	if currentReceipt["manual_hold"] == true || !reflect.DeepEqual(vpnAdmissionReasons(currentReceipt["reasons"]), []string{"ru_asn_ip"}) {
		t.Fatalf("core receipt still marked as blocked manual hold: %#v", currentReceipt)
	}
	rawState, err := stateCodecCanonical(map[string]any{"schema_version": json.Number("2"), "domains": map[string]any{host: row}})
	if err != nil {
		t.Fatal(err)
	}
	state, err := stateParseRaw(rawState)
	if err != nil {
		t.Fatal(err)
	}
	if err := stateValidateFull(state); err != nil {
		t.Fatalf("manual hold state failed full validation: %v", err)
	}
	categories := map[string]rules{}
	for _, category := range strings.Fields("RU BLOCK APPLE EPICGAMES ESCAPEFROMTARKOV FACEIT GITHUB GOOGLE-DEEPMIND GOOGLE-PLAY MICROSOFT PINTEREST RIOT STEAM TELEGRAM TWITCH TWITCH-ADS WIN-SPY YOUTUBE") {
		categories[category] = rules{full: map[string]bool{}, roots: map[string]bool{}}
	}
	planned, err := autoPromotionPlan(state, categories, map[string]reviewDecision{}, map[string]bool{}, map[string]bool{}, map[string]bool{}, "2026-12-17", func(string) string { return host }, nil, true)
	if err != nil || len(vpnAdmissionList(planned["promotions"])) != 1 {
		t.Fatalf("manual hold core proof was not planned for promotion: %#v %v", planned, err)
	}
	promotion := journalObject(vpnAdmissionList(planned["promotions"])[0])
	transitioned, err := journalReceiptTransition(map[string]any{"state": state, "receipt": map[string]any{
		"promotions": planned["promotions"], "exclusions": []any{},
	}, "commit": strings.Repeat("c", 40), "stamps": map[string]any{host: "2026-12-17T13:00:00Z"}})
	if err != nil {
		t.Fatalf("journalReceiptTransition rejected manual hold core promotion: %#v %v", promotion, err)
	}
	transitionedRow := journalObject(journalObject(transitioned)["domains"])[host]
	if got := journalObject(transitionedRow)["quarantine_status"]; got != "promoted" {
		t.Fatalf("transition did not promote domain: %v", got)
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
