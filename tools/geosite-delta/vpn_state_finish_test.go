package main

import (
	"reflect"
	"testing"
)

func TestVPNStateBeginPreservesPendingAndRejectsStale(t *testing.T) {
	r := vpnStateBeginRequest{
		Day: "2026-12-19", Daily: true,
		Rows:    []vpnAdmissionRow{{"host": "b.example.net", "cohort": "weekly_delta"}},
		Missing: []vpnAdmissionRow{{"host": "a.example.net", "cohort": "weekly_delta", "type": "full"}},
		State: vpnAdmissionRow{"daily_plan": map[string]any{"cycle_key": "2026-12-18"},
			"vpn_pending": map[string]any{"a.example.net": map[string]any{"since": "2026-12-17"}}},
		Report: vpnAdmissionRow{"scheduler_seen": map[string]any{}},
	}
	got, err := vpnStateBegin(r)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got["daily_plan"].(map[string]any)["candidates"], []string{"a.example.net", "b.example.net"}) {
		t.Fatal(got)
	}
	if got["vpn_pending"].(map[string]any)["a.example.net"].(map[string]any)["since"] != "2026-12-17" {
		t.Fatal(got)
	}
	r.Day = "2026-12-17"
	if _, err = vpnStateBegin(r); err == nil {
		t.Fatal("accepted stale report")
	}
}

func TestVPNStateFinishQueueAndFirst(t *testing.T) {
	r := vpnStateFinishRequest{HasQueue: true, UpdateQueue: true, HasFirst: true, Daily: true, Changed: true,
		Queue: map[string]any{
			"evicted.example.net":  "e",
			"promoted.example.net": "p",
			"excluded.example.net": "x",
			"active.example.net":   "a",
			"unseen.example.net":   "u",
		},
		First: map[string]any{"evicted.example.net": "e", "c.example.net": "c"},
		Domains: map[string]vpnAdmissionRow{
			"evicted.example.net":  {"quarantine_status": "evicted"},
			"promoted.example.net": {"quarantine_status": "promoted"},
			"excluded.example.net": {"quarantine_status": "excluded"},
			"active.example.net":   {"quarantine_status": "active"},
		}}
	got, err := vpnStateFinish(r)
	if err != nil {
		t.Fatal(err)
	}
	wantQueue := map[string]any{"active.example.net": "a", "unseen.example.net": "u"}
	if !reflect.DeepEqual(got["research_queue"], wantQueue) ||
		!reflect.DeepEqual(got["scheduler_first_observation"], map[string]any{"c.example.net": "c"}) ||
		got["schema_version"] != 2 {
		t.Fatal(got)
	}
	r.Queue = map[string]any{"bad host": nil}
	if _, err = vpnStateFinish(r); err == nil {
		t.Fatal("accepted invalid queue")
	}
}

func TestVPNStateBeginOnlyRetriesEligibleCohorts(t *testing.T) {
	cohorts := []string{"weekly_delta", "weekly_hold", "corporate_audit", "weekly_unknown", "published_parking", "retired_recovery"}
	r := vpnStateBeginRequest{Day: "2026-12-19", Daily: true}
	for _, cohort := range cohorts {
		r.Missing = append(r.Missing, vpnAdmissionRow{"host": cohort + ".example.net", "cohort": cohort, "type": "full"})
	}
	got, err := vpnStateBegin(r)
	if err != nil {
		t.Fatal(err)
	}
	pending := vpnAdmissionMap(got["vpn_pending"])
	for i, cohort := range cohorts {
		_, exists := pending[cohort+".example.net"]
		if exists != (i < 3) {
			t.Errorf("%s pending = %v", cohort, exists)
		}
	}
}
