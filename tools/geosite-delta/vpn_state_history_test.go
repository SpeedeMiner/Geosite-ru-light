package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"
)

func TestVPNHistoryOrigin(t *testing.T) {
	row := vpnAdmissionRow{
		"source": "external_candidate", "last_checked_at": "2026-12-16T10:00:00Z",
		"success_receipts": []any{vpnAdmissionRow{"checked_at": "2026-12-14T10:00:00Z"}},
		"legacy_weekly": vpnAdmissionRow{"source": "unknown_rotation", "last_checked_at": "2026-12-12T10:00:00Z",
			"parking_receipts":    []any{vpnAdmissionRow{"checked_at": "2026-12-11T10:00:00Z"}},
			"last_cycle_evidence": vpnAdmissionRow{"checked_at": "2020-01-01T00:00:00Z"}},
		"previous_daily_cycle": vpnAdmissionRow{"source": "corporate_audit", "last_checked_at": "2026-12-13T00:00:00Z",
			"previous_daily_cycle": vpnAdmissionRow{"last_checked_at": "2020-01-01T00:00:00Z"}},
	}
	got := vpnHistoryOrigin(row, vpnAdmissionRow{"first_seen_at": "2026-12-12T10:00:00Z", "first_source": "corporate_audit"}, "2026-12-17T10:00:00Z", "external_candidate")
	want := vpnAdmissionRow{"first_seen_at": "2026-12-11T10:00:00+00:00", "first_source": "unknown_rotation", "first_seen_quality": "retained_only"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("historical origin: %v", got)
	}
	// An exact observed origin at the same instant wins over inferred history.
	got = vpnHistoryOrigin(row, vpnAdmissionRow{"first_seen_at": "2026-12-11T10:00:00Z", "first_source": "external_candidate", "first_seen_quality": "observed"}, "", nil)
	if got["first_seen_quality"] != "observed" || got["first_source"] != "external_candidate" {
		t.Fatalf("origin tie: %v", got)
	}
	got = vpnHistoryOrigin(nil, nil, "2026-12-17T12:00:00.123456Z", nil)
	if got["first_seen_at"] != "2026-12-17T12:00:00.123456+00:00" || got["first_seen_quality"] != "observed" || got["first_source"] != nil {
		t.Fatalf("new origin: %v", got)
	}
	got = vpnHistoryOrigin(vpnAdmissionRow{"source": "external_candidate", "last_checked_at": "invalid"}, nil, "", nil)
	if len(got) != 0 {
		t.Fatalf("invalid timestamp: %v", got)
	}
}

func TestVPNHistoryBackoff(t *testing.T) {
	for _, published := range []bool{false, true} {
		current := vpnAdmissionRow{"last_status": "UNKNOWN", "source": "external_candidate", "rule_type": "full:"}
		old := vpnAdmissionRow{}
		day, _ := time.Parse(vpnDayLayout, "2026-12-17")
		for i, delay := range []int{3, 7, 14, 30, 60, 60} {
			got, err := vpnHistoryBackoff(vpnHistoryRequest{Current: current, Previous: old, Day: day.Format(vpnDayLayout), Published: published})
			if err != nil || got["vpn_stability"] != min(i+1, 5) || got["next_check_after"] != day.AddDate(0, 0, delay).Format(vpnDayLayout) || (got["vpn_suspended"] == true) != (!published && i >= 2) {
				t.Fatalf("backoff: %v %v", got, err)
			}
			old = vpnAdmissionRow{"last_status": "UNKNOWN", "source": "external_candidate", "rule_type": "full:", "vpn_failure_kind": got["vpn_failure_kind"], "vpn_stability": json.Number(fmt.Sprint(got["vpn_stability"]))}
		}
		for _, proof := range []map[string]vpnAdmissionRow{{"1": {"http": json.Number("503")}}, {"1": {"error": "tls timeout"}}} {
			got, err := vpnHistoryBackoff(vpnHistoryRequest{Current: current, Previous: old, Day: "2026-12-17", Proof: proof})
			if err != nil || got["vpn_failure_kind"] != "temporary" || got["vpn_stability"] != 1 || got["next_check_after"] != "2026-12-19" || got["vpn_suspended"] != nil {
				t.Fatalf("temporary: %v %v", got, err)
			}
		}
		got, err := vpnHistoryBackoff(vpnHistoryRequest{Current: current, Previous: old, Day: "2026-12-17", Proof: map[string]vpnAdmissionRow{"1": {"http": json.Number("503.0")}}})
		if err != nil || got["vpn_failure_kind"] != "stable" {
			t.Fatalf("noninteger HTTP changed semantics: %v %v", got, err)
		}
		current["last_status"] = "ALIVE_RU"
		got, err = vpnHistoryBackoff(vpnHistoryRequest{Current: current, Previous: old, Day: "2026-12-17"})
		if err != nil || len(got) != 0 {
			t.Fatalf("success backoff: %v %v", got, err)
		}
	}
}

func TestVPNHistoryRegistrationSchedule(t *testing.T) {
	r := vpnRegistrationScheduleRequest{Day: "2026-12-17", Daily: true, Rows: map[string]vpnRegistrationScheduleRow{}}
	for i := 0; i < 50; i++ {
		r.Rows[fmt.Sprintf("candidate%02d.example.net", i)] = vpnRegistrationScheduleRow{Cycle: "2026-12-10"}
	}
	r.Rows["archive.example.net"] = vpnRegistrationScheduleRow{Published: true, Cycle: "2026-12-16"}
	r.Rows["deferred.example.net"] = vpnRegistrationScheduleRow{Published: true, Cycle: "2026-12-15", Retry: map[string]string{"status": "registered", "checked_cycle": "2026-12-15", "next_cycle": "2026-12-22"}}
	r.Rows["due.example.net"] = vpnRegistrationScheduleRow{Published: true, Cycle: "2026-12-15", Retry: map[string]string{"status": "inconclusive", "checked_cycle": "2026-12-14", "next_cycle": "2026-12-17"}}
	got, err := vpnRegistrationSchedule(r)
	if err != nil || len(got.Due) != 40 || got.Due[0] != "due.example.net" || got.Due[1] != "archive.example.net" || got.Due[2] != "candidate00.example.net" || got.Due[39] != "candidate37.example.net" {
		t.Fatalf("priority/cap: %+v %v", got, err)
	}
	if got.Retry["registered"]["next_cycle"] != "2026-12-24" || got.Retry["inconclusive"]["next_cycle"] != "2026-12-20" {
		t.Fatalf("retry hints: %v", got.Retry)
	}
	r.Daily = false
	got, err = vpnRegistrationSchedule(r)
	if err != nil || got.Due[0] != "deferred.example.net" || len(got.Retry) != 0 {
		t.Fatalf("legacy schedule: %+v %v", got, err)
	}
	r.Daily = true
	r.Rows["due.example.net"].Retry["next_cycle"] = "2099-01-01"
	if _, err = vpnRegistrationSchedule(r); err == nil {
		t.Fatal("forged retry interval accepted")
	}
	r.Rows["due.example.net"] = vpnRegistrationScheduleRow{Cycle: "2026-12-16", Retry: map[string]string{"status": "registered", "checked_cycle": "2026-12-18", "next_cycle": "2026-12-25"}}
	if _, err = vpnRegistrationSchedule(r); err == nil {
		t.Fatal("future retry hint accepted")
	}
}
