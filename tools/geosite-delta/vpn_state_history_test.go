package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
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

func TestVPNHistoryUnpublishedProhibitedBackoff(t *testing.T) {
	for _, status := range []string{"PARKED", "HTTP_ONLY", "HTTPS_DOWNGRADE"} {
		t.Run(status, func(t *testing.T) {
			current := vpnAdmissionRow{"last_status": status, "source": "external_candidate", "rule_type": "full:"}
			old := vpnAdmissionRow{}
			for i := 0; i < 4; i++ {
				day := time.Date(2026, 12, 17+i, 0, 0, 0, 0, time.UTC)
				got, err := vpnHistoryBackoff(vpnHistoryRequest{Current: current, Previous: old, Day: day.Format(vpnDayLayout)})
				if err != nil || got["next_check_after"] == nil {
					t.Fatalf("day %d: missing backoff: %v %v", i+1, got, err)
				}
				old = vpnAdmissionRow{"last_status": status, "source": current["source"], "rule_type": current["rule_type"], "vpn_failure_kind": got["vpn_failure_kind"], "vpn_stability": json.Number(fmt.Sprint(got["vpn_stability"]))}
				if i == 3 && got["vpn_suspended"] != true {
					t.Fatalf("day 4: candidate not suspended: %v", got)
				}
			}
			got, err := vpnHistoryBackoff(vpnHistoryRequest{Current: current, Day: "2026-12-17", Proof: map[string]vpnAdmissionRow{"1": {"http": json.Number("503")}}})
			if err != nil || got["vpn_failure_kind"] != "stable" {
				t.Fatalf("prohibited status must retain stable backoff: %v %v", got, err)
			}
		})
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

func vpnHistoryValidationFixture() map[string]any {
	return map[string]any{
		"domains": map[string]any{
			"api.example.net": map[string]any{
				"cycle_key": "2026-12-10", "vpn_failure_kind": "stable",
				"vpn_stability": json.Number("3"), "next_check_after": "2026-12-24",
				"vpn_suspended": true, "source": "external_candidate",
				"registration_retry": map[string]any{"status": "inconclusive", "checked_cycle": "2026-12-10", "next_cycle": "2026-12-13"},
				"quarantine_status":  "quarantined", "consecutive_failure_cycles": json.Number("3"),
			},
		},
		"scheduler_seen": map[string]any{"seen.example.net": "2026-12-10"},
		"vpn_pending": map[string]any{"pending.example.net": map[string]any{
			"cohort": "published_parking", "type": "full", "since": "2026-12-10",
		}},
		"scheduler_first_observation": map[string]any{"seen.example.net": map[string]any{
			"first_seen_at": "2026-12-10T10:00:00Z", "first_source": "corporate_audit", "first_seen_quality": "observed",
		}},
	}
}

func TestVPNHistoryValidateState(t *testing.T) {
	if err := vpnHistoryValidateState(vpnHistoryValidationFixture()); err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{
		"backoff-kind", "backoff-date", "backoff-suspension", "retry-interval", "retry-scope",
		"seen-host", "seen-date", "pending-shape", "pending-cohort", "pending-type", "pending-date",
		"first-unseen", "first-fields", "first-quality", "first-timezone", "seen-cap",
		"seen-null", "pending-null", "first-null", "compact-host",
	} {
		t.Run(fault, func(t *testing.T) {
			q := vpnHistoryValidationFixture()
			row := journalObject(journalObject(q["domains"])["api.example.net"])
			pending := journalObject(q["vpn_pending"])
			first := journalObject(q["scheduler_first_observation"])
			seen := journalObject(q["scheduler_seen"])
			switch fault {
			case "backoff-kind":
				row["vpn_failure_kind"] = "other"
			case "backoff-date":
				row["next_check_after"] = "2026-12-25"
			case "backoff-suspension":
				row["vpn_suspended"] = false
			case "retry-interval":
				journalObject(row["registration_retry"])["next_cycle"] = "2026-12-14"
			case "retry-scope":
				row["consecutive_failure_cycles"] = json.Number("2")
			case "seen-host":
				seen["bad/.example.net"] = "2026-12-10"
			case "seen-date":
				seen["seen.example.net"] = "2026-02-30"
			case "pending-shape":
				journalObject(pending["pending.example.net"])["unexpected"] = true
			case "pending-cohort":
				journalObject(pending["pending.example.net"])["cohort"] = "untrusted"
			case "pending-type":
				journalObject(pending["pending.example.net"])["type"] = "suffix"
			case "pending-date":
				journalObject(pending["pending.example.net"])["since"] = "2026-02-30"
			case "first-unseen":
				first["other.example.net"] = first["seen.example.net"]
			case "first-fields":
				journalObject(first["seen.example.net"])["unexpected"] = true
			case "first-quality":
				journalObject(first["seen.example.net"])["first_seen_quality"] = "unknown"
			case "first-timezone":
				journalObject(first["seen.example.net"])["first_seen_at"] = "2026-12-10T10:00:00"
			case "seen-cap":
				for i := 0; i < 4001; i++ {
					seen[fmt.Sprintf("h%d.example.net", i)] = "2026-12-10"
				}
			case "seen-null":
				q["scheduler_seen"] = nil
			case "pending-null":
				q["vpn_pending"] = nil
			case "first-null":
				q["scheduler_first_observation"] = nil
			case "compact-host":
				seen["example.ru"] = "2026-12-10"
			}
			if err := vpnHistoryValidateState(q); err == nil {
				t.Fatal("invalid State metadata accepted")
			}
		})
	}
}

func TestVPNHistoryValidateVerifiedNoDirectCooldown(t *testing.T) {
	valid := map[string]any{
		"cycle_key": "2026-12-10", "next_check_after": "2026-12-31",
		"eligibility_reason": "verified_no_direct_reason", "quarantine_status": "active",
	}
	if err := vpnHistoryValidateBackoff(valid); err != nil {
		t.Fatalf("valid verified-no-direct cooldown rejected: %v", err)
	}

	cases := map[string]func(map[string]any){
		"wrong-date":          func(row map[string]any) { row["next_check_after"] = "2026-12-30" },
		"missing-reason":      func(row map[string]any) { delete(row, "eligibility_reason") },
		"different-reason":    func(row map[string]any) { row["eligibility_reason"] = "other" },
		"inactive-quarantine": func(row map[string]any) { row["quarantine_status"] = "quarantined" },
		"published":           func(row map[string]any) { row["published_rule"] = true },
		"suspended":           func(row map[string]any) { row["vpn_suspended"] = true },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			row := map[string]any{}
			for key, value := range valid {
				row[key] = value
			}
			mutate(row)
			if err := vpnHistoryValidateBackoff(row); err == nil {
				t.Fatal("invalid verified-no-direct cooldown accepted")
			}
			state := map[string]any{"domains": map[string]any{"bad.example.net": row}}
			if err := vpnHistoryValidateState(state); err == nil || !strings.Contains(err.Error(), "bad.example.net") {
				t.Fatalf("row error did not include host: %v", err)
			}
		})
	}
}
