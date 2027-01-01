package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestVPNLifecycleGenerationAndCadence(t *testing.T) {
	retired, stale, applied, suffix := "retired.vendor.net", "stale.vendor.net", "applied.vendor.net", "suffix.vendor.net"
	r := vpnLifecycleRequest{Day: "2027-02-01", Limit: 10, Entries: map[string]vpnLifecycleEntry{}, Domains: map[string]vpnAdmissionRow{}, Observations: map[string]vpnLifecycleObservation{}, Applied: []string{"applied"}}
	for _, h := range []string{retired, stale, applied, suffix} {
		oid := strings.Split(h, ".")[0]
		r.Entries[h] = vpnLifecycleEntry{Status: "retired", Rule: "full:" + h, Operation: oid, Review: "2027-01-30"}
		r.Domains[h] = vpnAdmissionRow{"quarantine_status": "excluded", "retirement_operation_id": oid, "parking_shadow_only": false}
	}
	e := r.Entries[suffix]
	e.Rule = "domain:" + suffix
	r.Entries[suffix] = e
	r.Domains[stale]["retirement_operation_id"] = "previous-generation"
	r.Observations[retired] = vpnLifecycleObservation{Operation: "retired", Status: "recovery_quarantine", Next: "2027-02-01"}
	got, err := vpnRecoveryDue(r)
	if err != nil || !reflect.DeepEqual(got, []string{retired}) {
		t.Fatalf("recovery due=%v err=%v", got, err)
	}
	r.Observations[retired] = vpnLifecycleObservation{Operation: "previous-generation", Status: "recovery_quarantine", Next: "2027-02-01"}
	if _, err = vpnRecoveryDue(r); err == nil {
		t.Fatal("accepted mismatched recovery generation")
	}
	delete(r.Observations, retired)
	r.Limit = 0
	if got, err = vpnRecoveryDue(r); err != nil || len(got) != 0 {
		t.Fatalf("zero cap=%v %v", got, err)
	}
	r.Limit = 11
	if _, err = vpnRecoveryDue(r); err == nil {
		t.Fatal("accepted oversized recovery cap")
	}

	r.Limit = 10
	parking, restored, promoted, adaptive, healthy, fresh, covered, archived := "parking.vendor.net", "restored.vendor.net", "promoted.vendor.net", "adaptive.vendor.net", "healthy.vendor.net", "fresh.vendor.net", "a.covered.vendor.net", "archive.vendor.net"
	r.Exact = []string{parking, restored, promoted, adaptive, healthy, fresh, covered, archived, "bad.ru", retired}
	r.Roots = []string{"covered.vendor.net"}
	r.Archive = []string{archived, restored, promoted}
	r.Entries[restored] = vpnLifecycleEntry{Status: "restored", Operation: "restored", Restored: "2027-01-31"}
	r.Applied = append(r.Applied, "restored")
	r.Domains[restored] = vpnAdmissionRow{"quarantine_status": "excluded", "retirement_operation_id": "restored"}
	r.Domains[parking] = vpnAdmissionRow{"source": vpnMonitorCohort, "cycle_key": "2027-01-23", "parking_receipts": true, "next_check_after": "2027-03-01"}
	r.Domains[promoted] = vpnAdmissionRow{"quarantine_status": "promoted", "rule_type": "full:", "applied_commit": strings.Repeat("a", 40), "applied_at": "2027-01-31T23:00:00+03:00"}
	r.Domains[adaptive] = vpnAdmissionRow{"source": vpnMonitorCohort, "cycle_key": "2027-01-30", "next_check_after": "2027-02-01"}
	r.Domains[healthy] = vpnAdmissionRow{"source": vpnMonitorCohort, "cycle_key": "2027-01-30"}
	got, err = vpnMonitorDue(r, func(string) bool { return true })
	want := []string{parking, restored, fresh, adaptive, promoted}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("monitor due=%v want=%v err=%v", got, want, err)
	}
	r.Domains[restored]["retirement_operation_id"] = "stale"
	r.Day = "2027-01-31"
	got, err = vpnMonitorDue(r, func(string) bool { return true })
	if err != nil || !reflect.DeepEqual(got, []string{fresh}) {
		t.Fatalf("premature monitor=%v %v", got, err)
	}
}

func TestVPNLifecycleCriticalBeforeDegradation(t *testing.T) {
	critical, triggered, archive, notDue := "parking.vendor.net", "trigger.vendor.net", "archive.vendor.net", "notdue.vendor.net"
	r := vpnLifecycleRequest{Day: "2027-02-01", Limit: 2, Categories: map[string]officialCategory{"RU": {Full: []string{critical, triggered, archive, notDue}}}, Archive: []string{archive}, Domains: map[string]vpnAdmissionRow{
		critical: {"source": vpnMonitorCohort, "cycle_key": "2027-01-23", "parking_receipts": true},
		notDue:   {"source": vpnMonitorCohort, "cycle_key": "2027-01-31", "parking_receipts": true},
	}, Targets: map[string]vpnAdmissionRow{notDue: {"cohort": "weekly_unknown"}, archive: {"cohort": "weekly_unknown"}}, Health: map[string]vpnAdmissionRow{triggered: {"http": json.Number("503")}, notDue: {"http": json.Number("503")}}, Facts: map[string]vpnAdmissionFact{triggered: {Degraded: true}, notDue: {Degraded: true}}}
	out, err := vpnLifecycleTargets(r)
	if err != nil || !reflect.DeepEqual(out.Monitor, []string{critical, triggered}) || out.Targets[notDue] != nil || out.Targets[archive] == nil || out.Targets[critical]["scheduler_degradation"] != false || out.Targets[triggered]["scheduler_degradation"] != true {
		t.Fatalf("monitor targets=%+v err=%v", out, err)
	}
}

func TestVPNLifecycleRescreensRotatedPublishedRule(t *testing.T) {
	host := "rotated.vendor.net"
	r := vpnLifecycleRequest{Day: "2027-02-01", Limit: vpnLifecycleCap,
		Categories: map[string]officialCategory{"RU": {Full: []string{host}}},
		Domains:    map[string]vpnAdmissionRow{host: {"source": "unknown_rotation", "cycle_key": "2027-01-01"}},
		Health:     map[string]vpnAdmissionRow{host: {"http": json.Number("503")}},
		Facts:      map[string]vpnAdmissionFact{host: {Degraded: true}}}
	out, err := vpnLifecycleTargets(r)
	if err != nil || out.Targets[host]["cohort"] != "weekly_unknown" || out.Targets[host]["scheduler_degradation"] != true {
		t.Fatalf("rotated published rule lost health rescreen: %+v %v", out, err)
	}
}

func TestVPNLifecycleMonitorsParkingInRotationHistory(t *testing.T) {
	host := "parked.vendor.net"
	r := vpnLifecycleRequest{Day: "2027-02-01", Limit: vpnLifecycleCap,
		Categories: map[string]officialCategory{"RU": {Full: []string{host}}},
		Domains:    map[string]vpnAdmissionRow{host: {"source": "unknown_rotation", "cycle_key": "2027-01-23", "parking_receipts": true}}}
	out, err := vpnLifecycleTargets(r)
	if err != nil || out.Targets[host]["cohort"] != vpnMonitorCohort {
		t.Fatalf("parking history was not monitored: %+v %v", out, err)
	}
	r.Archive = []string{host}
	r.Targets = map[string]vpnAdmissionRow{host: {"cohort": "weekly_unknown"}}
	out, err = vpnLifecycleTargets(r)
	if err != nil || out.Targets[host]["cohort"] != vpnMonitorCohort {
		t.Fatalf("selected rotation displaced parking monitoring: %+v %v", out, err)
	}
}

func TestVPNFinalizePendingOriginAndLanes(t *testing.T) {
	h, legacy, retained, confirm, archive := "new.vendor.net", "legacy.vendor.net", "retained.vendor.net", "confirm.vendor.net", "archive.vendor.net"
	mk := func(cohort string) vpnAdmissionRow {
		return vpnAdmissionRow{"cohort": cohort, "direct_reasons": []string{"ru_asn_ip"}}
	}
	m := vpnAdmissionRow{"first_seen_at": "2027-01-20T00:00:00+00:00", "first_source": "old", "first_seen_quality": "observed"}
	r := vpnFinalizeRequest{Day: "2027-02-01", Planned: "2027-02-01T00:00:00.123456+00:00", Categories: map[string]officialCategory{"RU": {Full: []string{archive}}}, Targets: map[string]vpnAdmissionRow{h: mk("weekly_hold"), legacy: mk("weekly_hold"), confirm: mk("weekly_hold"), archive: mk("weekly_unknown")}, Domains: map[string]vpnAdmissionRow{confirm: {"cycle_key": "2027-01-31", "consecutive_success_cycles": json.Number("1")}}, Queue: map[string]vpnPlanOrigin{legacy: {Meta: vpnAdmissionRow{"first_seen_at": "2027-01-25T00:00:00Z", "first_source": "feed", "first_seen_quality": "observed"}, Stamp: "2027-01-25T00:00:00Z"}, retained: {}}, PriorMeta: map[string]vpnPlanOrigin{retained: {Meta: m, Stamp: "2027-01-20T00:00:00Z"}}, Seen: map[string]string{legacy: "2027-01-20", retained: "2027-01-20", "removed.vendor.net": "2027-01-10"}, Facts: map[string]vpnAdmissionFact{confirm: {Reasons: []string{"ru_asn_ip"}}}}
	out, err := vpnFinalizeDaily(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Discovery) != 1 || out.Discovery[0]["host"] != h || out.Discovery[0]["first_seen_at"] != r.Planned || !reflect.DeepEqual(out.FirstPending[retained], m) || out.FirstPending[legacy] != nil || out.Seen["removed.vendor.net"] != "" || !reflect.DeepEqual(out.Schedule.Lanes[1], []string{confirm}) || !reflect.DeepEqual(out.Schedule.Lanes[4], []string{archive}) {
		t.Fatalf("unexpected finalization: %+v", out)
	}
	o := vpnPendingOrigin(vpnPlanOrigin{}, r.Queue[legacy], r.Planned, "external_candidate", r.Seen[legacy], false)
	if o["first_seen_quality"] != "retained_only" {
		t.Fatalf("legacy origin promoted: %v", o)
	}
	r.Targets[h]["research"] = vpnAdmissionRow{"first_seen_at": "invalid-date"}
	if _, err = vpnFinalizeDaily(r); err == nil {
		t.Fatal("accepted invalid oldest date")
	}
}

func TestVPNParkingScopeSelection(t *testing.T) {
	r := vpnParkingScopeRequest{Day: "2026-12-19", Run: "123", Limit: 2,
		Domains: map[string]vpnParkingScopeRow{
			"z.example.net":           {Status: "ready_for_parked_exclusion", Rule: "full:", Cycle: "2026-12-19", Run: "123"},
			"a.example.net":           {Status: "ready_for_parked_exclusion", Rule: "full:", Cycle: "2026-12-19", Run: "123"},
			"b.example.net":           {Status: "ready_for_parked_exclusion", Rule: "full:", Cycle: "2026-12-19", Run: "123"},
			"missing.example.net":     {Status: "ready_for_parked_exclusion", Rule: "full:", Cycle: "2026-12-19", Run: "123"},
			"pending.example.net":     {Status: "ready_for_parked_exclusion", Rule: "full:", Cycle: "2026-12-19", Run: "123"},
			"scoped.example.net":      {Status: "ready_for_parked_exclusion", Rule: "full:", Cycle: "2026-12-19", Run: "123", HasScope: true},
			"suffix.example.net":      {Status: "ready_for_parked_exclusion", Rule: "domain:", Cycle: "2026-12-19", Run: "123"},
			"stale.example.net":       {Status: "ready_for_parked_exclusion", Rule: "full:", Cycle: "2026-12-18", Run: "123"},
			"wrong-run.example.net":   {Status: "ready_for_parked_exclusion", Rule: "full:", Cycle: "2026-12-19", Run: "124"},
			"quarantined.example.net": {Status: "parking_quarantine", Rule: "full:", Cycle: "2026-12-19", Run: "123"},
			"compact.ru":              {Status: "ready_for_parked_exclusion", Rule: "full:", Cycle: "2026-12-19", Run: "123"},
		}, Missing: []string{"missing.example.net"}, Pending: []string{"pending.example.net"}}
	got, err := vpnParkingScopeSelect(r)
	if err != nil || !reflect.DeepEqual(got, []string{"a.example.net", "b.example.net"}) {
		t.Fatalf("scope hosts=%v err=%v", got, err)
	}
	r.Limit = 0
	got, err = vpnParkingScopeSelect(r)
	if err != nil || len(got) != 0 {
		t.Fatalf("zero cap hosts=%v err=%v", got, err)
	}
	r.Limit = vpnLifecycleCap + 1
	if _, err = vpnParkingScopeSelect(r); err == nil {
		t.Fatal("accepted excessive scope cap")
	}
	r.Limit = 10
	r.Run = ""
	if _, err = vpnParkingScopeSelect(r); err == nil {
		t.Fatal("accepted empty run identity")
	}
}

func TestVPNLifecycleSevenDayMonitorCadenceAndSuspiciousRouting(t *testing.T) {
	dueHost := "due7.vendor.net"
	notDueHost := "notdue6.vendor.net"
	parkingHost := "parking8.vendor.net"
	r := vpnLifecycleRequest{
		Day:   "2027-02-08",
		Limit: vpnLifecycleCap,
		Exact: []string{dueHost, notDueHost, parkingHost},
		Domains: map[string]vpnAdmissionRow{
			dueHost:     {"source": vpnMonitorCohort, "cycle_key": "2027-02-01"},
			notDueHost:  {"source": vpnMonitorCohort, "cycle_key": "2027-02-02"},
			parkingHost: {"source": vpnMonitorCohort, "cycle_key": "2027-01-31", "parking_receipts": true},
		},
	}
	got, err := vpnMonitorDue(r, func(string) bool { return true })
	if err != nil || !reflect.DeepEqual(got, []string{dueHost}) {
		t.Fatalf("7-day cadence due=%v want=[%s] err=%v", got, dueHost, err)
	}
	r.Day = "2027-02-09"
	got, err = vpnMonitorDue(r, func(string) bool { return true })
	if err != nil || !reflect.DeepEqual(got, []string{parkingHost, dueHost, notDueHost}) {
		t.Fatalf("9-day parking + 7-day monitor due=%v err=%v", got, err)
	}
	// Suspicious host detected by prescreen health is routed to VPN checks immediately.
	suspicious := "suspicious.vendor.net"
	lt := vpnLifecycleRequest{
		Day:        "2027-02-08",
		Limit:      vpnLifecycleCap,
		Categories: map[string]officialCategory{"RU": {Full: []string{suspicious, notDueHost}}},
		Domains:    map[string]vpnAdmissionRow{notDueHost: {"source": vpnMonitorCohort, "cycle_key": "2027-02-07"}},
		Health:     map[string]vpnAdmissionRow{suspicious: {"dns": false, "tls": false}},
		Facts:      map[string]vpnAdmissionFact{suspicious: {Degraded: true}},
	}
	out, err := vpnLifecycleTargets(lt)
	if err != nil || !reflect.DeepEqual(out.Monitor, []string{suspicious}) || out.Targets[suspicious]["scheduler_degradation"] != true {
		t.Fatalf("suspicious host not routed to VPN monitor: %+v err=%v", out, err)
	}
}

func TestVPNLifecycleRestoredTriggeredAndTailBeyondCap(t *testing.T) {
	critical := "critical.vendor.net"
	restored := "restored.vendor.net"
	retired := "retired.vendor.net"
	full := []string{critical, restored, retired}
	domains := map[string]vpnAdmissionRow{
		critical: {"source": vpnMonitorCohort, "cycle_key": "2027-01-23", "parking_receipts": true},
		restored: {"source": vpnMonitorCohort, "cycle_key": "2027-01-31"},
	}
	entries := map[string]vpnLifecycleEntry{
		restored: {Status: "restored", Rule: "full:" + restored, Operation: "op-restored", Restored: "2027-01-25"},
		retired:  {Status: "retired", Rule: "full:" + retired, Operation: "op-retired", Review: "2027-03-01"},
	}
	health := map[string]vpnAdmissionRow{
		restored: {"http": json.Number("503")},
		retired:  {"http": json.Number("503")},
	}
	facts := map[string]vpnAdmissionFact{
		restored: {Degraded: true},
		retired:  {Degraded: true},
	}
	degraded := make([]string, 14)
	for i := range degraded {
		h := fmt.Sprintf("tail-%02d.vendor.net", i)
		degraded[i] = h
		full = append(full, h)
		domains[h] = vpnAdmissionRow{"source": vpnMonitorCohort, "cycle_key": "2027-01-31"}
		health[h] = vpnAdmissionRow{"dns": false, "tls": false}
		facts[h] = vpnAdmissionFact{Degraded: true}
	}
	routine := make([]string, 5)
	for i := range routine {
		h := fmt.Sprintf("routine-%02d.vendor.net", i)
		routine[i] = h
		full = append(full, h)
		domains[h] = vpnAdmissionRow{"source": vpnMonitorCohort, "cycle_key": "2027-01-20"}
	}
	req := vpnLifecycleRequest{
		Day:        "2027-02-01",
		Limit:      vpnLifecycleCap,
		Entries:    entries,
		Domains:    domains,
		Categories: map[string]officialCategory{"RU": {Full: full}},
		Health:     health,
		Facts:      facts,
	}
	out, err := vpnLifecycleTargets(req)
	if err != nil {
		t.Fatal(err)
	}
	if out.Targets[retired] != nil {
		t.Fatalf("retired host admitted: %+v", out.Targets[retired])
	}
	if out.Monitor[0] != critical {
		t.Fatalf("critical host not first: %v", out.Monitor)
	}
	// 1 critical + 1 restored (triggered) + 14 tail degraded = 16; no routine due overflow.
	if len(out.Monitor) != 16 {
		t.Fatalf("monitor len=%d want=16: %v", len(out.Monitor), out.Monitor)
	}
	monitorSet := vpnAdmissionSet(out.Monitor)
	if !monitorSet[restored] {
		t.Fatalf("restored degraded host dropped as retired: %v", out.Monitor)
	}
	for _, h := range degraded {
		if !monitorSet[h] {
			t.Fatalf("degraded tail host %s lost: %v", h, out.Monitor)
		}
	}
	for _, h := range routine {
		if monitorSet[h] {
			t.Fatalf("routine due host %s overflowed past cap: %v", h, out.Monitor)
		}
	}
	req.Limit = 0
	req.Targets = map[string]vpnAdmissionRow{}
	zero, err := vpnLifecycleTargets(req)
	if err != nil || len(zero.Monitor) != 0 {
		t.Fatalf("Limit=0 admitted monitors: %v err=%v", zero.Monitor, err)
	}
}
