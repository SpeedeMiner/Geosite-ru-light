package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	retirement "github.com/SpeedeMiner/Geosite-ru-light/data"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/vpntunnel"
)

func TestVPNRestoredCooldown(t *testing.T) {
	host := "restored.vendor.net"
	e := retirement.Entry{Status: "restored", Rule: "full:" + host, OperationID: "op", ExcludedOn: "2027-01-01", History: []json.RawMessage{json.RawMessage(`{"restored_on":"2027-01-31"}`)}}
	entry := vpnLifecycleFromRetirement(e)
	if entry.Restored != "2027-01-31" {
		t.Fatalf("restored=%s", entry.Restored)
	}
	r := vpnLifecycleRequest{Day: "2027-01-31", Limit: 10, Exact: []string{host}, Entries: map[string]vpnLifecycleEntry{host: entry}, Domains: map[string]vpnAdmissionRow{host: {"quarantine_status": "excluded", "retirement_operation_id": "op"}}, Applied: []string{"op"}}
	got, err := vpnMonitorDue(r, func(string) bool { return true })
	if err != nil || len(got) != 0 {
		t.Fatalf("premature %v %v", got, err)
	}
	r.Day = "2027-02-01"
	got, err = vpnMonitorDue(r, func(string) bool { return true })
	if err != nil || len(got) != 1 || got[0] != host {
		t.Fatalf("due %v %v", got, err)
	}
	e.Status = "retired"
	if vpnLifecycleFromRetirement(e).Restored != "" {
		t.Fatal("unexpected restored date")
	}
}

func TestVPNPublishedPrescreenInputPriorityAndDedup(t *testing.T) {
	offCats := map[string]officialCategory{
		"RU": {
			Full: []string{
				"normal.vendor.net",
				"new.vendor.net",
				"delta.vendor.net",
				"legacy.vendor.net",
				"promoted.vendor.net",
				"restored.vendor.net",
				"restored-excluded.vendor.net",
				"restored-fresh.vendor.net",
				"restored-stale.vendor.net",
				"changed.vendor.net",
				"retired.vendor.net",
				"archived.vendor.net",
				"sub.root.vendor.net",
				"blocked.vendor.net",
			},
			Suffix: []string{"root.vendor.net"},
		},
	}
	domains := map[string]vpnAdmissionRow{
		"normal.vendor.net":            {"source": vpnMonitorCohort, "rule_type": "full:"},
		"legacy.vendor.net":            {"source": vpnMonitorCohort, "rule_type": ""},
		"promoted.vendor.net":          {"source": "corporate_audit", "rule_type": "full:", "quarantine_status": "promoted"},
		"restored-excluded.vendor.net": {"source": "external_candidate", "rule_type": "full:", "quarantine_status": "excluded"},
		"restored-fresh.vendor.net":    {"source": vpnMonitorCohort, "rule_type": "full:", "cycle_key": "2027-01-31"},
		"restored-stale.vendor.net":    {"source": vpnMonitorCohort, "rule_type": "full:", "cycle_key": "2027-01-20"},
		"changed.vendor.net":           {"source": vpnMonitorCohort, "rule_type": "domain:"},
	}
	restoredHistory := []json.RawMessage{json.RawMessage(`{"restored_on":"2027-01-25"}`)}
	registry := map[string]retirement.Entry{
		"restored.vendor.net":          {Status: "restored", History: restoredHistory},
		"restored-excluded.vendor.net": {Status: "restored", History: restoredHistory},
		"restored-fresh.vendor.net":    {Status: "restored", History: restoredHistory},
		"restored-stale.vendor.net":    {Status: "restored", History: restoredHistory},
		"retired.vendor.net":           {Status: "retired"},
	}
	archiveSet := map[string]bool{"archived.vendor.net": true}
	baseTargets := map[string]vpnAdmissionRow{
		"delta.vendor.net": {"cohort": "weekly_delta"},
	}
	allowed := func(h string) bool { return h != "blocked.vendor.net" }

	published, priority := vpnPublishedPrescreenInput(offCats, domains, registry, archiveSet, baseTargets, allowed)
	wantPriority := []string{
		"changed.vendor.net",
		"delta.vendor.net",
		"new.vendor.net",
		"restored-stale.vendor.net",
		"restored.vendor.net",
	}
	wantPublished := []string{
		"changed.vendor.net",
		"delta.vendor.net",
		"legacy.vendor.net",
		"new.vendor.net",
		"normal.vendor.net",
		"restored-fresh.vendor.net",
		"restored-stale.vendor.net",
		"restored.vendor.net",
	}
	if !reflect.DeepEqual(priority, wantPriority) {
		t.Fatalf("priority=%v want=%v", priority, wantPriority)
	}
	if !reflect.DeepEqual(published, wantPublished) {
		t.Fatalf("published=%v want=%v", published, wantPublished)
	}
}

func TestVPNPrescreenPriorityToSelectCandidatesEndToEnd(t *testing.T) {
	const day = "2027-02-01"
	const newHost = "new-exact.vendor.net"
	const changedHost = "changed-rule.vendor.net"
	const legacyHost = "legacy-empty.vendor.net"
	const restoredFresh = "restored-fresh.vendor.net"
	const restoredExcluded = "restored-excluded.vendor.net"
	const promotedHost = "promoted-due.vendor.net"
	const retiredHost = "retired-stay-out.vendor.net"

	degradedHosts := make([]string, 14)
	full := []string{newHost, changedHost, legacyHost, restoredFresh, restoredExcluded, promotedHost, retiredHost}
	for i := range degradedHosts {
		h := fmt.Sprintf("deg-%02d.vendor.net", i)
		degradedHosts[i] = h
		full = append(full, h)
	}
	offCats := map[string]officialCategory{"RU": {Full: full}}
	domains := map[string]vpnAdmissionRow{
		changedHost:      {"source": vpnMonitorCohort, "rule_type": "domain:", "cycle_key": "2027-01-31"},
		legacyHost:       {"source": vpnMonitorCohort, "rule_type": "", "cycle_key": "2027-01-31"},
		restoredFresh:    {"source": vpnMonitorCohort, "rule_type": "full:", "cycle_key": "2027-01-31"},
		restoredExcluded: {"source": "external_candidate", "rule_type": "full:", "quarantine_status": "excluded", "retirement_operation_id": "op-excl"},
		promotedHost:     {"source": "corporate_audit", "rule_type": "full:", "quarantine_status": "promoted", "applied_commit": strings.Repeat("a", 40), "applied_at": "2027-01-31T10:00:00Z"},
	}
	for i, h := range degradedHosts {
		source := vpnMonitorCohort
		if i%2 == 1 {
			source = "unknown_rotation"
		}
		domains[h] = vpnAdmissionRow{"source": source, "rule_type": "full:", "cycle_key": "2027-01-31"}
	}
	restoredHist := []json.RawMessage{json.RawMessage(`{"restored_on":"2027-01-25"}`)}
	registry := map[string]retirement.Entry{
		restoredFresh:    {Status: "restored", Rule: "full:" + restoredFresh, OperationID: "op-fresh", History: restoredHist},
		restoredExcluded: {Status: "restored", Rule: "full:" + restoredExcluded, OperationID: "op-excl", History: restoredHist},
		retiredHost:      {Status: "retired", Rule: "full:" + retiredHost, OperationID: "op-ret"},
	}
	allowed := func(string) bool { return true }

	published, priority := vpnPublishedPrescreenInput(offCats, domains, registry, map[string]bool{}, map[string]vpnAdmissionRow{}, allowed)
	plan, err := vpntunnel.PrescreenPlan(vpntunnel.PrescreenRequest{
		Published:         published,
		Priority:          priority,
		Roots:             offCats["RU"].Suffix,
		Day:               day,
		LastSuccessfulDay: "2027-01-25", // catch-up: all 7 shards included
	}, vpntunnel.RuntimeDeps{ValidHost: vpnValidHost, CompactTarget: compactDiscoveryTarget})
	if err != nil {
		t.Fatal(err)
	}
	planSet := vpnAdmissionSet(plan)
	for _, h := range []string{newHost, changedHost, legacyHost, restoredFresh} {
		if !planSet[h] {
			t.Fatalf("expected %s in prescreen plan: %v", h, plan)
		}
	}
	for _, h := range []string{promotedHost, restoredExcluded, retiredHost} {
		if planSet[h] {
			t.Fatalf("unexpected non-triggered host %s in prescreen plan", h)
		}
	}
	prioritySet := vpnAdmissionSet(priority)
	if !prioritySet[newHost] || !prioritySet[changedHost] {
		t.Fatalf("expected new and changed hosts in priority: %v", priority)
	}
	if prioritySet[legacyHost] || prioritySet[restoredFresh] || prioritySet[promotedHost] || prioritySet[restoredExcluded] {
		t.Fatalf("unexpected idle host in priority: %v", priority)
	}

	health := map[string]vpnAdmissionRow{
		restoredFresh: {"dns": false, "tls": false},
		retiredHost:   {"dns": false, "tls": false},
	}
	for _, h := range degradedHosts {
		health[h] = vpnAdmissionRow{"http": json.Number("503")}
	}
	facts := vpnAdmissionFacts(domains, health)

	entries := map[string]vpnLifecycleEntry{}
	for h, e := range registry {
		entries[h] = vpnLifecycleFromRetirement(e)
	}
	life, err := vpnLifecycleTargets(vpnLifecycleRequest{
		Day:        day,
		Limit:      vpnLifecycleCap,
		Entries:    entries,
		Domains:    domains,
		Applied:    []string{"op-excl", "op-fresh"},
		Categories: offCats,
		Targets:    map[string]vpnAdmissionRow{},
		Health:     health,
		Facts:      facts,
	})
	if err != nil {
		t.Fatal(err)
	}
	if life.Targets[retiredHost] != nil {
		t.Fatalf("retired host should not be scheduled: %+v", life.Targets[retiredHost])
	}
	if life.Targets[promotedHost] == nil {
		t.Fatalf("promoted due host should be admitted as critical: %+v", life.Monitor)
	}
	if life.Targets[restoredFresh] == nil || life.Targets[restoredFresh]["scheduler_degradation"] != true {
		t.Fatalf("degraded restored host dropped from triggered: %+v", life.Targets[restoredFresh])
	}
	for _, h := range degradedHosts {
		if life.Targets[h] == nil || life.Targets[h]["scheduler_degradation"] != true {
			t.Fatalf("degraded tail host %s dropped past cap=%d", h, vpnLifecycleCap)
		}
	}

	fin, err := vpnFinalizeDaily(vpnFinalizeRequest{
		Day:        day,
		Planned:    "2027-02-01T00:00:00+00:00",
		Categories: offCats,
		Targets:    life.Targets,
		Domains:    domains,
		Facts:      facts,
		Recovery:   life.Recovery,
		Monitor:    life.Monitor,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(fin.Schedule.Keep) > vpnPlanRunCap {
		t.Fatalf("schedule exceeded vpnPlanRunCap: %d > %d", len(fin.Schedule.Keep), vpnPlanRunCap)
	}
	keepSet := vpnAdmissionSet(fin.Schedule.Keep)
	for _, h := range append([]string{promotedHost, restoredFresh}, degradedHosts...) {
		if !keepSet[h] {
			t.Fatalf("host %s lost before vpnSelectCandidates keep set", h)
		}
	}
}
