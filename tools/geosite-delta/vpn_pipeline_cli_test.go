package main

import (
	"encoding/json"
	"testing"

	retirement "github.com/SpeedeMiner/Geosite-ru-light/data"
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
				"delta.vendor.net",
				"promoted.vendor.net",
				"restored.vendor.net",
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
		"normal.vendor.net":   {"source": vpnMonitorCohort, "rule_type": "full:"},
		"promoted.vendor.net": {"source": "corporate_audit", "rule_type": "full:", "quarantine_status": "promoted"},
		"changed.vendor.net":  {"source": vpnMonitorCohort, "rule_type": "domain:"},
	}
	registry := map[string]retirement.Entry{
		"restored.vendor.net": {Status: "restored"},
		"retired.vendor.net":  {Status: "retired"},
	}
	archiveSet := map[string]bool{"archived.vendor.net": true}
	baseTargets := map[string]vpnAdmissionRow{
		"delta.vendor.net": {"cohort": "weekly_delta"},
	}
	allowed := func(h string) bool { return h != "blocked.vendor.net" }

	published, priority := vpnPublishedPrescreenInput(offCats, domains, registry, archiveSet, baseTargets, allowed)
	wantPriority := []string{"changed.vendor.net", "delta.vendor.net", "promoted.vendor.net", "restored.vendor.net"}
	wantPublished := []string{"changed.vendor.net", "delta.vendor.net", "normal.vendor.net", "restored.vendor.net"}
	if len(priority) != len(wantPriority) {
		t.Fatalf("priority=%v want=%v", priority, wantPriority)
	}
	for i := range wantPriority {
		if priority[i] != wantPriority[i] {
			t.Fatalf("priority=%v want=%v", priority, wantPriority)
		}
	}
	if len(published) != len(wantPublished) {
		t.Fatalf("published=%v want=%v", published, wantPublished)
	}
	for i := range wantPublished {
		if published[i] != wantPublished[i] {
			t.Fatalf("published=%v want=%v", published, wantPublished)
		}
	}
}
