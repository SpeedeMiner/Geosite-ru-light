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
