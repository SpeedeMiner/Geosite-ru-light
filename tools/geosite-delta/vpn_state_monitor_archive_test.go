package main

import "testing"

func TestVPNMonitorArchive(t *testing.T) {
	event := map[string]any{"restored_on": "2026-12-18", "recovery_id": "id"}
	r := vpnMonitorArchiveRequest{Host: "api.example.com", Day: "2026-12-19",
		Row:     vpnAdmissionRow{"quarantine_status": "excluded", "retirement_operation_id": "op"},
		Entry:   vpnAdmissionRow{"status": "restored", "operation_id": "op", "history": []any{event}},
		Applied: vpnAdmissionRow{"host": "api.example.com", "recovery_event": event}}
	action, err := vpnMonitorArchive(r)
	if err != nil || action != "retirement" {
		t.Fatalf("%q %v", action, err)
	}
	r.Day = "2026-12-18"
	if action, err = vpnMonitorArchive(r); err != nil || action != "" {
		t.Fatalf("same day: %q %v", action, err)
	}
	r.Day = "2026-12-19"
	r.Exists = true
	if _, err = vpnMonitorArchive(r); err == nil {
		t.Fatal("duplicate accepted")
	}
	r.Exists = false
	r.Row = vpnAdmissionRow{"quarantine_status": "promoted", "rule_type": "full:",
		"applied_commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "applied_at": "2026-12-18T23:00:00-02:00"}
	if action, err = vpnMonitorArchive(r); err != nil || action != "" {
		t.Fatalf("UTC day: %q %v", action, err)
	}
	r.Day = "2026-12-20"
	if action, err = vpnMonitorArchive(r); err != nil || action != "promotion" {
		t.Fatalf("%q %v", action, err)
	}
}
