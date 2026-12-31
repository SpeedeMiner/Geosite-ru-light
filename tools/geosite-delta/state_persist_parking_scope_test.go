package main

import (
	"fmt"
	"testing"
)

func TestStateParkingScopeHosts(t *testing.T) {
	const day, run = "2026-01-02", "run-1"
	domains := map[string]any{}
	row := func() map[string]any {
		return map[string]any{"quarantine_status": "ready_for_parked_exclusion", "rule_type": "full:", "cycle_key": day, "last_run_id": run, "parking_shadow_only": true}
	}
	for i := 0; i < 12; i++ {
		domains[fmt.Sprintf("host%02d.example.com", i)] = row()
	}
	scoped := row()
	scoped["parking_scope"] = map[string]any{"status": "existing"}
	domains["aaa.example.com"] = scoped
	nonShadow := row()
	nonShadow["parking_shadow_only"] = false
	domains["aab.example.com"] = nonShadow
	absent := row()
	delete(absent, "parking_shadow_only")
	domains["aac.example.com"] = absent
	hosts, err := stateParkingScopeHosts(domains, nil, nil, day, run)
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != vpnLifecycleCap {
		t.Fatalf("got %d hosts: %v", len(hosts), hosts)
	}
	for i, host := range hosts {
		if want := fmt.Sprintf("host%02d.example.com", i); host != want {
			t.Fatalf("host %d = %q, want %q", i, host, want)
		}
	}
	if _, err := stateParkingScopeHosts(domains, nil, nil, "invalid", run); err == nil {
		t.Fatal("expected invalid request error")
	}
}
