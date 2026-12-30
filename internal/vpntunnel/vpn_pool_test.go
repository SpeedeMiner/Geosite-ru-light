package vpntunnel

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestVPNPoolHintsAndDiversity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "prefixes")
	if err := os.WriteFile(path, []byte("11.0.0.0/8 # AS12389\n11.1.0.0/16 # AS1 AS2\n12.0.0.0/8 # AS12714\n"), 0600); err != nil {
		t.Fatal(err)
	}
	day := "2026-12-19"
	r := vpnPoolRequest{MaxServers: 2, MaxAttempts: 6, Day: &day, HintsPath: path,
		Servers: []vpnPoolServer{
			{IP: "11.2.0.1", Host: "vpn1", Score: 100},
			{IP: "11.3.0.1", Host: "vpn2", Score: 99},
			{IP: "11.1.0.1", Host: "vpn3", Score: 98},
			{IP: "12.1.0.1", Host: "vpn4", Source: "VPNOBRATNO"},
			{IP: "13.1.0.1", Host: "VPN1."},
			{IP: "12.1.0.1", Host: "alias"},
		}}
	got, err := vpnSelectPool(r)
	if err != nil {
		t.Fatal(err)
	}
	selected := got["selected"].([]map[string]int)
	if len(selected) != 4 {
		t.Fatalf("dedup: %v", selected)
	}
	hints := map[int]bool{}
	for _, s := range selected[:3] {
		hints[s["hint"]] = true
	}
	if !hints[0] || !hints[12389] || !hints[12714] {
		t.Fatalf("diversity: %v", selected)
	}
	again, err := vpnSelectPool(r)
	if err != nil || !reflect.DeepEqual(got, again) {
		t.Fatalf("unstable: %v %v", again, err)
	}
	r.MaxAttempts = 7
	if _, err = vpnSelectPool(r); err == nil {
		t.Fatal("accepted invalid cap")
	}
	if err = os.WriteFile(path, []byte("11.1.2.3/8 # AS1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = vpnPoolHints(path); err == nil {
		t.Fatal("accepted noncanonical prefix")
	}
}

func TestVPNBudgetSkipsAndFailures(t *testing.T) {
	r := vpnBudgetRequest{Limit: 6, Required: 2, Operation: "next",
		Servers: []vpnBudgetServer{{IP: "11.1.0.1", Hint: 123, Score: 10}, {IP: "12.1.0.1", Hint: 456}}}
	s, i, err := vpnBudgetStep(r)
	if err != nil || i != 0 {
		t.Fatalf("first: %d %v", i, err)
	}
	r.State = s
	r.Operation = "finish"
	r.Servers = r.Servers[:1]
	r.Outcome = "degraded"
	s, _, err = vpnBudgetStep(r)
	if err != nil || s.Charged != 1 || s.Failed != 1 {
		t.Fatalf("degraded: %+v %v", s, err)
	}
	r.State = s
	r.Operation = "next"
	r.Degraded = []int{123}
	r.Servers = append(r.Servers, vpnBudgetServer{IP: "12.1.0.1", Hint: 456})
	s, i, err = vpnBudgetStep(r)
	if err != nil || i != 1 {
		t.Fatalf("defer degraded: %d %v", i, err)
	}
	r.State = s
	r.Operation = "finish"
	r.Servers = r.Servers[1:]
	r.Outcome = "healthy"
	r.Connected = true
	r.Tested = 2
	r.Targets = 2
	s, _, err = vpnBudgetStep(r)
	if err != nil || s.Healthy != 1 || s.Charged != 2 {
		t.Fatalf("healthy: %+v %v", s, err)
	}
	r.State = s
	r.Operation = "next"
	r.Expired = true
	s, i, err = vpnBudgetStep(r)
	if err != nil || i != -1 || s.Stop != "wall_clock_exhausted" {
		t.Fatalf("deadline: %+v %v", s, err)
	}
}

func TestVPNPoolAndBudgetAllow32PreAdmissionCandidates(t *testing.T) {
	servers := make([]vpnPoolServer, 32)
	budgetServers := make([]vpnBudgetServer, 32)
	for i := range servers {
		ip := fmt.Sprintf("91.%d.1.1", i+1)
		servers[i] = vpnPoolServer{IP: ip, Host: fmt.Sprintf("vpn%d.opengw.net", i+1)}
		budgetServers[i] = vpnBudgetServer{IP: ip, Catalog: "VPNOBRATNO"}
	}
	selected, err := vpnSelectPool(vpnPoolRequest{Servers: servers, MaxServers: 2, MaxAttempts: 6})
	if err != nil {
		t.Fatal(err)
	}
	if got := len(selected["selected"].([]map[string]int)); got != 32 {
		t.Fatalf("selected %d candidates, want 32", got)
	}

	r := vpnBudgetRequest{Limit: 6, Required: 2, Operation: "finish", Servers: budgetServers[:1]}
	state := vpnBudgetState{}
	for i := 0; i < vpnPreAdmissionCap; i++ {
		r.State = state
		state, _, err = vpnBudgetStep(r)
		if err != nil {
			t.Fatal(err)
		}
	}
	if state.PreAdmissionFails != 32 || state.Charged != 0 {
		t.Fatalf("pre-admission accounting = %+v", state)
	}
	r.Operation = "next"
	r.State = state
	state, index, err := vpnBudgetStep(r)
	if err != nil || index != -1 || state.Stop != "pre_admission_fail_cap" || state.Charged > 6 {
		t.Fatalf("cap state = %+v, index %d, err %v", state, index, err)
	}
}
