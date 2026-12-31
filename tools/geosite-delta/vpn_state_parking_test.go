package main

import "testing"

func TestParkingPatch(t *testing.T) {
	cycle := map[string]any{"checked_at": "new"}
	previous := map[string]any{"parking_receipts": []any{map[string]any{"checked_at": "old"}}}
	q := map[string]any{"eligible": true, "continuous": true, "cycle": cycle, "previous": previous}
	p := vpnParkingPatch(q, func(rs []any) bool { return len(rs) == 1 })
	if p["parking_first_seen_at"] != "new" || p["consecutive_parking_cycles"] != 1 {
		t.Fatalf("reset: %+v", p)
	}
	p = vpnParkingPatch(q, func(rs []any) bool { return true })
	if p["parking_first_seen_at"] != "old" || p["consecutive_parking_cycles"] != 2 {
		t.Fatalf("continuous: %+v", p)
	}
	if vpnParkingPatch(q, func(rs []any) bool { return false }) != nil {
		t.Fatal("unverified proof")
	}
	q["eligible"] = false
	if vpnParkingPatch(q, func(rs []any) bool { t.Fatal("unexpected proof"); return true }) != nil {
		t.Fatal("ineligible")
	}
}

func TestParkingPatchRequiredCycles(t *testing.T) {
	for _, tc := range []struct {
		verdict string
		count   int
		ready   bool
	}{{"PARKED", 1, false}, {"PARKED", 2, false}, {"PARKED", 3, true}, {"UNKNOWN", 1, true}, {"UNKNOWN", 2, false}} {
		cycles := make([]any, tc.count)
		for i := range cycles {
			cycles[i] = map[string]any{"verdict": tc.verdict, "checked_at": "time"}
		}
		patch := vpnParkingPatch(map[string]any{"eligible": true, "continuous": true, "cycle": cycles[tc.count-1], "previous": map[string]any{"parking_receipts": cycles[:tc.count-1]}}, func([]any) bool { return true })
		_, ready := patch["quarantine_status"]
		if ready != tc.ready || (ready && patch["quarantine_status"] != "ready_for_parked_exclusion") {
			t.Errorf("%s with %d cycles: %v", tc.verdict, tc.count, patch)
		}
	}
}
