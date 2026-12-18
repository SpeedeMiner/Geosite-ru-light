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
