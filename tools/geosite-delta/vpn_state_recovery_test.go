package main

import "testing"

func TestRecoveryPatch(t *testing.T) {
	q := map[string]any{"day": "2026-12-19", "run": "42", "operation_id": "op", "eligible": true,
		"cycle": map[string]any{"checked_at": "now"}, "previous": map[string]any{"receipts": []any{map[string]any{"old": true}}}}
	reasons := func(c map[string]any) map[string]bool { return map[string]bool{"ru_asn_ip": true} }
	p, err := vpnRecoveryPatch(q, func(rs []any) bool { return true }, reasons)
	if err != nil || p["status"] != "ready_for_recovery" || p["next_check_on"] != "2026-12-20" {
		t.Fatalf("%+v %v", p, err)
	}
	p, err = vpnRecoveryPatch(q, func(rs []any) bool { return len(rs) == 1 }, reasons)
	if err != nil || p["status"] != "recovery_quarantine" {
		t.Fatalf("reset %+v %v", p, err)
	}
	p, err = vpnRecoveryPatch(q, func(rs []any) bool { return false }, reasons)
	if err != nil || p["status"] != "retired_waiting" || p["next_check_on"] != "2027-01-02" {
		t.Fatalf("hold %+v %v", p, err)
	}
	q["day"] = "invalid"
	if _, err = vpnRecoveryPatch(q, func(rs []any) bool { return true }, reasons); err == nil {
		t.Fatal("invalid date")
	}
}
