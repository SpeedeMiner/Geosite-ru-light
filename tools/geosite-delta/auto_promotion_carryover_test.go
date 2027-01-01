package main

import (
	"fmt"
	"testing"
)

func TestAutoPromoApplyDailyCapCarryover(t *testing.T) {
	promos := make([]any, 0, 56)
	for i := 0; i < 55; i++ {
		promos = append(promos, map[string]any{"host": fmt.Sprintf("p%02d.example.net", i)})
	}
	// Duplicate host must be deduplicated, and parking_recovery must run first.
	promos = append(promos, map[string]any{"host": "p00.example.net"})
	promos = append(promos, map[string]any{"host": "z-recover.example.net", "kind": autoPromoRecKind})

	excls := make([]any, 0, 22)
	for i := 0; i < 22; i++ {
		excls = append(excls, map[string]any{"host": fmt.Sprintf("e%02d.example.net", i)})
	}

	receipt := map[string]any{
		"promotions": promos,
		"exclusions": excls,
		"holds":      []any{},
	}
	consumed := map[string]int{"promotions": 2, "exclusions": 1}
	carried := autoPromoApplyDailyCap(receipt, consumed)

	if receipt["blocked_by_cap"] != false {
		t.Fatalf("carryover should not block cycle: %v", receipt["blocked_by_cap"])
	}
	keptPromos := vpnAdmissionList(receipt["promotions"])
	keptExcls := vpnAdmissionList(receipt["exclusions"])
	if len(keptPromos) != autoPromoCap-2 {
		t.Fatalf("kept promos=%d want=%d", len(keptPromos), autoPromoCap-2)
	}
	if len(keptExcls) != autoExcludeCap-1 {
		t.Fatalf("kept excls=%d want=%d", len(keptExcls), autoExcludeCap-1)
	}
	if journalString(journalObject(keptPromos[0])["host"]) != "z-recover.example.net" {
		t.Fatalf("recovery operation should be prioritized first: %v", keptPromos[0])
	}
	carriedPromos := vpnAdmissionList(carried["promotions"])
	carriedExcls := vpnAdmissionList(carried["exclusions"])
	if len(carriedPromos) != 8 {
		t.Fatalf("carried promos=%d want=8", len(carriedPromos))
	}
	if len(carriedExcls) != 3 {
		t.Fatalf("carried excls=%d want=3", len(carriedExcls))
	}
	if len(vpnAdmissionList(receipt["holds"])) != 11 {
		t.Fatalf("expected 11 carryover holds, got %d", len(vpnAdmissionList(receipt["holds"])))
	}
}

func TestAutoPromoCarryoverCycleWindow(t *testing.T) {
	if !autoPromoCarryoverCycleAllowed("2026-12-20", "2026-12-20") {
		t.Fatal("same cycle must be allowed")
	}
	if !autoPromoCarryoverCycleAllowed("2026-12-19", "2026-12-20") {
		t.Fatal("1-day carryover must be allowed")
	}
	if !autoPromoCarryoverCycleAllowed("2026-12-13", "2026-12-20") {
		t.Fatal("7-day carryover must be allowed")
	}
	if autoPromoCarryoverCycleAllowed("2026-12-12", "2026-12-20") {
		t.Fatal("8-day carryover must be rejected as stale")
	}
	if autoPromoCarryoverCycleAllowed("2026-12-21", "2026-12-20") {
		t.Fatal("future cycle must be rejected")
	}
}

func TestAutoPromoCarryoverShadowParkingAndRecovery(t *testing.T) {
	q, fingerprints := lifecycleFixtures(t, "PARKED")
	row := journalObject(q["row"])
	host := journalString(row["domain"])
	_, _, _, scope := lifecycleScopeFixture()
	evCycle := journalString(row["cycle_key"])
	nextCycle := "2026-12-20"
	scope["cycle_key"] = evCycle
	scope["run_id"] = row["last_run_id"]
	row["parking_scope"], row["parking_receipts"] = scope, q["cycles"]
	row["parking_shadow_only"], row["published_rule"], row["rule_type"] = true, true, "full:"
	row["quarantine_status"] = "ready_for_parked_exclusion"
	state := map[string]any{"domains": map[string]any{host: row}}
	reg := map[string]any{"domains": map[string]any{}}
	files := map[string]any{journalApproved: "full:" + host + "\n", journalLocal: "full:" + host + "\n"}
	cats := map[string]rules{"RU": {full: map[string]bool{host: true}}}
	base := journalString(journalObject(vpnAdmissionList(q["cycles"])[2])["source_sha"])

	retire, _ := autoPromoParkingShadow(state, cats, nil, nil, nil, nil, nextCycle, base,
		func(string) string { return "example.net" }, nil, reg, fingerprints, files)
	if len(vpnAdmissionList(retire["proposals"])) != 1 {
		t.Fatalf("expected carried-over parking retirement proposal on %s, got %v", nextCycle, retire)
	}
	op, err := parkingMaterialize(journalObject(vpnAdmissionList(retire["proposals"])[0]))
	if err != nil {
		t.Fatal(err)
	}
	if err := parkingValidateRetirement(op, row, nextCycle, base, fingerprints); err != nil {
		t.Fatalf("expected carried-over parking retirement to validate: %v", err)
	}
	if err := parkingValidateRetirement(op, row, "2027-01-10", base, fingerprints); err == nil {
		t.Fatal("expired carryover (>7 days) must fail validation")
	}
}
