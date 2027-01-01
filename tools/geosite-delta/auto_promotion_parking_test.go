package main

import (
	"strings"
	"testing"
)

func TestParkingValidateCannotApply(t *testing.T) {
	mode, err := autoPromoEffectiveMode("apply", "schedule", autoPromoMainRef, true, "validate")
	if err != nil || mode != "dry-run" {
		t.Fatalf("parking validation must force dry-run: %s %v", mode, err)
	}
}

func TestParkingApplyFollowsPromotionWriteGate(t *testing.T) {
	for _, tc := range []struct {
		name, promotion, event, ref string
		ready                       bool
		want                        string
	}{
		{"scheduled main", "apply", "schedule", autoPromoMainRef, true, "apply"},
		{"manual main", "apply", "workflow_dispatch", autoPromoMainRef, true, "apply"},
		{"pull request", "apply", "pull_request", autoPromoMainRef, true, "dry-run"},
		{"wrong ref", "apply", "schedule", "refs/heads/other", true, "dry-run"},
		{"missing evidence", "apply", "schedule", autoPromoMainRef, false, "dry-run"},
		{"promotion shadow", "shadow", "schedule", autoPromoMainRef, true, "dry-run"},
		{"inherited apply", "apply", "schedule", autoPromoMainRef, true, "apply"},
		{"inherited dry-run", "dry-run", "schedule", autoPromoMainRef, true, "dry-run"},
		{"explicit shadow override", "apply", "schedule", autoPromoMainRef, true, "apply"},
		{"explicit validate override", "apply", "schedule", autoPromoMainRef, true, "dry-run"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parking := ""
			switch tc.name {
			case "explicit shadow override":
				parking = "shadow"
			case "explicit validate override":
				parking = "validate"
			}
			mode, err := autoPromoEffectiveMode(tc.promotion, tc.event, tc.ref, tc.ready, parking)
			if err != nil || mode != tc.want {
				t.Fatalf("mode=%q err=%v, want %q", mode, err, tc.want)
			}
		})
	}
}

func TestAutoPromoParkingModeInheritanceAndOverrides(t *testing.T) {
	for _, tc := range []struct {
		promotion, parking, want string
	}{
		{"apply", "", "apply"},
		{"shadow", "", "shadow"},
		{"", "", "shadow"},
		{"apply", "shadow", "shadow"},
		{"apply", "validate", "validate"},
		{"shadow", "validate", "validate"},
	} {
		got, err := autoPromoParkingMode(tc.promotion, tc.parking)
		if err != nil || got != tc.want {
			t.Errorf("promotion=%q parking=%q: got %q err=%v, want %q", tc.promotion, tc.parking, got, err, tc.want)
		}
	}
}

func TestParkingValidationCaps(t *testing.T) {
	used := map[string]int{"promotions": 49, "exclusions": 19}
	if autoPromoCapExceeded(1, 1, used) || !autoPromoCapExceeded(2, 1, used) || !autoPromoCapExceeded(1, 2, used) {
		t.Fatal("parking operations must count against the shared cycle caps")
	}
	for _, mode := range []string{"invalid", "APPLY", "shadow ", "validatee"} {
		if _, err := autoPromoEffectiveMode("apply", "schedule", autoPromoMainRef, true, mode); err == nil {
			t.Fatalf("accepted parking mode %q", mode)
		}
	}
}

func TestParkingShadowMissingProofIsHeld(t *testing.T) {
	state := map[string]any{"domains": map[string]any{
		"example.org": map[string]any{"quarantine_status": "ready_for_parked_exclusion", "cycle_key": "2026-12-24"},
	}, "recovery_observations": map[string]any{
		"other.example": map[string]any{"status": "ready_for_recovery", "last_cycle": "2026-12-24"},
	}}
	retire, recover := autoPromoParkingShadow(state, map[string]rules{"RU": {}}, nil, nil, nil, nil,
		"2026-12-24", "", nil, nil, map[string]any{"domains": map[string]any{}}, nil, nil)
	if len(vpnAdmissionList(retire["proposals"])) != 0 || len(vpnAdmissionList(recover["proposals"])) != 0 ||
		len(vpnAdmissionList(retire["holds"])) != 1 || len(vpnAdmissionList(recover["holds"])) != 1 {
		t.Fatalf("missing proofs must be held: %v %v", retire, recover)
	}
}

func TestParkingRetirementShadowMaterialize(t *testing.T) {
	q, fingerprints := lifecycleFixtures(t, "PARKED")
	row := journalObject(q["row"])
	host := journalString(row["domain"])
	_, _, _, scope := lifecycleScopeFixture()
	cycle := journalString(row["cycle_key"])
	scope["cycle_key"] = cycle
	scope["run_id"] = row["last_run_id"]
	row["parking_scope"], row["parking_receipts"] = scope, q["cycles"]
	row["parking_shadow_only"], row["published_rule"], row["rule_type"] = true, true, "full:"
	row["quarantine_status"] = "ready_for_parked_exclusion"
	state := map[string]any{"domains": map[string]any{host: row}}
	reg := map[string]any{"domains": map[string]any{}}
	files := map[string]any{journalApproved: "full:" + host + "\n", journalLocal: "full:" + host + "\n"}
	cats := map[string]rules{"RU": {full: map[string]bool{host: true}}}
	base := journalString(journalObject(vpnAdmissionList(q["cycles"])[2])["source_sha"])
	retire, recover := autoPromoParkingShadow(state, cats, nil, nil, nil, nil, cycle, base,
		func(string) string { return "example.net" }, nil, reg, fingerprints, files)
	if len(vpnAdmissionList(retire["proposals"])) != 1 {
		t.Fatalf("retirement held: %v", retire)
	}
	receipt := map[string]any{"parking_retirement_shadow": retire, "parking_recovery_shadow": recover,
		"exclusions": []any{}, "promotions": []any{}}
	if err := parkingValidateShadow(receipt, state, reg, cats, fingerprints, cycle, base, nil, nil); err != nil {
		t.Fatal(err)
	}
	op := journalObject(vpnAdmissionList(receipt["exclusions"])[0])
	for _, n := range []int{1, 2} {
		shortRow := parkingFaultClone(row)
		shortCycles := vpnAdmissionList(shortRow["parking_receipts"])[3-n:]
		shortRow["parking_receipts"] = shortCycles
		shortOp := parkingFaultClone(op)
		shortOp["cycles"] = shortCycles
		shortOp["state_row_sha256"], _ = journalLogicalDigest(shortRow)
		if parkingValidateRetirement(shortOp, shortRow, cycle, base, fingerprints) == nil {
			t.Errorf("accepted %d parked cycles", n)
		}
		shortState := map[string]any{"domains": map[string]any{host: shortRow}}
		shortRetire, _ := autoPromoParkingShadow(shortState, cats, nil, nil, nil, nil, cycle, base,
			func(string) string { return "example.net" }, nil, reg, fingerprints, files)
		if len(vpnAdmissionList(shortRetire["proposals"])) != 0 || len(vpnAdmissionList(shortRetire["holds"])) != 1 {
			t.Errorf("shadow accepted %d parked cycles: %v", n, shortRetire)
		}
	}
	paths := autoPromoMutationPaths(receipt)
	pathList := strings.Join(paths, "\n")
	if len(paths) != 3 || !strings.Contains(pathList, autoPromoRetire) || !strings.Contains(pathList, autoPromoLocal) || !strings.Contains(pathList, autoPromoApproved) {
		t.Fatalf("parking retirement paths missing: %v", paths)
	}
	if autoPromoCapExceeded(1, len(vpnAdmissionList(receipt["exclusions"])), map[string]int{"promotions": 0, "exclusions": 19}) {
		t.Fatal("a single parking exclusion should fit the shared exclusion cap")
	}
	if !autoPromoCapExceeded(1, len(vpnAdmissionList(receipt["exclusions"]))+1, map[string]int{"promotions": 0, "exclusions": 19}) {
		t.Fatal("parking exclusion must be counted by the shared exclusion cap")
	}
	receipt["parking_validation"] = map[string]any{"mode": "apply", "production_authorization": true}
	if report := autoPromoReportText(receipt); !strings.Contains(report, "Production parking authorization: true") {
		t.Fatalf("report omitted production parking authorization:\n%s", report)
	}
	for _, fault := range []string{"base", "scope", "digest", "shadow"} {
		t.Run(fault, func(t *testing.T) {
			old := op["state_row_sha256"]
			switch fault {
			case "base":
				if parkingValidateRetirement(op, row, cycle, "wrong", fingerprints) == nil {
					t.Fatal("accepted wrong base")
				}
			case "scope":
				s := op["scope"]
				op["scope"] = nil
				defer func() { op["scope"] = s }()
			case "digest":
				op["state_row_sha256"] = "wrong"
				defer func() { op["state_row_sha256"] = old }()
			case "shadow":
				op["decision"] = "shadow"
				defer delete(op, "decision")
			}
			if fault != "base" && parkingValidateRetirement(op, row, cycle, base, fingerprints) == nil {
				t.Fatal("accepted invalid operation")
			}
		})
	}
	retire, _ = autoPromoParkingShadow(state, cats, nil, nil, nil, nil, cycle, base,
		func(string) string { return "example.net" }, []string{host}, reg, fingerprints, files)
	if len(vpnAdmissionList(retire["proposals"])) != 0 {
		t.Fatal("golden host proposed")
	}
}

func TestParkingRecoveryShadowMaterialize(t *testing.T) {
	q, fingerprints := lifecycleFixtures(t, "ALIVE_RU")
	row := journalObject(q["row"])
	host := journalString(row["domain"])
	cycles := vpnAdmissionList(q["cycles"])
	for _, c := range cycles {
		journalObject(c)["reasons"] = []any{"direct_traffic_candidate"}
	}
	row["quarantine_status"], row["parking_shadow_only"], row["rule_type"] = "excluded", false, "full:"
	row["retirement_operation_id"] = "operation"
	state := map[string]any{"domains": map[string]any{host: row}, "recovery_observations": map[string]any{
		host: map[string]any{"status": "ready_for_recovery", "last_cycle": row["cycle_key"], "operation_id": "operation", "receipts": cycles},
	}}
	reg := map[string]any{"domains": map[string]any{host: map[string]any{"status": "retired", "rule": "full:" + host, "operation_id": "operation"}}}
	traffic := map[string]bool{host: true}
	_, report := autoPromoParkingShadow(state, map[string]rules{}, nil, nil, nil, traffic, "2026-12-17", "", nil, nil, reg, fingerprints, nil)
	if len(vpnAdmissionList(report["proposals"])) != 1 {
		t.Fatalf("recovery held: %v", report)
	}
	op, err := parkingMaterializeRecovery(journalObject(vpnAdmissionList(report["proposals"])[0]), state, reg)
	if err != nil {
		t.Fatal(err)
	}
	if err := parkingValidateRecovery(op, state, reg, "2026-12-17", "", nil, traffic); err != nil {
		t.Fatal(err)
	}
	if parkingValidateRecovery(op, state, reg, "2026-12-17", "", nil, nil) == nil {
		t.Fatal("accepted stale reasons")
	}
	op["registry_entry_sha256"] = "wrong"
	if parkingValidateRecovery(op, state, reg, "2026-12-17", "", nil, traffic) == nil {
		t.Fatal("accepted wrong registry")
	}
}

func TestParkingValidationReceipt(t *testing.T) {
	for _, tc := range []struct {
		name, promotion, parking string
		wantAuthorization        bool
	}{
		{"shadow", "apply", "shadow", false},
		{"validate", "apply", "validate", false},
		{"apply", "apply", "apply", true},
		{"inherited apply", "apply", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parkingMode, err := autoPromoParkingMode(tc.promotion, tc.parking)
			if err != nil {
				t.Fatal(err)
			}
			effectiveMode, err := autoPromoEffectiveMode(tc.promotion, "schedule", autoPromoMainRef, true, tc.parking)
			if err != nil {
				t.Fatal(err)
			}
			receipt := autoPromoParkingValidation(parkingMode, effectiveMode == "apply", true)
			if receipt["scheduled_evidence_ready"] != true || receipt["production_authorization"] != tc.wantAuthorization {
				t.Fatalf("unexpected receipt: %#v", receipt)
			}
		})
	}
}
