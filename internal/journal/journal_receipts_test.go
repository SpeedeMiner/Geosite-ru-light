package journal

import (
	"encoding/json"
	"strings"
	"testing"
)

func receiptHistoryFixture() map[string]any {
	// Deliberately use nonchronological paths: recovery precedes both retirements.
	host := "fixture.example"
	a, b, c, d := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40), strings.Repeat("d", 40)
	old, newID := strings.Repeat("1", 64), strings.Repeat("2", 64)
	event := map[string]any{"operation_id": old, "restored_on": "2026-12-17"}
	cycles := []any{map[string]any{"run": "42"}}
	reasons := []any{"trusted_external_ru_feed"}
	recovery := map[string]any{"kind": "parking_recovery", "host": host, "operation_id": old, "rule": "full:" + host, "recovery_event": event, "cycles": cycles, "reasons": reasons}
	entry := func(id, day string) map[string]any { return map[string]any{"operation_id": id, "excluded_on": day} }
	retire := func(id, day string) map[string]any {
		return map[string]any{"kind": "parking_retirement", "host": host, "registry_entry": entry(id, day)}
	}
	record := func(tip, commit, day string, p, e []any) map[string]any {
		return map[string]any{"path": "data/auto-promotion-receipts/" + tip + ".json", "commit": commit, "receipt": map[string]any{"schema_version": json.Number("1"), "state_tip": tip, "dry_run": false, "validation": "full_build_and_semantic_gate_passed", "validated_dat_sha256": strings.Repeat("f", 64), "cycle_key": day, "promotions": p, "exclusions": e}}
	}
	row := func(id, commit string) map[string]any {
		return map[string]any{"domain": host, "quarantine_status": "excluded", "applied_commit": commit, "retirement_operation_id": id}
	}
	return map[string]any{"state": map[string]any{"domains": map[string]any{host: row(newID, d)}, "retirement_archive": map[string]any{old: row(old, b)}, "promotion_archive": map[string]any{host: map[string]any{"quarantine_status": "promoted", "applied_commit": a}}, "recovery_applied": map[string]any{old: map[string]any{"host": host, "rule": "full:" + host, "applied_commit": c, "recovery_event": event, "reasons": reasons, "observation": map[string]any{"receipts": cycles}}}}, "receipts": []any{record(a, c, "2026-12-17", []any{recovery}, []any{}), record(b, d, "2026-12-18", []any{}, []any{retire(newID, "2026-12-18")}), record(c, b, "2026-12-01", []any{}, []any{retire(old, "2026-12-01")}), record(d, a, "2026-11-30", []any{map[string]any{"host": host}}, []any{})}}
}
func TestJournalReceiptHistory(t *testing.T) {
	q := receiptHistoryFixture()
	result, e := JournalReceiptHistory(q)
	if e != nil {
		t.Fatal(e)
	}
	out := JournalObject(result)
	entries := out["generations"].(map[string][]any)["fixture.example"]
	if len(entries) != 2 || JournalObject(entries[0])["excluded_on"] != "2026-12-01" || out["usage"].(map[string]map[string]int)["2026-12-17"]["promotions"] != 1 {
		t.Fatal(out)
	}
	for _, name := range []string{"path", "commit", "schema", "cycle", "dry-run", "shadow", "duplicate-recovery", "duplicate-retirement", "duplicate-archived-promotion", "missing-row", "orphan-recovery", "orphan-promotion", "orphan-retirement", "wrong-recovery-reasons", "wrong-recovery-cycles", "wrong-recovery-event", "wrong-recovery-rule", "wrong-retirement-host"} {
		t.Run(name, func(t *testing.T) {
			q := receiptHistoryFixture()
			state := JournalObject(q["state"])
			rows := q["receipts"].([]any)
			rec := JournalObject(JournalObject(rows[0])["receipt"])
			op := JournalObject(rec["promotions"].([]any)[0])
			ret := JournalObject(JournalObject(rows[2])["receipt"])["exclusions"].([]any)
			old := strings.Repeat("1", 64)
			switch name {
			case "path":
				JournalObject(rows[0])["path"] = "other.json"
			case "commit":
				JournalObject(rows[0])["commit"] = strings.Repeat("e", 40)
			case "schema":
				rec["schema_version"] = true
			case "cycle":
				rec["cycle_key"] = "2026-02-29"
			case "dry-run":
				rec["dry_run"] = true
			case "shadow":
				op["kind"] = "shadow"
			case "duplicate-recovery":
				rec["promotions"] = []any{op, op}
			case "duplicate-retirement":
				JournalObject(JournalObject(rows[2])["receipt"])["exclusions"] = append(ret, ret[0])
			case "duplicate-archived-promotion":
				r := JournalObject(JournalObject(rows[3])["receipt"])
				r["promotions"] = append(r["promotions"].([]any), r["promotions"].([]any)[0])
			case "missing-row":
				delete(JournalObject(state["retirement_archive"]), old)
			case "orphan-recovery":
				JournalObject(state["recovery_applied"])["extra"] = map[string]any{}
			case "orphan-promotion":
				JournalObject(state["promotion_archive"])["extra.example"] = map[string]any{}
			case "orphan-retirement":
				JournalObject(state["retirement_archive"])["extra"] = map[string]any{}
			case "wrong-recovery-reasons":
				op["reasons"] = []any{}
			case "wrong-recovery-cycles":
				op["cycles"] = []any{}
			case "wrong-recovery-event":
				op["recovery_event"] = map[string]any{}
			case "wrong-recovery-rule":
				op["rule"] = "domain:fixture.example"
			case "wrong-retirement-host":
				JournalObject(JournalObject(state["retirement_archive"])[old])["domain"] = "wrong.example"
			}
			if _, e := JournalReceiptHistory(q); e == nil {
				t.Fatal("accepted invalid history")
			}
		})
	}
}
func TestJournalReceiptTarget(t *testing.T) {
	for _, fault := range []string{"", "binding", "cycle", "commit", "legacy-recovery", "empty", "missing"} {
		t.Run(fault, func(t *testing.T) {
			h := receiptHistoryFixture()
			state := JournalObject(h["state"])
			item := JournalObject(h["receipts"].([]any)[0])
			receipt := JournalObject(item["receipt"])
			r, _, _ := journalReleaseFixture()
			r["target_main"] = item["commit"]
			r["base_state"] = receipt["state_tip"]
			r["cycle"] = receipt["cycle_key"]
			receipt["base_main"] = r["base_main"]
			receipt["validated_bundle_sha256"] = r["bundle_sha256"]
			receipt["validated_dat_sha256"] = r["dat_sha256"]
			receipt["rolling_sha256"] = r["rolling_sha256"]
			switch fault {
			case "binding":
				receipt["validated_dat_sha256"] = "wrong"
			case "cycle":
				receipt["cycle_key"] = "2026-12-01"
			case "commit":
				r["target_main"] = strings.Repeat("e", 40)
			case "legacy-recovery":
				r["schema_version"] = json.Number("1")
			case "empty":
				receipt["promotions"] = []any{}
			case "missing":
				state["domains"] = map[string]any{}
			}
			_, e := journalReceiptTarget(map[string]any{"record": r, "receipt": receipt, "state": state})
			if (e != nil) != (fault != "") {
				t.Fatal(e)
			}
		})
	}
}

func TestJournalSecondPromotionUsage(t *testing.T) {
	q := receiptHistoryFixture()
	result, err := JournalReceiptHistory(q)
	if err != nil {
		t.Fatal(err)
	}
	counts := JournalObject(result)["usage"].(map[string]map[string]int)
	day := "2026-12-17"
	actual := journalUsageNumbers(counts)[day].(map[string]any)
	receipt := map[string]any{"blocked_by_cap": false, "previous_cycle_usage": map[string]any{"promotions": json.Number("1"), "exclusions": json.Number("0")}}
	if err := journalTransitionUsage(receipt, actual); err != nil {
		t.Fatal(err)
	}
	counts[day]["promotions"]++
	receipt["previous_cycle_usage"] = map[string]any{"promotions": json.Number("2"), "exclusions": json.Number("0")}
	if err := journalTransitionUsage(receipt, journalUsageNumbers(counts)[day].(map[string]any)); err != nil {
		t.Fatal(err)
	}
}
