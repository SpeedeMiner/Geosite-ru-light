package journal

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func transitionFixture(t *testing.T) (map[string]any, map[string]any) {
	t.Helper()
	commit, id, newID := strings.Repeat("b", 40), strings.Repeat("a", 64), strings.Repeat("c", 64)
	stamp := "2026-12-17T12:34:56.123456+00:00"
	row := func(host, kind, status string) map[string]any {
		return map[string]any{"domain": host, "rule_type": kind, "quarantine_status": status, "metadata": map[string]any{"integer": json.Number("9007199254740993"), "unicode": "ёж😀", "n": json.Number("1.0")}}
	}
	p := row("add.example", "domain:", "ready_for_promotion")
	e := row("remove.example", "domain:", "ready_for_unregistered_exclusion")
	retired := row("park.example", "full:", "ready_for_parked_exclusion")
	retired["parking_shadow_only"] = true
	recovered := row("restore.example", "full:", "excluded")
	recovered["retirement_operation_id"] = id
	recovered["parking_shadow_only"] = false
	obs := map[string]any{"operation_id": id, "status": "ready_for_recovery", "receipts": []any{"proof"}}
	history := map[string]any{"old": map[string]any{"unchanged": true}}
	state := map[string]any{"schema_version": json.Number("2"), "domains": map[string]any{"add.example": p, "remove.example": e, "park.example": retired, "restore.example": recovered, "untouched.example": row("untouched.example", "full:", "active")}, "recovery_observations": map[string]any{"restore.example": obs}, "recovery_applied": history, "extra": []any{"keep"}}
	hash := func(v any) string {
		d, e := JournalLogicalDigest(v)
		if e != nil {
			t.Fatal(e)
		}
		return d
	}
	op := func(row map[string]any, rule string) map[string]any {
		return map[string]any{"host": row["domain"], "rule": rule, "state_row_sha256": hash(row)}
	}
	add := op(p, "full:add.example")
	remove := op(e, "domain:remove.example")
	park := op(retired, "full:park.example")
	park["kind"] = "parking_retirement"
	park["registry_entry"] = map[string]any{"operation_id": newID}
	restore := op(recovered, "full:restore.example")
	restore["kind"] = "parking_recovery"
	restore["operation_id"] = id
	restore["recovery_state_sha256"] = hash(obs)
	restore["recovery_event"] = map[string]any{"operation_id": id}
	restore["reasons"] = []any{"reason"}
	usage := map[string]any{"promotions": json.Number("48"), "exclusions": json.Number("18")}
	receipt := map[string]any{"state_sha256": hash(state), "blocked_by_cap": false, "previous_cycle_usage": usage, "promotions": []any{add, restore}, "exclusions": []any{remove, park}}
	q := map[string]any{"state": state, "receipt": receipt, "record": map[string]any{"target_main": commit, "event": "schedule"}, "usage": map[string]any{"promotions": json.Number("48"), "exclusions": json.Number("18")}, "commit": commit, "stamps": map[string]any{"add.example": stamp, "remove.example": stamp, "park.example": stamp, "restore.example": stamp}}
	// Independent expected State, retaining all unrelated fields and the
	// retired source row when recording a recovery.
	raw, _ := stateCodecCanonical(state)
	expected, err := stateCodecParse(raw)
	if err != nil {
		t.Fatal(err)
	}
	domains := JournalObject(expected["domains"])
	for host, status := range map[string]string{"add.example": "promoted", "remove.example": "excluded", "park.example": "excluded"} {
		r := JournalObject(domains[host])
		r["quarantine_status"] = status
		r["applied_commit"] = commit
		r["applied_at"] = stamp
	}
	r := JournalObject(domains["park.example"])
	r["parking_shadow_only"] = false
	r["retirement_operation_id"] = newID
	JournalObject(expected["recovery_applied"])[id] = map[string]any{"host": "restore.example", "rule": "full:restore.example", "operation_id": id, "recovery_event": restore["recovery_event"], "observation": obs, "reasons": restore["reasons"], "applied_commit": commit, "applied_at": stamp}
	delete(JournalObject(expected["recovery_observations"]), "restore.example")
	return q, expected
}

func TestJournalReceiptTransition(t *testing.T) {
	for _, replay := range []bool{false, true} {
		q, expected := transitionFixture(t)
		if !replay {
			delete(q, "record")
			delete(q, "usage")
		}
		got, e := JournalReceiptTransition(q)
		if e != nil || !reflect.DeepEqual(got, expected) {
			t.Fatalf("replay=%v: %v, %v", replay, e, got)
		}
	}
	for _, fault := range []string{"state-digest", "row-digest", "status", "rule", "duplicate", "missing-row", "cap", "negative-usage", "overflow-usage", "usage-mismatch", "blocked", "missing-stamp", "non-utc-stamp", "invalid-stamp", "zero-year", "short-hour", "extra-stamp", "shadow", "manual", "recovery-digest", "retirement-id", "wrong-commit"} {
		t.Run(fault, func(t *testing.T) {
			q, _ := transitionFixture(t)
			r := JournalObject(q["receipt"])
			state := JournalObject(q["state"])
			rows := JournalObject(state["domains"])
			p := JournalObject(r["promotions"].([]any)[0])
			recovery := JournalObject(r["promotions"].([]any)[1])
			park := JournalObject(r["exclusions"].([]any)[1])
			stamps := JournalObject(q["stamps"])
			switch fault {
			case "state-digest":
				r["state_sha256"] = "bad"
			case "row-digest":
				p["state_row_sha256"] = "bad"
			case "status":
				row := JournalObject(rows["add.example"])
				row["quarantine_status"] = "quarantined"
				p["state_row_sha256"], _ = JournalLogicalDigest(row)
				r["state_sha256"], _ = JournalLogicalDigest(state)
			case "rule":
				p["rule"] = "domain:add.example"
			case "duplicate":
				r["promotions"] = []any{p, p}
			case "missing-row":
				p["host"] = "absent.example"
			case "cap", "negative-usage", "overflow-usage":
				n := map[string]string{"cap": "49", "negative-usage": "-1", "overflow-usage": "99999999999999999999999"}[fault]
				JournalObject(r["previous_cycle_usage"])["promotions"] = json.Number(n)
				JournalObject(q["usage"])["promotions"] = json.Number(n)
			case "usage-mismatch":
				JournalObject(q["usage"])["exclusions"] = json.Number("0")
			case "blocked":
				r["blocked_by_cap"] = true
			case "missing-stamp":
				delete(stamps, "add.example")
			case "non-utc-stamp":
				stamps["add.example"] = "2026-12-17T12:34:56+01:00"
			case "invalid-stamp":
				stamps["add.example"] = "2026-02-30T00:00:00Z"
			case "zero-year":
				stamps["add.example"] = "0000-12-17T00:00:00Z"
			case "short-hour":
				stamps["add.example"] = "2026-12-17T1:00:00Z"
			case "extra-stamp":
				stamps["other.example"] = "2026-12-17T12:34:56Z"
			case "shadow":
				p["decision"] = "shadow"
			case "manual":
				JournalObject(q["record"])["event"] = "workflow_dispatch"
			case "recovery-digest":
				recovery["recovery_state_sha256"] = "bad"
			case "retirement-id":
				JournalObject(park["registry_entry"])["operation_id"] = "bad"
			case "wrong-commit":
				q["commit"] = strings.Repeat("c", 40)
			}
			if _, e := JournalReceiptTransition(q); e == nil {
				t.Fatal("accepted invalid transition")
			}
		})
	}
}
