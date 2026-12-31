package journal

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func journalMutationFixture() map[string]any {
	return map[string]any{"files": map[string]any{
		JournalLocal:        "# keep ё\r\nfull:Remove.Example # old\nfull:api.remove.example\u2028domain:gone.example\nfull:add.example\n\n",
		JournalApproved:     "domain-full,remove.example\n domain-suffix,gone.example\n# preserve\n",
		JournalUnregistered: "package ruunregistered\nvar domains = [...]string{\n\t\"z.example\",\n}\n// end\n",
		JournalFullLosses:   "var autoVerifiedFullLosses = [...]string{\n\t\"z.example\",\n}\n",
	}, "receipt": map[string]any{"blocked_by_cap": false, "promotions": []any{map[string]any{"host": "add.example", "rule": "full:add.example"}}, "exclusions": []any{map[string]any{"host": "remove.example", "rule": "full:remove.example"}, map[string]any{"host": "gone.example", "rule": "domain:gone.example"}}}}
}
func TestJournalReceiptMutation(t *testing.T) {
	q := journalMutationFixture()
	got, e := JournalReceiptMutation(q)
	want := map[string]string{JournalLocal: "# keep ё\nfull:api.remove.example\n\n\n# Verified automatic exact additions\nfull:add.example\n", JournalApproved: "# preserve\n\n# Verified automatic exact additions\nfull:add.example\n", JournalUnregistered: "package ruunregistered\nvar domains = [...]string{\n\t\"gone.example\",\n\t\"remove.example\",\n\t\"z.example\",\n}\n// end\n", JournalFullLosses: "var autoVerifiedFullLosses = [...]string{\n\t\"remove.example\",\n\t\"z.example\",\n}\n"}
	if e != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("mutation = %#v, %v", got, e)
	}
	for _, fault := range []string{"cap", "duplicate", "wrong-type", "shadow", "malformed-registry", "unexpected-file", "missing-file", "non-string"} {
		t.Run(fault, func(t *testing.T) {
			q := journalMutationFixture()
			r, f := JournalObject(q["receipt"]), JournalObject(q["files"])
			a := JournalObject(r["promotions"].([]any)[0])
			x := JournalObject(r["exclusions"].([]any)[0])
			switch fault {
			case "cap":
				r["blocked_by_cap"] = true
			case "duplicate":
				a["host"], a["rule"] = x["host"], x["rule"]
			case "wrong-type":
				a["rule"] = "domain:add.example"
			case "shadow":
				x["decision"] = "shadow"
			case "malformed-registry":
				f[JournalFullLosses] = "var autoVerifiedFullLosses = [...]string{\n bad\n}\n"
			case "unexpected-file":
				f["README.md"] = "unexpected"
			case "missing-file":
				delete(f, JournalLocal)
			case "non-string":
				f[JournalLocal] = false
			}
			if v, e := JournalReceiptMutation(q); e == nil || v != nil {
				t.Fatalf("accepted fault: %v", v)
			}
		})
	}
}
func TestJournalMutationRegistryGeneration(t *testing.T) {
	h := "park.example"
	day := "2026-12-19"
	sources := []any{JournalApproved, JournalLocal}
	rs := []any{map[string]any{"cycle_key": day, "verdict": "UNKNOWN"}}
	scope := map[string]any{"exact": true}
	digest, _ := JournalLogicalDigest(map[string]any{"cycles": rs, "scope": scope})
	id, _ := JournalLogicalDigest(map[string]any{"host": h, "rule": "full:" + h, "excluded_on": day, "evidence_sha256": digest})
	entry := map[string]any{"rule": "full:" + h, "reason": "confirmed_service_closed", "status": "retired", "excluded_on": day, "next_review_on": "2027-01-02", "evidence_sha256": digest, "operation_id": id, "original_sources": sources, "history": []any{}}
	op := map[string]any{"host": h, "rule": "full:" + h, "kind": "parking_retirement", "registry_entry": entry, "cycles": rs, "scope": scope}
	reg := map[string]any{"schema_version": json.Number("1"), "domains": map[string]any{}}
	files := map[string]any{JournalLocal: "full:" + h + "\nfull:api." + h + "\n", JournalApproved: "full:" + h + "\n", JournalRegistry: `{"schema_version":1,"domains":{}}`}
	r := map[string]any{"cycle_key": day, "blocked_by_cap": false, "promotions": []any{}, "exclusions": []any{op}}
	for _, fault := range []string{"scope", "digest", "registry"} {
		t.Run(fault, func(t *testing.T) {
			raw, _ := stateCodecCanonical(map[string]any{"receipt": r, "files": files, "registry": reg})
			q, e := stateCodecParse(raw)
			if e != nil {
				t.Fatal(e)
			}
			f := JournalObject(q["files"])
			ex := JournalObject(JournalObject(q["receipt"])["exclusions"].([]any)[0])
			switch fault {
			case "scope":
				f[JournalLocal] = "domain:" + h + "\n"
			case "digest":
				JournalObject(ex["registry_entry"])["evidence_sha256"] = strings.Repeat("f", 64)
			case "registry":
				f[JournalRegistry] = `{"schema_version":1,"schema_version":1,"domains":{}}`
			}
			if v, e := JournalReceiptMutation(q); e == nil || v != nil {
				t.Fatalf("accepted %s", fault)
			}
		})
	}
	got, e := JournalReceiptMutation(map[string]any{"receipt": r, "files": files, "registry": reg})
	if e != nil {
		t.Fatal(e)
	}
	result := got.(map[string]string)
	if result[JournalLocal] != "full:api."+h+"\n" || result[JournalApproved] != "\n" {
		t.Fatal(result)
	}
	// Recovery is an exact generation update, not a new retirement or suffix.
	hash, _ := JournalLogicalDigest(entry)
	cycles := []any{map[string]any{"verdict": "ALIVE_RU"}}
	reasons := []any{"current"}
	proof, _ := JournalLogicalDigest(map[string]any{"cycles": cycles, "reasons": reasons})
	event := map[string]any{"operation_id": id, "restored_on": "2027-01-03", "evidence_sha256": proof}
	eventID, _ := JournalLogicalDigest(event)
	event["recovery_id"] = eventID
	recover := map[string]any{"host": h, "rule": "full:" + h, "kind": "parking_recovery", "operation_id": id, "registry_entry_sha256": hash, "cycles": cycles, "reasons": reasons, "recovery_event": event}
	r["cycle_key"] = "2027-01-03"
	r["promotions"] = []any{recover}
	r["exclusions"] = []any{}
	for p, v := range result {
		files[p] = v
	}
	got, e = JournalReceiptMutation(map[string]any{"receipt": r, "files": files, "registry": reg})
	if e != nil {
		t.Fatal(e)
	}
	result = got.(map[string]string)
	if !strings.Contains(result[JournalLocal], "full:"+h+"\n") || !strings.Contains(result[JournalRegistry], `"status": "restored"`) {
		t.Fatal(result)
	}
}

func TestParkingRetirementRejectsIncompleteCycles(t *testing.T) {
	const host, day = "park.example", "2026-12-19"
	for _, count := range []int{1, 2} {
		cycles := make([]any, count)
		for i := range cycles {
			cycles[i] = map[string]any{"verdict": "PARKED", "cycle_key": day}
		}
		scope := map[string]any{"exact": true}
		digest, _ := JournalLogicalDigest(map[string]any{"cycles": cycles, "scope": scope})
		id, _ := JournalLogicalDigest(map[string]any{"host": host, "rule": "full:" + host, "excluded_on": day, "evidence_sha256": digest})
		entry := map[string]any{"rule": "full:" + host, "reason": "confirmed_parked", "status": "retired", "excluded_on": day, "next_review_on": "2027-01-02", "evidence_sha256": digest, "operation_id": id, "original_sources": []any{JournalApproved, JournalLocal}, "history": []any{}}
		row := map[string]any{"rule_type": "full:", "quarantine_status": "ready_for_parked_exclusion", "parking_shadow_only": true, "published_rule": true, "cycle_key": day, "parking_receipts": cycles, "parking_scope": scope}
		rowHash, _ := JournalLogicalDigest(row)
		op := map[string]any{"host": host, "rule": "full:" + host, "kind": JournalParkingKind, "state_row_sha256": rowHash, "registry_entry": entry, "cycles": cycles, "scope": scope}
		receipt := map[string]any{"cycle_key": day, "blocked_by_cap": false, "promotions": []any{}, "exclusions": []any{op}}
		files := map[string]any{JournalLocal: "full:" + host + "\n", JournalApproved: "full:" + host + "\n", JournalRegistry: `{"schema_version":1,"domains":{}}`}
		reg := map[string]any{"schema_version": json.Number("1"), "domains": map[string]any{}}
		if _, err := JournalReceiptMutation(map[string]any{"receipt": receipt, "files": files, "registry": reg}); err == nil {
			t.Errorf("mutation accepted %d PARKED cycles", count)
		}
		if err := (&Orchestrator{}).validateTransitionEvidence(map[string]any{"domains": map[string]any{host: row}}, receipt, nil); err == nil {
			t.Errorf("orchestrator accepted %d PARKED cycles", count)
		}
	}
}
