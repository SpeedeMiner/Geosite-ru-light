package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func journalMutationFixture() map[string]any {
	return map[string]any{"files": map[string]any{
		journalLocal:        "# keep ё\r\nfull:Remove.Example # old\nfull:api.remove.example\u2028domain:gone.example\nfull:add.example\n\n",
		journalApproved:     "domain-full,remove.example\n domain-suffix,gone.example\n# preserve\n",
		journalUnregistered: "package ruunregistered\nvar domains = [...]string{\n\t\"z.example\",\n}\n// end\n",
		journalFullLosses:   "var autoVerifiedFullLosses = [...]string{\n\t\"z.example\",\n}\n",
	}, "receipt": map[string]any{"blocked_by_cap": false, "promotions": []any{map[string]any{"host": "add.example", "rule": "full:add.example"}}, "exclusions": []any{map[string]any{"host": "remove.example", "rule": "full:remove.example"}, map[string]any{"host": "gone.example", "rule": "domain:gone.example"}}}}
}
func TestJournalReceiptMutation(t *testing.T) {
	q := journalMutationFixture()
	got, e := journalReceiptMutation(q)
	want := map[string]string{journalLocal: "# keep ё\nfull:api.remove.example\n\n\n# Verified automatic exact additions\nfull:add.example\n", journalApproved: "# preserve\n\n# Verified automatic exact additions\nfull:add.example\n", journalUnregistered: "package ruunregistered\nvar domains = [...]string{\n\t\"gone.example\",\n\t\"remove.example\",\n\t\"z.example\",\n}\n// end\n", journalFullLosses: "var autoVerifiedFullLosses = [...]string{\n\t\"remove.example\",\n\t\"z.example\",\n}\n"}
	if e != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("mutation = %#v, %v", got, e)
	}
	for _, fault := range []string{"cap", "duplicate", "wrong-type", "shadow", "malformed-registry", "unexpected-file", "missing-file", "non-string"} {
		t.Run(fault, func(t *testing.T) {
			q := journalMutationFixture()
			r, f := journalObject(q["receipt"]), journalObject(q["files"])
			a := journalObject(r["promotions"].([]any)[0])
			x := journalObject(r["exclusions"].([]any)[0])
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
				f[journalFullLosses] = "var autoVerifiedFullLosses = [...]string{\n bad\n}\n"
			case "unexpected-file":
				f["README.md"] = "unexpected"
			case "missing-file":
				delete(f, journalLocal)
			case "non-string":
				f[journalLocal] = false
			}
			if v, e := journalReceiptMutation(q); e == nil || v != nil {
				t.Fatalf("accepted fault: %v", v)
			}
		})
	}
}
func TestJournalMutationRegistryGeneration(t *testing.T) {
	h := "park.example"
	day := "2026-12-19"
	sources := []any{journalApproved, journalLocal}
	rs := []any{map[string]any{"cycle_key": day, "verdict": "UNKNOWN"}}
	scope := map[string]any{"exact": true}
	digest, _ := journalLogicalDigest(map[string]any{"cycles": rs, "scope": scope})
	id, _ := journalLogicalDigest(map[string]any{"host": h, "rule": "full:" + h, "excluded_on": day, "evidence_sha256": digest})
	entry := map[string]any{"rule": "full:" + h, "reason": "confirmed_service_closed", "status": "retired", "excluded_on": day, "next_review_on": "2027-01-02", "evidence_sha256": digest, "operation_id": id, "original_sources": sources, "history": []any{}}
	op := map[string]any{"host": h, "rule": "full:" + h, "kind": "parking_retirement", "registry_entry": entry, "cycles": rs, "scope": scope}
	reg := map[string]any{"schema_version": json.Number("1"), "domains": map[string]any{}}
	files := map[string]any{journalLocal: "full:" + h + "\nfull:api." + h + "\n", journalApproved: "full:" + h + "\n", journalRegistry: `{"schema_version":1,"domains":{}}`}
	r := map[string]any{"cycle_key": day, "blocked_by_cap": false, "promotions": []any{}, "exclusions": []any{op}}
	for _, fault := range []string{"scope", "digest", "registry"} {
		t.Run(fault, func(t *testing.T) {
			raw, _ := stateCodecCanonical(map[string]any{"receipt": r, "files": files, "registry": reg})
			q, e := stateCodecParse(raw)
			if e != nil {
				t.Fatal(e)
			}
			f := journalObject(q["files"])
			ex := journalObject(journalObject(q["receipt"])["exclusions"].([]any)[0])
			switch fault {
			case "scope":
				f[journalLocal] = "domain:" + h + "\n"
			case "digest":
				journalObject(ex["registry_entry"])["evidence_sha256"] = strings.Repeat("f", 64)
			case "registry":
				f[journalRegistry] = `{"schema_version":1,"schema_version":1,"domains":{}}`
			}
			if v, e := journalReceiptMutation(q); e == nil || v != nil {
				t.Fatalf("accepted %s", fault)
			}
		})
	}
	got, e := journalReceiptMutation(map[string]any{"receipt": r, "files": files, "registry": reg})
	if e != nil {
		t.Fatal(e)
	}
	result := got.(map[string]string)
	if result[journalLocal] != "full:api."+h+"\n" || result[journalApproved] != "\n" {
		t.Fatal(result)
	}
	// Recovery is an exact generation update, not a new retirement or suffix.
	hash, _ := journalLogicalDigest(entry)
	cycles := []any{map[string]any{"verdict": "ALIVE_RU"}}
	reasons := []any{"current"}
	proof, _ := journalLogicalDigest(map[string]any{"cycles": cycles, "reasons": reasons})
	event := map[string]any{"operation_id": id, "restored_on": "2027-01-03", "evidence_sha256": proof}
	eventID, _ := journalLogicalDigest(event)
	event["recovery_id"] = eventID
	recover := map[string]any{"host": h, "rule": "full:" + h, "kind": "parking_recovery", "operation_id": id, "registry_entry_sha256": hash, "cycles": cycles, "reasons": reasons, "recovery_event": event}
	r["cycle_key"] = "2027-01-03"
	r["promotions"] = []any{recover}
	r["exclusions"] = []any{}
	for p, v := range result {
		files[p] = v
	}
	got, e = journalReceiptMutation(map[string]any{"receipt": r, "files": files, "registry": reg})
	if e != nil {
		t.Fatal(e)
	}
	result = got.(map[string]string)
	if !strings.Contains(result[journalLocal], "full:"+h+"\n") || !strings.Contains(result[journalRegistry], `"status": "restored"`) {
		t.Fatal(result)
	}
}
