package journal

import (
	"encoding/json"
	"strings"
	"testing"
)

func journalReleaseFixture() (map[string]any, map[string]any, map[string]any) {
	a, b, c := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	base, target, raw := strings.Repeat("1", 40), strings.Repeat("2", 40), strings.Repeat("3", 40)
	old := map[string]any{"geosite_RU.dat": a, "geosite_RU.dat.sha256sum": a, "geosite_RU_categories.txt": a, "geosite_RU_hydra_appended_categories.txt": a, "geosite_RU_new_sources.txt": a, "geosite_OLD.srs": a}
	next := map[string]any{}
	for n, h := range old {
		if n != "geosite_OLD.srs" {
			next[n] = h
		}
	}
	next["geosite_RU.dat"] = b
	next["geosite_NEW.mrs"] = c
	r := map[string]any{"schema_version": json.Number("2"), "phase": "PREPARED", "base_main": base, "base_state": base, "target_main": target, "target_state": target, "bundle_sha256": b, "dat_sha256": b, "rolling_sha256": a, "floor_sha256": a, "receipt_sha256": c, "cycle": "2026-12-17", "run_id": "42", "run_attempt": "1", "event": "schedule", "release_baseline": map[string]any{"release_id": json.Number("42"), "tag_commit": base, "release_commit": raw, "assets": old}}
	m := map[string]any{"id": json.Number("42"), "tag_name": "latest-optimized", "draft": false, "prerelease": false, "body": "- Source commit: [`" + target + "`]\n- DAT SHA-256: `" + b + "`", "assets": []any{}}
	return r, m, next
}
func journalFixtureRows(a map[string]any) []any {
	rows := []any{}
	for n, h := range a {
		rows = append(rows, map[string]any{"name": n, "digest": "sha256:" + JournalString(h)})
	}
	return rows
}
func TestJournalReleaseDescriptor(t *testing.T) {
	for _, v := range []string{"1", "2"} {
		r, _, _ := journalReleaseFixture()
		r["schema_version"] = json.Number(v)
		if v == "1" {
			delete(r, "release_baseline")
		}
		if e := journalDescriptor(r); e != nil {
			t.Fatal(e)
		}
	}
	for _, f := range []struct {
		k string
		v any
	}{{"schema_version", true}, {"cycle", "2026-02-29"}, {"cycle", "0000-01-01"}, {"base_main", []any{}}, {"bundle_sha256", "a"}, {"phase", "VERIFIED"}, {"run_id", "01"}, {"event", "pull_request"}, {"extra", nil}} {
		r, _, _ := journalReleaseFixture()
		r[f.k] = f.v
		if e := journalDescriptor(r); e == nil {
			t.Fatalf("accepted %s", f.k)
		}
	}
}
func TestJournalReleaseClassification(t *testing.T) {
	r, m, c := journalReleaseFixture()
	b := JournalObject(r["release_baseline"])
	old := JournalObject(b["assets"])
	m["assets"] = journalFixtureRows(old)
	q := map[string]any{"record": r, "metadata": m, "candidate": c, "tag": b["tag_commit"], "raw": b["release_commit"]}
	v, e := journalReleaseRequest("classify", q)
	if e != nil {
		t.Fatal(e)
	}
	o := JournalObject(v)
	if strings.Join(o["missing"].([]string), ",") != "geosite_NEW.mrs" || strings.Join(o["replace"].([]string), ",") != "geosite_RU.dat" || strings.Join(o["obsolete"].([]string), ",") != "geosite_OLD.srs" {
		t.Fatal(o)
	}
	for _, bad := range []any{nil, []any{map[string]any{"name": "geosite_RU.dat", "digest": nil}}, []any{map[string]any{"name": "geosite_RU.dat", "digest": "sha256:" + strings.Repeat("f", 64)}}, []any{map[string]any{"name": "bad.zip", "digest": "sha256:" + strings.Repeat("a", 64)}}, append(journalFixtureRows(old), journalFixtureRows(old)...)} {
		m["assets"] = bad
		if _, e := journalReleaseRequest("classify", q); e == nil {
			t.Fatal("accepted bad assets", bad)
		}
	}
	m["assets"] = journalFixtureRows(c)
	q["tag"] = r["target_main"]
	q["raw"] = strings.Repeat("4", 40)
	if _, e := journalReleaseRequest("snapshot", q); e != nil {
		t.Fatal(e)
	}
	v, e = journalReleaseRequest("classify", q)
	if e != nil {
		t.Fatal(e)
	}
	snap := JournalObject(v) // serialize native output as received by the compatibility adapter
	data, _ := json.Marshal(snap)
	var decoded map[string]any
	json.Unmarshal(data, &decoded)
	q["snapshot"] = decoded
	if v, e := journalReleaseRequest("origin", q); e != nil || v != true {
		t.Fatal(v, e)
	}
	decoded["release_commit"] = b["release_commit"]
	if v, e := journalReleaseRequest("origin", q); e != nil || v != false {
		t.Fatal(v, e)
	}
	decoded["release_commit"] = q["raw"]
	m["body"] = "old"
	if v, e := journalReleaseRequest("origin", q); e != nil || v != false {
		t.Fatal(v, e)
	}
	if _, e := journalReleaseRequest("snapshot", q); e == nil {
		t.Fatal("accepted stale metadata")
	}
}
