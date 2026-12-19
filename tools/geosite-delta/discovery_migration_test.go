package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestDiscoveryCursorNative(t *testing.T) {
	for _, raw := range []string{`{"schema_version":1,"schema_version":1}`, `{"schema_version":1,"documents":{"x":{"a":1,"a":2}}}`, `{"schema_version":true}`, `{"schema_version":1.0}`, `{"schema_version":1,"ct_schedule":null}`, `{"schema_version":1,"x":NaN}`, `{"schema_version":1} {}`, `{"schema_version":1,"x":"` + string([]byte{255}) + `"}`} {
		if _, err := cursorJSON([]byte(raw)); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
	raw := []byte(`{"schema_version":1,"ct_cursors":{"seed.ru":{"entry_id":11,"pending_id":12,"pending_offset":1},"old.ru":{"entry_id":9}},"documents":{"seed.ru/manifest.json":{"etag":"Пример"},"old.ru/manifest.json":{}},"ct_schedule":{"0":"old.ru"},"inventory_cursor":"candidate.net","asn_cursor":"AS100","future":true}`)
	m, err := cursorJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err = cursorPrune(m, map[string]bool{"seed.ru": true}); err != nil {
		t.Fatal(err)
	}
	if len(m["ct_cursors"].(map[string]any)) != 1 || len(m["documents"].(map[string]any)) != 1 || m["asn_cursor"] != "AS100" || m["future"] != true || m["ct_schedule"].(map[string]any)["0"] != "old.ru" {
		t.Fatalf("wrong prune: %#v", m)
	}
	for _, bad := range []string{`{"schema_version":1,"inventory_cursor":true}`, `{"schema_version":1,"ct_schedule":{"7":"seed.ru"}}`, `{"schema_version":1,"ct_cursors":{"old.ru":{"entry_id":-1}}}`} {
		v, e := cursorJSON([]byte(bad))
		if e != nil {
			t.Fatal(e)
		}
		if cursorPrune(v, map[string]bool{"seed.ru": true}) == nil {
			t.Fatalf("accepted invalid prune %s", bad)
		}
	}
	dir := t.TempDir()
	archive, dst := filepath.Join(dir, "cursor.zip"), filepath.Join(dir, "out.json")
	makeZIP := func(name string, raw []byte, symlink bool) []byte {
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		h := &zip.FileHeader{Name: name, Method: zip.Store}
		if symlink {
			h.SetMode(os.ModeSymlink | 0777)
		}
		f, e := w.CreateHeader(h)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.Write(raw); e != nil {
			t.Fatal(e)
		}
		if e = w.Close(); e != nil {
			t.Fatal(e)
		}
		return b.Bytes()
	}
	original := makeZIP(discoveryCursorName, raw, false)
	if err = os.WriteFile(archive, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err = cursorRestore(archive, dst); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(before, []byte(`\u041f\u0440`)) {
		t.Fatalf("noncanonical Unicode: %s", before)
	}
	for _, bad := range [][]byte{makeZIP("../"+discoveryCursorName, raw, false), makeZIP(discoveryCursorName, raw, true), makeZIP(discoveryCursorName, []byte(`{"schema_version":true}`), false), append([]byte(nil), original...)} {
		if bytes.Equal(bad, original) {
			bad[30] = 'x'
		}
		if err = os.WriteFile(archive, bad, 0600); err != nil {
			t.Fatal(err)
		}
		if cursorRestore(archive, dst) == nil {
			t.Fatal("accepted corrupt cursor ZIP")
		}
		after, _ := os.ReadFile(dst)
		if !bytes.Equal(before, after) {
			t.Fatal("invalid archive replaced cursor")
		}
	}
}

func TestDiscoveryCursorCommitBinding(t *testing.T) {
	run := cursorRun{1, 2, strings.Repeat("a", 40)}
	stamp := "2026-12-14T01:00:30Z"
	audit := cursorJob{ID: 1, Attempt: 2, Head: run.Head, Name: "corporate-audit", Conclusion: "success", Started: "2026-12-14T01:00:00Z", Completed: "2026-12-14T01:01:00Z"}
	reserve := cursorJob{ID: 1, Attempt: 2, Head: run.Head, Name: "weekly-vpn-reserve", Conclusion: "success"}
	legacy := reserve
	legacy.Name = "weekly-vpn-quarantine"
	cancel := reserve
	cancel.Conclusion = "cancelled"
	wrong := reserve
	wrong.Attempt = 1
	for _, tc := range []struct {
		jobs []cursorJob
		ok   bool
	}{{[]cursorJob{audit, reserve}, true}, {[]cursorJob{audit, legacy}, true}, {[]cursorJob{audit}, false}, {[]cursorJob{audit, cancel, legacy}, false}, {[]cursorJob{audit, wrong}, false}, {[]cursorJob{audit, reserve, reserve}, false}, {[]cursorJob{audit, audit, reserve}, false}} {
		if got := cursorCommitted(run, tc.jobs, stamp); got != tc.ok {
			t.Fatalf("binding = %v, want %v", got, tc.ok)
		}
	}
	if cursorCommitted(run, []cursorJob{audit, reserve}, "2026-12-14T01:01:01Z") {
		t.Fatal("advanced from another time")
	}
}

func TestDiscoveryGraphNative(t *testing.T) {
	graph := `{"schema_version":1,"mode":"PROVENANCE_ONLY","max_depth":2,"depth":{"seed.ru":0,"first.net":1},"nodes":[{"id":"Domain:first.net","type":"Domain","value":"first.net"},{"id":"Domain:seed.ru","type":"Domain","value":"seed.ru"}],"edges":[{"source":"Domain:seed.ru","target":"Domain:first.net","type":"CT_SAN"}]}`
	in := discoveryArtifactInput{Graph: json.RawMessage(graph), Seeds: []string{"seed.ru"}, State: json.RawMessage(`{"schema_version":1,"ct_cursors":{"seed.ru":{}}}`)}
	in.Rows = append(in.Rows, struct {
		Domain string `json:"domain"`
	}{"first.net"})
	out, err := validateDiscoveryArtifact(in)
	if err != nil || out["authorization"] != false || out["max_observed_depth"] != 1 {
		t.Fatalf("valid graph: %v %v", out, err)
	}
	for _, bad := range []string{strings.Replace(graph, `"first.net":1`, `"first.net":2`, 1), strings.Replace(graph, `"type":"CT_SAN"`, `"type":"ASN"`, 1), strings.Replace(graph, `"nodes":`, `"NODES":`, 1), strings.Replace(graph, `"target":"Domain:first.net"`, `"target":"Domain:missing.net"`, 1)} {
		in.Graph = json.RawMessage(bad)
		if _, err = validateDiscoveryArtifact(in); err == nil {
			t.Fatalf("accepted graph %s", bad)
		}
	}
	in.Graph = json.RawMessage(graph)
	in.Deny = []string{"first.net"}
	if _, err = validateDiscoveryArtifact(in); err == nil {
		t.Fatal("shared host became a pivot")
	}
}

func TestCorporateIntakeNative(t *testing.T) {
	dir := t.TempDir()
	write := func(name, value string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	seeds := write("seeds.tsv", "X\tseed.ru\n")
	deny := write("deny.txt", "shared.net\n")
	header := "domain\treview_priority\tother_dat_categories\tsignals\tseeds\tevidence\tmatched_core_asns\tdns_checked\treview_decision\tauto_direct\n"
	row := func(h, priority, signal, seed, evidence, asn, dns string) string {
		return strings.Join([]string{h, priority, "", signal, seed, evidence, asn, dns, "UNREVIEWED", "NO"}, "\t") + "\n"
	}
	strong, weak := "PRIORITY_MANUAL_REVIEW", "WEAK_FOREIGN_DEPENDENCY"
	path := write("queue.tsv", header+row("api.vendor.net", strong, "TLS_SAN", "seed.ru (X)", "SAN", "", "yes")+row("api.vendor.net", strong, "ASN_PTR_FORWARD", "", "PTR", "AS100", "yes")+row("weak.vendor.net", weak, "DNS_CNAME", "seed.ru (X)", "weak", "AS100", "yes")+row("mixed.vendor.net", strong, "ASN_PTR_FORWARD", "", "mixed", "AS100,AS200", "yes")+row("x.shared.net", strong, "TLS_SAN", "seed.ru (X)", "shared", "", "yes")+row("habr.com", strong, "TLS_SAN", "seed.ru (X)", "ban", "", "yes"))
	in := corporateIntakeInput{Path: path, Seeds: seeds, Deny: deny, Core: true, Policy: map[string][2]string{"100": {"CORE_CORPORATE", "X"}, "200": {"SHARED_INFRA", "Y"}}, Stamp: "2026-12-17"}
	q, err := corporateIntake(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(q) != 2 || !reflect.DeepEqual(q["api.vendor.net"]["reasons"], []string{"corporate_san_or_seed", "ru_asn_ip"}) || q["api.vendor.net"]["evidence"] != "SAN; PTR" || q["weak.vendor.net"]["diagnostic_kind"] != "seed_dependency" || len(q["weak.vendor.net"]["reasons"].([]string)) != 0 {
		t.Fatalf("unexpected intake %#v", q)
	}
	in.Core = false
	q, err = corporateIntake(in)
	if err != nil || !reflect.DeepEqual(q["api.vendor.net"]["reasons"], []string{"corporate_san_or_seed"}) {
		t.Fatalf("unverified CORE admitted: %#v %v", q, err)
	}
}

func TestOfficialIntakeNative(t *testing.T) {
	registryRaw := []byte(`{"schema_version":1,"sources":[{"id":"vendor","owner":"Vendor","url":"https://docs.vendor.net/","parser_type":"html","license_note":"facts","max_bytes":100,"enabled":true,"host_suffixes":["vendor.net"],"required_hosts":["api.vendor.net"]}]}`)
	registry, err := officialRegistry(registryRaw)
	if err != nil {
		t.Fatal(err)
	}
	id := officialIdentity{strings.Repeat("a", 40), "100", "2", "schedule", strings.Repeat("b", 64)}
	sha := strings.Repeat("c", 64)
	raw := []byte(`{"schema_version":1,"production_authorization":false,"source_sha":"` + id.Base + `","source_run":"100","source_attempt":"2","event":"schedule","rolling_sha256":"` + id.Rolling + `","sources":[{"id":"vendor","owner":"Vendor","url":"https://docs.vendor.net/","source_health":"healthy","content_sha256":"` + sha + `","candidates":1}],"observed_hosts":["api.vendor.net"],"candidates":[{"host":"api.vendor.net","rule":"full:api.vendor.net","provenance":[{"source_id":"vendor","owner":"Vendor","documentation_url":"https://docs.vendor.net/","content_sha256":"` + sha + `"}]}]}`)
	if _, err = validateOfficialReport(raw, id, registry); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.Replace(string(raw), `"source_attempt":"2"`, `"source_attempt":"1"`, 1), strings.Replace(string(raw), `"source_attempt":"2"`, `"source_attempt":"1","SOURCE_ATTEMPT":"2"`, 1), strings.Replace(string(raw), `"production_authorization":false`, `"production_authorization":true`, 1), strings.Replace(string(raw), `"candidates":1`, `"candidates":2`, 1), strings.Replace(string(raw), `"rule":"full:`, `"rule":"domain:`, 1), strings.Replace(string(raw), `"source_id":"vendor"`, `"source_id":"other"`, 1)} {
		if _, err = validateOfficialReport([]byte(bad), id, registry); err == nil {
			t.Fatalf("accepted invalid report %s", bad)
		}
	}
	classify, err := officialLevel0(officialPolicy{Categories: map[string]officialCategory{"RU": {Full: []string{"exact.vendor.net"}, Suffix: []string{"covered.net"}}, "BLOCK": {Suffix: []string{"blocked.net"}}}, Reviews: map[string]string{"held.vendor.net": "hold"}, Banned: []string{"banned.net"}, Holds: []string{"vendor.net"}})
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{"api.vendor.net": "", "vendor.net": "forbidden_or_compact", "dev.vendor.net": "reserved_or_sandbox", "api.blocked.net": "forbidden_or_compact", "x.banned.net": "forbidden_or_compact", "held.vendor.net": "forbidden_or_compact", "exact.vendor.net": "already_covered", "child.exact.vendor.net": "", "child.covered.net": "already_covered", "x.ru": "forbidden_or_compact"} {
		if got := classify(host); got != want {
			t.Fatalf("%s: got %q want %q", host, got, want)
		}
	}
}
