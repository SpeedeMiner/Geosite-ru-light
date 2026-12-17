package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func vpnTestWrite(t *testing.T, path string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}
func vpnTestJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestVPNEvidencePlan(t *testing.T) {
	dir := t.TempDir()
	manifest := map[string]any{"evidence_contract": 2, "source_run": "123", "source_attempt": "1", "source_sha": strings.Repeat("a", 40), "event": "schedule", "canary_required": true, "tls_trust_store_required": true}
	for _, kv := range vpnEvidenceIdentity {
		t.Setenv(kv[1], manifest[kv[0]].(string))
	}
	for _, policy := range []string{"", vpnBalancedPolicy} {
		for n := 0; n <= vpnPlanRunCap; n++ {
			rows := []vpnTarget{}
			for i := 0; i < n; i++ {
				r := vpnRow(fmt.Sprintf("h%d.example.net", i), "full", "weekly_hold", "fixture\t\"тест\"\r\nline")
				rows = append(rows, r)
			}
			count := (n + vpnPlanBatchSize - 1) / vpnPlanBatchSize
			manifest["targets"] = rows
			manifest["batch_count"] = count
			if policy == "" {
				delete(manifest, "batch_policy")
			} else {
				manifest["batch_policy"] = policy
			}
			raw := vpnTestJSON(t, manifest)
			vpnTestWrite(t, filepath.Join(dir, "manifest.json"), raw)
			var batches [][]vpnTarget
			if policy == "" {
				for i := 0; i < n; i += vpnPlanBatchSize {
					batches = append(batches, rows[i:min(i+vpnPlanBatchSize, n)])
				}
			} else {
				var err error
				batches, err = vpnBalancedBatches(rows, count)
				if err != nil {
					t.Fatal(err)
				}
			}
			for i, batch := range batches {
				vpnTestWrite(t, filepath.Join(dir, fmt.Sprintf("batch-%03d.tsv", i)), vpnBatchBytes(batch))
			}
			got, err := vpnReadEvidencePlan(dir, true)
			if err != nil || got.SHA != fingerprintSHA(raw) || len(got.Batches) != count {
				t.Fatalf("%d/%s: %+v %v", n, policy, got, err)
			}
			for i, batch := range batches {
				want := vpnEvidenceBatch{batch, vpnEvidenceBinding{2, i, fingerprintSHA(raw), fingerprintSHA(vpnBatchBytes(batch))}}
				if !reflect.DeepEqual(got.Batches[i], want) {
					t.Fatalf("%d/%s/%d: binding mismatch", n, policy, i)
				}
			}
		}
	}
	// Valid canonical quoted CRLF, alternate quoting, LF/CR record endings;
	// changing an embedded newline is a field change, not a formatting change.
	row := vpnRow("h.example.net", "full", "weekly_hold", "тест\t\"quoted\"\r\nline")
	raw := vpnBatchBytes([]vpnTarget{row})
	alt := bytes.Replace(raw, []byte("cohort\t"), []byte("\"cohort\"\t"), 1)
	alt = bytes.Replace(alt, []byte("source\r\n"), []byte("source\n"), 1)
	alt = append(append([]byte{}, alt[:len(alt)-2]...), '\r')
	if err := vpnEvidenceTSV(alt, []vpnTarget{row}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{append([]byte("\n"), raw...), bytes.Replace(raw, []byte("\r\nline"), []byte("\nline"), 1), bytes.Replace(raw, []byte("weekly_hold"), []byte("weekly_delta"), 1), append(raw, raw...)} {
		if vpnEvidenceTSV(bad, []vpnTarget{row}) == nil {
			t.Fatalf("tampered TSV accepted: %q", bad)
		}
	}
	row.Source = strings.Repeat("я", 131073)
	if vpnEvidenceTSV(vpnBatchBytes([]vpnTarget{row}), []vpnTarget{row}) == nil {
		t.Fatal("oversized field accepted")
	}
	for _, changes := range []map[string]any{{"batch_count": true}, {"batch_policy": "future"}, {"source_attempt": "02"}, {"evidence_contract": 2.5}, {"tls_trust_store_required": false}, {"source_run": "456"}} {
		bad := map[string]any{}
		for k, v := range manifest {
			bad[k] = v
		}
		for k, v := range changes {
			bad[k] = v
		}
		vpnTestWrite(t, filepath.Join(dir, "manifest.json"), vpnTestJSON(t, bad))
		if _, err := vpnReadEvidencePlan(dir, true); err == nil {
			t.Fatalf("invalid plan accepted: %v", changes)
		}
	}
	manifest["targets"] = []vpnTarget{row, row}
	manifest["batch_count"] = 1
	vpnTestWrite(t, filepath.Join(dir, "manifest.json"), vpnTestJSON(t, manifest))
	if _, err := vpnReadEvidencePlan(dir, true); err == nil {
		t.Fatal("duplicate target accepted")
	}
}

func vpnEnvelopeFixture(t *testing.T) vpnEnvelopeRequest {
	t.Helper()
	target := vpnRow("one.example.net", "full", "weekly_hold", "fixture")
	binding := vpnEvidenceBinding{2, 0, strings.Repeat("a", 64), strings.Repeat("b", 64)}
	identity := map[string]string{"source_run": "123", "source_attempt": "1", "source_sha": strings.Repeat("c", 40), "event": "schedule"}
	r := map[string]any{"host": target.Host, "rule": target.Rule, "type": target.Type, "url": target.URL, "vpn_country": "RU", "asn_conflict": false, "vpn_asn": 12389, "vpn_exit_ip": "8.8.8.8", "verified_by_sources": 2, "engine": "utls-chrome", "observed_at": "2026-12-17T00:00:01Z", "exit_receipt_sha256": "digest", "evidence_contract": 2, "batch_index": 0, "plan_sha256": binding.PlanSHA, "batch_sha256": binding.BatchSHA}
	receipt := map[string]any{}
	for _, k := range []string{"vpn_asn", "vpn_exit_ip", "verified_by_sources", "evidence_contract", "batch_index", "plan_sha256", "batch_sha256"} {
		receipt[k] = r[k]
	}
	for k, v := range identity {
		receipt[k] = v
		if k != "event" {
			r[k] = v
		}
	}
	for phase, stamp := range map[string]string{"pre": "2026-12-17T00:00:00Z", "post": "2026-12-17T00:00:02Z"} {
		raw := map[string]any{}
		for _, h := range vpnCanaryHosts {
			raw[h] = map[string]any{"host": h, "observed_at": stamp}
		}
		sec, _ := vpnEvidenceStamp(stamp)
		receipt[phase] = map[string]any{"status": nil, "passed": nil, "controls": nil, "raw": raw, "started": sec, "finished": sec}
	}
	req := vpnEnvelopeRequest{Binding: binding, Identity: identity, Targets: []vpnTarget{target}, Records: []map[string]any{r}, Receipts: map[string]map[string]any{"digest": receipt}}
	var out vpnEnvelopeRequest
	if err := ctDecode(bytes.NewReader(vpnTestJSON(t, req)), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestVPNEvidenceEnvelopeAndReceipt(t *testing.T) {
	req := vpnEnvelopeFixture(t)
	if got := vpnEnvelopeErrors(req); !reflect.DeepEqual(got, []string{""}) {
		t.Fatal(got)
	}
	for k, v := range map[string]any{"host": "off.example.net", "rule": "other.example.net", "vpn_country": "BY", "asn_conflict": true, "vpn_asn": json.Number("4294967296"), "vpn_exit_ip": "100.64.0.1", "verified_by_sources": true, "engine": "legacy", "observed_at": "2026-12-17T00:00:03Z", "source_attempt": "2", "evidence_contract": true, "batch_index": json.Number("1"), "plan_sha256": "wrong", "batch_sha256": "wrong", "exit_receipt_sha256": "missing", "canary": nil} {
		req = vpnEnvelopeFixture(t)
		req.Records[0][k] = v
		if vpnEnvelopeErrors(req)[0] == "" {
			t.Fatalf("invalid record accepted: %s", k)
		}
	}
	for _, mutation := range []func(map[string]any){
		func(r map[string]any) { r["vpn_asn"] = json.Number("12390") },
		func(r map[string]any) { r["event"] = "pull_request" },
		func(r map[string]any) { r["extra"] = true },
		func(r map[string]any) { delete(r, "post") },
		func(r map[string]any) { r["pre"].(map[string]any)["started"] = false },
		func(r map[string]any) { r["pre"].(map[string]any)["raw"] = map[string]any{} },
		func(r map[string]any) {
			r["pre"].(map[string]any)["raw"].(map[string]any)[vpnCanaryHosts[0]].(map[string]any)["observed_at"] = "2026-12-17T00:00:01Z"
		},
		func(r map[string]any) { r["pre"].(map[string]any)["started"] = json.Number("1") },
	} {
		req = vpnEnvelopeFixture(t)
		mutation(req.Receipts["digest"])
		if vpnEnvelopeErrors(req)[0] == "" {
			t.Fatal("invalid receipt accepted")
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "192.0.0.9", "192.0.0.10", "168.63.129.16"} {
		if !vpnPublicExit(s) {
			t.Fatalf("public exit rejected: %s", s)
		}
	}
	for _, s := range []string{"0.1.2.3", "10.0.0.1", "127.0.0.1", "169.254.1.1", "172.16.1.1", "192.168.1.1", "192.0.0.8", "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "100.127.0.1", "::ffff:8.8.8.8", "008.8.8.8"} {
		if vpnPublicExit(s) {
			t.Fatalf("invalid public exit accepted: %s", s)
		}
	}
}

func TestVPNEvidencePartialAccounting(t *testing.T) {
	base := map[string]any{"evidence_contract": 2, "plan_sha256": strings.Repeat("a", 64), "status": "warning", "errors": []any{}, "skipped": []any{}, "batch_count": 2, "targets": 21, "complete": 20, "utls_complete": 20}
	rows := []any{}
	for i := 0; i < 20; i++ {
		rows = append(rows, map[string]any{"host": fmt.Sprintf("h%d.example.com", i)})
	}
	base["rows"] = rows
	base["incomplete_shards"] = []any{map[string]any{"batch_index": 1, "targets": []any{map[string]any{"host": "omitted.example.net", "cohort": "weekly_hold", "type": "full"}}}}
	read := func() map[string]any {
		var r map[string]any
		if err := ctDecode(bytes.NewReader(vpnTestJSON(t, base)), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := read()
	missing, err := vpnOmittedTargets(r)
	if err != nil || len(missing) != 1 || missing[0]["host"] != "omitted.example.net" {
		t.Fatalf("%v %v", missing, err)
	}
	for k, v := range map[string]any{"status": "complete", "complete": json.Number("21"), "errors": []any{"error"}, "plan_sha256": "invalid", "incomplete_shards": nil} {
		r = read()
		r[k] = v
		if _, err := vpnOmittedTargets(r); err == nil {
			t.Fatalf("invalid partial report accepted: %s", k)
		}
	}
	for _, host := range []string{"h0.example.com", "foo.ru", "127.0.0.1", "bad-.example.com"} {
		r = read()
		r["incomplete_shards"].([]any)[0].(map[string]any)["targets"].([]any)[0].(map[string]any)["host"] = host
		if _, err := vpnOmittedTargets(r); err == nil {
			t.Fatalf("invalid omitted host accepted: %s", host)
		}
	}
	if got, err := vpnOmittedTargets(map[string]any{}); err != nil || len(got) != 0 {
		t.Fatalf("legacy full report: %v %v", got, err)
	}
}
