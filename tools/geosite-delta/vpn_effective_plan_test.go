package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestVPNEffectiveScheduler(t *testing.T) {
	var r vpnSchedulerRequest
	raw := `{"day":"2026-12-17","cap":10,"targets":{"archive.example.net":{},"day2.example.net":{"direct_reasons":["direct_traffic_candidate"]},"old.example.net":{"direct_reasons":["ru_asn_ip"]},"fresh.example.net":{"direct_reasons":["trusted_external_ru_feed"]},"retry.example.net":{},"recover.example.net":{},"monitor.example.net":{},"critical.example.net":{}},"archived":["archive.example.net"],"confirm":["day2.example.net"],"recovery":["recover.example.net"],"monitor":["monitor.example.net","critical.example.net"],"pending":{"retry.example.net":{"since":"2026-12-16"}},"domains":{"critical.example.net":{"parking_receipts":[true]},"day2.example.net":{"cycle_key":"2026-12-16"}},"seen":{"old.example.net":"2026-10-01"}}`
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatal(err)
	}
	dates, err := vpnOldestDates(r)
	if err != nil || dates["old.example.net"] != "2026-10-01" || dates["day2.example.net"] != "2026-12-16" || dates["fresh.example.net"] != "2026-12-17" {
		t.Fatalf("oldest: %v %v", dates, err)
	}
	got, err := vpnSelectCandidates(r)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Lanes[4], []string{"archive.example.net"}) || !reflect.DeepEqual(got.Lanes[1], []string{"day2.example.net"}) || got.Lanes[5][0] != "old.example.net" || len(got.Keep) != 8 || got.Lanes[3][2] != "monitor.example.net" {
		t.Fatalf("unexpected lanes: %+v", got)
	}
	r.Cap = 1
	got, err = vpnSelectCandidates(r)
	if err != nil || len(got.Keep) != 2 || len(got.Deferred) != 6 || got.DeferredAgeMissing != 6 {
		t.Fatalf("bounded result: %+v %v", got, err)
	}
	r.Cap = 0
	got, err = vpnSelectCandidates(r)
	if err != nil || len(got.Keep) != 1 || !reflect.DeepEqual(got.DeferredAgeDays, []int{77}) {
		t.Fatalf("deferred ages: %+v %v", got, err)
	}
	r.Cap = vpnPlanRunCap
	if _, err = vpnSelectCandidates(r); err == nil {
		t.Fatal("archive+cap overflow accepted")
	}
	r.Cap = 1
	r.Seen["old.example.net"] = "invalid"
	if _, err = vpnSelectCandidates(r); err == nil {
		t.Fatal("invalid date accepted")
	}
}

func TestVPNEffectiveDegradedMonitorPrioritized(t *testing.T) {
	var r vpnSchedulerRequest
	raw := `{"day":"2027-02-08","cap":10,"targets":{"ordinary.vendor.net":{},"degraded.vendor.net":{"scheduler_degradation":true},"critical.vendor.net":{},"recover.vendor.net":{}},"recovery":["recover.vendor.net"],"monitor":["ordinary.vendor.net","degraded.vendor.net","critical.vendor.net"],"domains":{"critical.vendor.net":{"parking_receipts":[true]}}}`
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatal(err)
	}
	got, err := vpnSelectCandidates(r)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"critical.vendor.net", "recover.vendor.net", "degraded.vendor.net", "ordinary.vendor.net"}
	if !reflect.DeepEqual(got.Lanes[3], want) {
		t.Fatalf("lanes[3]=%v want=%v", got.Lanes[3], want)
	}
}
func TestVPNEffectivePartition(t *testing.T) {
	for n := 0; n <= vpnPlanRunCap; n++ {
		rows := []vpnTarget{}
		for i := 0; i < n; i++ {
			rows = append(rows, vpnRow(fmt.Sprintf("h%d.example.net", i), "full", "weekly_hold", "fixture"))
		}
		count := (n + 19) / 20
		batches, err := vpnBalancedBatches(rows, count)
		if err != nil || len(batches) != count {
			t.Fatalf("%d: %v", n, err)
		}
		start := 0
		for _, b := range batches {
			if len(b) > 20 || len(b) < n/count || len(b) > (n+count-1)/count || !reflect.DeepEqual(b, rows[start:start+len(b)]) {
				t.Fatalf("%d: %v", n, b)
			}
			start += len(b)
		}
		if start != n {
			t.Fatal("membership lost")
		}
	}
	row := vpnRow("h.example.net", "full", "weekly_hold", " leading\t\"quotes\"\r\n")
	if got := string(vpnBatchBytes([]vpnTarget{row})); !strings.HasSuffix(got, "\t\" leading\t\"\"quotes\"\"\r\n\"\r\n") {
		t.Fatalf("CSV mismatch: %q", got)
	}
	if _, err := vpnBalancedBatches([]vpnTarget{row, row}, 1); err == nil {
		t.Fatal("duplicate accepted")
	}
	if _, err := vpnBalancedBatches([]vpnTarget{row}, 0); err == nil {
		t.Fatal("bad count accepted")
	}
}

func TestVPNEffectiveBatchCountUsesBatchSize(t *testing.T) {
	for targets := 1; targets <= 20; targets++ {
		if got := vpnPipelineBatchCount(targets); got != 1 {
			t.Fatalf("%d targets: got %d batches, want 1", targets, got)
		}
	}
	if got := vpnPipelineBatchCount(0); got != 0 {
		t.Fatalf("zero targets: got %d batches, want 0", got)
	}
	count := vpnPipelineBatchCount(42)
	rows := make([]vpnTarget, 42)
	for i := range rows {
		rows[i] = vpnRow(fmt.Sprintf("h%d.example.net", i), "full", "weekly_hold", "fixture")
	}
	batches, err := vpnBalancedBatches(rows, count)
	if err != nil || len(batches) != 3 {
		t.Fatalf("42 targets: %d batches, %v", len(batches), err)
	}
	for i, batch := range batches {
		if len(batch) != 14 {
			t.Fatalf("batch %d has %d targets, want 14", i, len(batch))
		}
	}
}

func TestVPNValidBatchCountKeepsLegacySixShardCompatibility(t *testing.T) {
	for _, hosts := range []int{0, 1, 6, 10, 20, 21, 42} {
		legacy := (hosts + vpnPlanBatchSize - 1) / vpnPlanBatchSize
		old := max(legacy, min(6, hosts))
		if !vpnValidBatchCount(hosts, legacy) || !vpnValidBatchCount(hosts, old) {
			t.Fatalf("hosts=%d: legacy=%d old=%d rejected", hosts, legacy, old)
		}
	}
}

func TestVPNEffectiveSixShardCompatibility(t *testing.T) {
	rows := make([]vpnTarget, 34)
	for i := range rows {
		rows[i] = vpnRow(fmt.Sprintf("h%d.example.net", i), "full", "weekly_hold", "fixture")
	}
	for _, count := range []int{2, 6} {
		batches, err := vpnBalancedBatches(rows, count)
		if err != nil || len(batches) != count {
			t.Fatalf("count %d: %v", count, err)
		}
		var joined []vpnTarget
		for _, batch := range batches {
			joined = append(joined, batch...)
		}
		if !reflect.DeepEqual(joined, rows) {
			t.Fatal("partition changed membership")
		}
	}
	if _, err := vpnBalancedBatches(rows, 3); err == nil {
		t.Fatal("unsupported partition accepted")
	}
}
func TestVPNEffectiveWriter(t *testing.T) {
	root := t.TempDir()
	redirect := "full:h.example.net\ndomain:ru\n"
	row := vpnRow("h.example.net", "full", "weekly_hold", "fixture")
	corporate := filepath.Join(root, "corporate")
	if err := os.Mkdir(corporate, 0755); err != nil {
		t.Fatal(err)
	}
	policy, prefix, proof := corporateCoreFixture()
	for file, raw := range map[string][]byte{"core.txt": prefix, "policy.tsv": policy} {
		if err := os.WriteFile(filepath.Join(corporate, file), raw, 0644); err != nil {
			t.Fatal(err)
		}
	}
	manifest, _ := json.MarshalIndent(map[string]any{"targets": []vpnTarget{row}, "batch_count": 1, "batch_policy": vpnBalancedPolicy, "redirect_rules_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(redirect))), "core_snapshot": json.RawMessage(proof)}, "", "  ")
	req := vpnEffectiveRequest{string(manifest) + "\n", redirect, string(proof)}
	out := filepath.Join(root, "plan")
	outputs, err := vpnWriteEffective(out, corporate, req)
	if err != nil || outputs != fmt.Sprintf("batches=[0]\nhas_targets=true\nplan_sha256=%x\n", sha256.Sum256([]byte(req.Manifest))) {
		t.Fatalf("%q %v", outputs, err)
	}
	for file, expected := range map[string]string{"manifest.json": req.Manifest, "redirect-rules.txt": redirect, "batch-000.tsv": string(vpnBatchBytes([]vpnTarget{row})), "core.txt": string(prefix), "policy.tsv": string(policy), "geosite_RU_geoip_upstream.json": string(proof)} {
		got, err := os.ReadFile(filepath.Join(out, file))
		if err != nil || string(got) != expected {
			t.Fatalf("%s mismatch: %v", file, err)
		}
	}
	if _, err = vpnWriteEffective(out, corporate, req); err == nil {
		t.Fatal("overwrite accepted")
	}
	bad := req
	bad.Redirect += "domain:com\n"
	if _, err = vpnWriteEffective(filepath.Join(root, "bad"), corporate, bad); err == nil {
		t.Fatal("redirect tamper accepted")
	}
	bad = req
	bad.CoreProof = strings.Replace(req.CoreProof, `"release_id":1234567890123456789`, `"release_id":2`, 1)
	if _, err = vpnWriteEffective(filepath.Join(root, "bad"), corporate, bad); err == nil {
		t.Fatal("unbound receipt accepted")
	}
	bad.CoreProof = ""
	if _, err = vpnWriteEffective(filepath.Join(root, "bad"), corporate, bad); err == nil {
		t.Fatal("missing receipt accepted")
	}
	if err = os.WriteFile(filepath.Join(corporate, "core.txt"), []byte("modified"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = vpnWriteEffective(filepath.Join(root, "bad"), corporate, req); err == nil {
		t.Fatal("CORE tamper accepted")
	}
	if _, err = os.Stat(filepath.Join(root, "bad")); !os.IsNotExist(err) {
		t.Fatal("invalid plan created output")
	}
}

func TestVPNEffectiveSchedulerPriorityRechecks(t *testing.T) {
	var r vpnSchedulerRequest
	raw := `{
		"day": "2027-02-08",
		"cap": 10,
		"targets": {
			"crux.example.net": {"direct_reasons": ["ru_asn_ip"], "research": {"first_source": "discover-crux"}},
			"rustore.example.net": {"direct_reasons": ["ru_asn_ip"], "research": {"first_source": "discover-apk"}},
			"deps.example.net": {"direct_reasons": ["ru_asn_ip"], "research": {"first_source": "discover-deps"}},
			"san.example.net": {"direct_reasons": ["ru_asn_ip"], "research": {"first_source": "discover-san"}},
			"official.example.net": {"direct_reasons": ["ru_asn_ip"], "research": {"first_source": "official_endpoints"}},
			"geoip.example.net": {"direct_reasons": ["ru_asn_ip"], "research": {"first_source": "geoip-ru-server"}}
		}
	}`
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatal(err)
	}
	got, err := vpnSelectCandidates(r)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"geoip.example.net",
		"official.example.net",
		"san.example.net",
		"deps.example.net",
		"rustore.example.net",
		"crux.example.net",
	}
	if !reflect.DeepEqual(got.Lanes[2], want) {
		t.Fatalf("priority recheck order got=%v want=%v", got.Lanes[2], want)
	}
}
