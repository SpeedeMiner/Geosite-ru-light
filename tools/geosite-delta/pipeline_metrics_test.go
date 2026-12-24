package main

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPipelineMetricsRatioWilsonAndCohorts(t *testing.T) {
	r0 := metricsRatio(0, 0, nil)
	if r0["status"] != metricsNotInstrumented || r0["value"] != nil {
		t.Fatalf("expected NOT_INSTRUMENTED for 0/0, got %v", r0)
	}
	r1 := metricsRatio(0, 3, nil)
	if r1["value"].(float64) != 0 {
		t.Fatalf("expected 0 for 0/3, got %v", r1)
	}
	if metricsWilson(0, 0) != nil {
		t.Fatalf("expected nil wilson for 0/0")
	}
	ci := metricsWilson(5, 10)
	if math.Abs(ci[0]-0.236593) > 1e-5 || math.Abs(ci[1]-0.763407) > 1e-5 {
		t.Fatalf("unexpected wilson CI: %v", ci)
	}

	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	cohort := []any{
		map[string]any{"host": "old.example", "first_seen_at": "2026-11-01T00:00:00Z", "first_seen_quality": "observed"},
		map[string]any{"host": "recent.example", "first_seen_at": "2026-12-09T00:00:00Z", "first_seen_quality": "observed"},
		map[string]any{"host": "unknown.example", "first_seen_at": "2026-11-01T00:00:00Z", "first_seen_quality": "retained_only"},
	}
	state := map[string]any{
		"domains": map[string]any{
			"old.example":    map[string]any{"quarantine_status": "promoted", "applied_commit": strings.Repeat("a", 40), "applied_at": "2026-11-02T00:00:00Z"},
			"recent.example": map[string]any{"quarantine_status": "promoted", "applied_commit": strings.Repeat("b", 40), "applied_at": "2026-12-09T12:00:00Z"},
		},
	}
	res, err := evaluatePipelineMetrics(pipelineMetricsInput{State: state, Cohort: cohort, AsOf: now, HorizonDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	m := res["metrics"].(map[string]any)
	if len(m) != len(pipelineMetricNames) {
		t.Fatalf("expected %d metrics, got %d", len(pipelineMetricNames), len(m))
	}
	conv := m["Discovery-to-promotion conversion"].(map[string]any)
	if conv["numerator"].(int64) != 1 || conv["denominator"].(int64) != 1 || conv["right_censored"].(int64) != 1 || conv["unknown_first_seen"].(int64) != 1 {
		t.Fatalf("unexpected conversion: %v", conv)
	}
	if m["Time-to-promotion"].(map[string]any)["n"].(int) != 2 || m["Time-to-discovery"].(map[string]any)["status"] != metricsNotInstrumented {
		t.Fatalf("unexpected latency metrics")
	}
}

func TestPipelineMetricsCalibrationAndCycleReport(t *testing.T) {
	root := wave1RepoRoot(t)
	calPath := filepath.Join(root, "tests", "fixtures", "parking-calibration-set.json")
	regPath := filepath.Join(root, "data", "parking-fingerprints.json")
	cal, err := loadOptionalJSONMap(calPath)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := metricsParkingCalibration(cal, regPath)
	if err != nil {
		t.Fatal(err)
	}
	if pc["status"] != "measured" || pc["ci95_wilson"] == nil {
		t.Fatalf("unexpected parking calibration: %v", pc)
	}

	// Cycle report end-to-end.
	tmp := t.TempDir()
	outDir := filepath.Join(tmp, "out")
	if err := os.MkdirAll(outDir, 0755); err != nil {
		t.Fatal(err)
	}
	identity := map[string]string{
		"source_run":     "1",
		"source_sha":     strings.Repeat("a", 40),
		"source_attempt": "2",
	}
	counts := map[string]any{}
	for _, k := range telemetryAllFields {
		counts[k] = int64(0)
	}
	files := map[string]map[string]any{
		"discovery/geosite_RU_discovery_status.json": {
			"collection_state": "complete", "unique_eligible_candidates": 1, "candidate_observations": 2,
		},
		"plan/manifest.json": {
			"deferred_queue_age_days": []any{1, 2}, "deferred_queue_age_missing": 0,
		},
		"vpn/weekly-vpn-report.json": {
			"rows": []any{map[string]any{
				"host": "a.example", "utls_complete": true, "contradictory": false,
				"published_rule": false, "direct_reasons": []any{"ru_asn_ip"},
			}},
			"status": "complete", "errors": []any{}, "incomplete_shards": []any{},
			"targets": 1, "repeated_work": 0, "work_items": 1,
		},
		"quarantine/weekly-quarantine-report.json": {},
		"promotion/auto-promotion.json": {
			"base_main": identity["source_sha"], "dry_run": true,
		},
	}
	for rel, payload := range files {
		payload["source_run"] = identity["source_run"]
		payload["source_sha"] = identity["source_sha"]
		payload["source_attempt"] = identity["source_attempt"]
		payload["operation_counts"] = counts
		full := filepath.Join(tmp, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(payload)
		if err := os.WriteFile(full, b, 0644); err != nil {
			t.Fatal(err)
		}
	}
	logicalState := map[string]any{"schema_version": json.Number("2"), "domains": map[string]any{}}
	rawV2, err := stateCodecCanonical(logicalState)
	if err != nil {
		t.Fatal(err)
	}
	encodedV3, err := stateCodecEncode(logicalState)
	if err != nil {
		t.Fatal(err)
	}
	rawV3, err := stateCodecCanonical(encodedV3)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "state.json"), rawV3, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "quarantine", "state.json"), rawV2, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "state-tip.txt"), []byte(strings.Repeat("b", 40)), 0644); err != nil {
		t.Fatal(err)
	}
	jobsPages := []any{map[string]any{
		"total_count": 1,
		"jobs": []any{map[string]any{
			"id": 1, "name": "weekly-vpn-measure (0)",
			"started_at": "2026-12-10T00:00:00Z", "completed_at": "2026-12-10T00:02:00Z",
			"conclusion": "success",
		}},
	}}
	bJobs, _ := json.Marshal(jobsPages)
	if err := os.WriteFile(filepath.Join(tmp, "jobs-pages.json"), bJobs, 0644); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	res, err := runCycleMetricsReport(tmp, outDir, identity, now, calPath, regPath)
	if err != nil {
		t.Fatal(err)
	}
	m := res["metrics"].(map[string]any)
	if m["Unique discovery yield"].(map[string]any)["value"].(float64) != 0.5 {
		t.Fatalf("unexpected discovery yield: %v", m["Unique discovery yield"])
	}
	if m["VPN verification yield"].(map[string]any)["value"].(float64) != 1 {
		t.Fatalf("unexpected vpn yield: %v", m["VPN verification yield"])
	}
	if m["Verification cost"].(map[string]any)["value"].(float64) != 2 {
		t.Fatalf("unexpected verification cost: %v", m["Verification cost"])
	}
	if res["authorization"] != false {
		t.Fatalf("expected authorization=false")
	}
	if _, err := os.Stat(filepath.Join(outDir, "metrics.md")); err != nil {
		t.Fatalf("missing metrics.md: %v", err)
	}
	// Mismatched quarantine snapshot rejected.
	badV1, _ := stateCodecCanonical(map[string]any{"schema_version": json.Number("1"), "domains": map[string]any{}})
	_ = os.WriteFile(filepath.Join(tmp, "quarantine", "state.json"), badV1, 0644)
	outDir2 := filepath.Join(tmp, "out2")
	_ = os.MkdirAll(outDir2, 0755)
	if _, err := runCycleMetricsReport(tmp, outDir2, identity, now, calPath, regPath); err == nil || !strings.Contains(err.Error(), "committed State differs") {
		t.Fatalf("expected committed State differs error, got %v", err)
	}
}

func TestReadLogicalStateBytesPrettyV3(t *testing.T) {
	logical := map[string]any{
		"schema_version": json.Number("2"),
		"domains":        map[string]any{},
		"core_snapshot": map[string]any{
			"tag":        "latest-geoip-client-v41",
			"release_id": json.Number("443012073"),
		},
	}
	env, err := stateCodecEncode(logical)
	if err != nil {
		t.Fatalf("stateCodecEncode: %v", err)
	}
	pretty, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		t.Fatalf("MarshalIndent: %v", err)
	}
	pretty = append(pretty, '\n')

	got, err := readLogicalStateBytes(pretty)
	if err != nil {
		t.Fatalf("readLogicalStateBytes(pretty v3): %v", err)
	}
	wantCanon, err := stateCodecCanonical(logical)
	if err != nil {
		t.Fatalf("canonical logical: %v", err)
	}
	gotCanon, err := stateCodecCanonical(got)
	if err != nil {
		t.Fatalf("canonical decoded: %v", err)
	}
	if string(gotCanon) != string(wantCanon) {
		t.Fatalf("decoded logical state mismatch:\n got: %s\nwant: %s", gotCanon, wantCanon)
	}
	for _, raw := range []string{
		`{"schema_version":4,"domains":{}}`,
		`{"schema_version":2,"domains":{"example.ru":{}}}`,
	} {
		if _, err := readLogicalStateBytes([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid state %s", raw)
		}
	}
	env["logical_sha256"] = strings.Repeat("0", 64)
	badDigest, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readLogicalStateBytes(badDigest); err == nil {
		t.Fatal("accepted invalid logical digest")
	}
	logical["domains"] = map[string]any{"example.ru": map[string]any{}}
	invalid, err := stateCodecEncode(logical)
	if err != nil {
		t.Fatal(err)
	}
	badSchema, err := json.MarshalIndent(invalid, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readLogicalStateBytes(badSchema); err == nil {
		t.Fatal("accepted invalid decoded state")
	}
}
