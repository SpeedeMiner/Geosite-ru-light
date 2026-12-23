package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWave5CycleDateAndPartitionCLI(t *testing.T) {
	t.Setenv("GITHUB_REF", "refs/heads/main")
	t.Setenv("GITHUB_EVENT_NAME", "schedule")
	if err := vpnCycleDateCommand([]string{"2026-12-10"}); err != nil {
		t.Fatal(err)
	}
	if err := vpnCycleDateCommand([]string{"not-a-date"}); err == nil {
		t.Fatalf("expected invalid date error")
	}
	t.Setenv("GITHUB_EVENT_NAME", "pull_request")
	if err := vpnCycleDateCommand([]string{"2026-12-10"}); err == nil {
		t.Fatalf("expected untrusted context error")
	}

	// Partition verification test.
	tmp := t.TempDir()
	target := vpnTarget{
		Cohort: "weekly_unknown", Type: "full", Rule: "a.example",
		Host: "a.example", URL: "https://a.example/", Markers: "", Source: "test",
	}
	manifest := map[string]any{
		"targets":      []vpnTarget{target},
		"batch_policy": vpnBatchPolicy,
		"batch_count":  1,
	}
	mb, _ := json.Marshal(manifest)
	if err := os.WriteFile(filepath.Join(tmp, "manifest.json"), mb, 0644); err != nil {
		t.Fatal(err)
	}
	batchFile := filepath.Join(tmp, "batch-000.tsv")
	if err := os.WriteFile(batchFile, vpnBatchBytes([]vpnTarget{target}), 0644); err != nil {
		t.Fatal(err)
	}
	if err := vpnPartitionCommand([]string{batchFile}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(batchFile, []byte("wrong\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := vpnPartitionCommand([]string{batchFile}); err == nil {
		t.Fatalf("expected tampered batch TSV to fail")
	}
}

func TestWave5WorkflowUsesGoForVPNPipeline(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(wave1RepoRoot(t), ".github", "workflows", "blank.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := strings.ReplaceAll(string(raw), "\r\n", "\n")
	for _, forbid := range []string{
		"tools/weekly_run.py",
		"tools/replay_vpn_jsonl_incident.py",
		"tools/augment_weekly_vpn_plan.py",
		"tools/weekly_vpn_partition.py",
		"tools/weekly_vpn_collect.py",
		"tools/test_weekly_vpn_transport_guards.py",
	} {
		if strings.Contains(wf, forbid) {
			t.Fatalf("blank.yml must not reference deleted Wave 5 script %q", forbid)
		}
	}
	for _, want := range []string{
		"vpn-cycle-date",
		"vpn-replay-incident",
		"vpn-augment-plan",
		"vpn-partition",
		"vpn-collect-run",
	} {
		if !strings.Contains(wf, want) {
			t.Fatalf("blank.yml missing Go subcommand %q", want)
		}
	}
}
