package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWave3CorporateAuditShellUsesGoOnly(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(wave1RepoRoot(t), "tools", "run_corporate_audit.sh"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	if strings.Contains(src, "python3") || strings.Contains(src, ".py") {
		t.Fatalf("run_corporate_audit.sh must not invoke Python")
	}
	for _, want := range []string{"corporate-discover", "discovery-review", "corporate-audit-report"} {
		if !strings.Contains(src, want) {
			t.Fatalf("run_corporate_audit.sh missing %q", want)
		}
	}
}

func TestWave3OfficialEndpointsWorkflowUsesGoOnly(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(wave1RepoRoot(t), ".github", "workflows", "blank.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := strings.ReplaceAll(string(raw), "\r\n", "\n")
	job := wave1WorkflowJob(t, wf, "official-endpoints")
	if strings.Contains(job, "fetch_official_endpoints.py") || strings.Contains(job, "python3") {
		t.Fatalf("official-endpoints job must not invoke Python")
	}
	if !strings.Contains(job, `official-intake run anchors/geosite-ru-released.dat .official-endpoint-cache/state.json official-endpoints.json`) {
		t.Fatalf("official-endpoints job missing Go official-intake run invocation")
	}
}

func TestWave3SeedsAndMaintenanceExclusions(t *testing.T) {
	root := wave1RepoRoot(t)
	seeds, err := corpLoadSeeds(filepath.Join(root, "data", "corporate_discovery_seeds.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	if len(seeds) == 0 || len(seeds) > 42 {
		t.Fatalf("unexpected seed count: %d", len(seeds))
	}
	excl, err := loadMaintenanceExclusions(root)
	if err != nil {
		t.Fatal(err)
	}
	has := map[string]bool{}
	for _, h := range excl {
		has[h] = true
	}
	for _, want := range []string{"habr.com", "4pda.to", "stream.kick.com"} {
		if !has[want] {
			t.Fatalf("maintenance exclusions missing %q", want)
		}
	}
	holds, err := loadReviewedWeeklyHoldsList(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(holds) == 0 {
		t.Fatalf("expected non-empty reviewed weekly holds")
	}
}

func TestWave3CorporateDiscoverFlagValidation(t *testing.T) {
	if err := corporateDiscoverCommand([]string{}); err == nil {
		t.Fatalf("expected missing required flags error")
	}
	if err := corporateDiscoverCommand([]string{
		"--seeds", "s", "--core-prefixes", "c", "--asn-policy", "p",
		"--output", "o", "--status", "st", "--timeout", "99",
	}); err == nil {
		t.Fatalf("expected out-of-bounds timeout error")
	}
	if err := corporateDiscoverCommand([]string{
		"--seeds", "s", "--core-prefixes", "c", "--asn-policy", "p",
		"--output", "o", "--status", "st", "--max-shodan", "2",
	}); err == nil {
		t.Fatalf("expected shodan-without-asn error")
	}
}
