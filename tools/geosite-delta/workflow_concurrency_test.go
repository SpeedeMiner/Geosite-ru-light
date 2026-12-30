package main

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestWorkflowConcurrencyContract(t *testing.T) {
	root := wave1RepoRoot(t)
	wfDir := filepath.Join(root, ".github", "workflows")
	readWF := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(wfDir, name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(raw), "\r\n", "\n")
	}
	blank := readWF("blank.yml")
	const production = "build-ultimate-light-ru-geosite"

	blockRe := regexp.MustCompile(`(?m)^concurrency:\n((?:  [^\n]+\n)+)`)
	bm := blockRe.FindStringSubmatch(blank)
	if len(bm) < 2 {
		t.Fatal("concurrency block not found in blank.yml")
	}
	kvRe := regexp.MustCompile(`(?m)^  ([\w-]+): (.+)$`)
	settings := map[string]string{}
	for _, m := range kvRe.FindAllStringSubmatch(bm[1], -1) {
		settings[m[1]] = m[2]
	}
	wantGroup := "${{ github.event_name == 'pull_request' && format('build-ultimate-light-ru-geosite-pr-{0}', github.event.pull_request.number) || 'build-ultimate-light-ru-geosite' }}"
	if settings["group"] != wantGroup {
		t.Fatalf("group=%q want=%q", settings["group"], wantGroup)
	}
	if settings["queue"] != "max" || settings["cancel-in-progress"] != "false" {
		t.Fatalf("unexpected concurrency settings: %v", settings)
	}

	entries, err := os.ReadDir(wfDir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".yml") || strings.HasSuffix(e.Name(), ".yaml") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	wantFiles := []string{
		"audit-health.yml", "blank.yml", "discover-candidates.yml", "discover-rustore.yml",
		"domain-parking-audit.yml",
		"registration-regression.yml", "schedule-watchdog.yml", "source-lock-proposal.yml",
	}
	if !reflect.DeepEqual(names, wantFiles) {
		t.Fatalf("workflows=%v want=%v", names, wantFiles)
	}

	readOnlyPermRe := regexp.MustCompile(`(?m)^permissions:\n  contents: read$`)
	writePermRe := regexp.MustCompile(`(?m)^\s+\w[\w-]*: write$`)
	for _, name := range []string{"schedule-watchdog.yml", "source-lock-proposal.yml", "registration-regression.yml"} {
		obs := readWF(name)
		if !readOnlyPermRe.MatchString(obs) {
			t.Fatalf("%s must default to read-only permissions", name)
		}
		readOnlyJobs := obs
		if name == "schedule-watchdog.yml" {
			const alertPermission = "permissions:\n  contents: read\n  actions: read\n  issues: write\n"
			if !strings.Contains(obs, alertPermission) {
				t.Fatal("schedule-watchdog.yml must limit write access to issue alerts")
			}
			readOnlyJobs = strings.Replace(obs, "  issues: write\n", "", 1)
		}
		if name == "source-lock-proposal.yml" {
			publish := wave1WorkflowJob(t, obs, "publish")
			const publishGuard = "    if: (github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && !inputs.seed_only)) && github.ref == 'refs/heads/main' && github.repository == 'SpeedeMiner/Geosite-ru-light'"
			if !strings.Contains(publish, publishGuard+"\n") ||
				!strings.Contains(publish, "    permissions:\n      contents: write\n") ||
				!strings.Contains(publish, "    concurrency:\n      group: locked-inputs-cas-writer\n      cancel-in-progress: false\n") ||
				len(writePermRe.FindAllString(publish, -1)) != 1 {
				t.Fatal("source lock publishing must limit write access to the trusted, serialized CAS job")
			}
			seed := wave1WorkflowJob(t, obs, "release-seed")
			if !strings.Contains(seed, "inputs.seed_only") || !strings.Contains(seed, "contents: write") ||
				!strings.Contains(seed, "release-seed data/geosite-inputs.lock.json") {
				t.Fatal("source proposal CAS seed must be dispatch-only and write-scoped")
			}
			readOnlyJobs = strings.Replace(strings.Replace(obs, publish, "", 1), seed, "", 1)
		}
		if writePermRe.MatchString(readOnlyJobs) {
			t.Fatalf("%s must have read-only permissions", name)
		}
		for _, forbid := range []string{"gh workflow run", production, "pull_request_target:"} {
			if strings.Contains(obs, forbid) {
				t.Fatalf("%s must not contain %q", name, forbid)
			}
		}
	}

	// Watchdog must not invoke Python.
	watchdog := readWF("schedule-watchdog.yml")
	if strings.Contains(watchdog, "python3") {
		t.Fatalf("schedule-watchdog.yml must not invoke python3")
	}

	// Cycle metrics job is observational.
	metricsBlock := wave1WorkflowJob(t, blank, "pipeline-metrics")
	for _, want := range []string{
		"github.ref == 'refs/heads/main'",
		"github.event_name == 'schedule'",
		"needs.weekly-vpn-quarantine.result == 'success'",
		"needs.auto-promotion.result == 'success'",
		"continue-on-error: true",
		"persist-credentials: false",
		"contents: read",
		"actions: read",
		"cycle-metrics metrics-input metrics-output",
	} {
		if !strings.Contains(metricsBlock, want) {
			t.Fatalf("pipeline-metrics missing %q", want)
		}
	}
	if writePermRe.MatchString(metricsBlock) {
		t.Fatalf("pipeline-metrics must not have write permissions")
	}
	for _, forbid := range []string{"git push", "gh workflow run", "--apply", "publish_geosite"} {
		if strings.Contains(metricsBlock, forbid) {
			t.Fatalf("pipeline-metrics must not contain %q", forbid)
		}
	}
}

func TestScheduleWorkflowIssuePolicies(t *testing.T) {
	blank := readWorkflowPolicyFile(t, "blank.yml")
	for _, want := range []string{
		"- cron: \"17 1 * * *\"",
		"gh issue close \"$issue\" --repo \"$GITHUB_REPOSITORY\"",
		"Green run: $run_url",
	} {
		if !strings.Contains(blank, want) {
			t.Fatalf("blank.yml missing %q", want)
		}
	}
	watchdog := readWorkflowPolicyFile(t, "schedule-watchdog.yml")
	for _, want := range []string{
		"select(.kind == \"late\")",
		"select(.kind != \"late\")",
		"Schedule healthy (0 actionable incidents).",
		"gh issue close \"$issue\" --repo \"$GITHUB_REPOSITORY\"",
	} {
		if !strings.Contains(watchdog, want) {
			t.Fatalf("schedule-watchdog.yml missing %q", want)
		}
	}
}

func readWorkflowPolicyFile(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(wave1RepoRoot(t), ".github", "workflows", name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(raw), "\r\n", "\n")
}
