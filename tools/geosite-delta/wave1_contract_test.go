package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func wave1RepoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func wave1WorkflowJob(t *testing.T, workflow, name string) string {
	t.Helper()
	re := regexp.MustCompile(`(?ms)^  ` + regexp.QuoteMeta(name) + `:\n(.*?)(?:^  [\w-]+:|\z)`)
	m := re.FindStringSubmatch(workflow)
	if len(m) < 2 {
		t.Fatalf("job %q not found in blank.yml", name)
	}
	return m[1]
}

func TestWave1WorkflowBundleIdentityOrder(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(wave1RepoRoot(t), ".github", "workflows", "blank.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := string(raw)
	golden := strings.Index(wf, "Golden routing assertions for DAT")
	seal := strings.Index(wf, "Seal approved release bundle")
	ident := strings.Index(wf, "Check for identical rolling bundle")
	if golden < 0 || seal < 0 || ident < 0 {
		t.Fatalf("missing expected workflow steps: golden=%d seal=%d ident=%d", golden, seal, ident)
	}
	if golden >= ident || seal >= ident {
		t.Fatalf("identical check must run after golden assertions and bundle sealing")
	}
	for _, want := range []string{
		`/tmp/geosite-delta delivery identity release-bundle.sha256sum "$BUNDLE_SHA"`,
		`needs.build.outputs.release_identical == 'false'`,
		`needs.publication-check.result == 'success'`,
	} {
		if !strings.Contains(wf, want) {
			t.Fatalf("blank.yml missing %q", want)
		}
	}
	for _, want := range []string{
		`rehearsal_skip: ${{ steps.semantic_gate.outputs.rehearsal_skip }}`,
		`echo "rehearsal_skip=true" >> "$GITHUB_OUTPUT"`,
	} {
		if !strings.Contains(wf, want) {
			t.Fatalf("rehearsal skip output missing %q", want)
		}
	}
	alert := wave1WorkflowJob(t, wf, "schedule-alert")
	header, _, _ := strings.Cut(alert, "    runs-on:")
	for _, want := range []string{
		`REHEARSAL_SKIP: ${{ needs.build.outputs.rehearsal_skip }}`,
		`if [[ "$failed" == false && "$REHEARSAL_SKIP" == true ]]; then`,
		`Rehearsal publication was skipped; any existing scheduled incident remains open.`,
	} {
		if !strings.Contains(alert, want) {
			t.Fatalf("schedule-alert rehearsal contract missing %q", want)
		}
	}
	if !strings.Contains(header, "always()") || !strings.Contains(alert, `[[ "$result" == failure || "$result" == cancelled ]]`) {
		t.Fatalf("schedule-alert must check failures and run after successful schedules")
	}
	if strings.Contains(header, "'skipped'") {
		t.Fatalf("schedule-alert must not trigger on skipped")
	}
	for _, want := range []string{
		"RECOVERY_DISPOSITION: ${{ needs.recovery.outputs.disposition }}",
		`"$BUILD_RESULT" == skipped`,
		`"$RECOVERY_DISPOSITION" != idle`,
		"Recovery-only run completed without reporting a scheduled pipeline failure.",
		`exit 0`,
	} {
		if !strings.Contains(alert, want) {
			t.Fatalf("schedule-alert recovery-only contract missing %q", want)
		}
	}
}

func TestWave1RecoveryWorkflowContract(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(wave1RepoRoot(t), ".github", "workflows", "blank.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := string(raw)
	build := wave1WorkflowJob(t, wf, "build")
	setup := strings.Index(build, "- name: Setup Go\n")
	guard := strings.Index(build, "- name: Refuse production run while promotion is unfinished\n")
	install := strings.Index(build, "- name: Install verified Go toolchain binaries\n")
	if setup < 0 || guard < 0 || install < 0 || !(setup < install && install < guard) {
		t.Fatalf("invalid build step order: setup=%d install=%d guard=%d", setup, install, guard)
	}
	if !strings.Contains(build[setup:install], "cache-dependency-path: go.sum") {
		t.Fatalf("go cache must be restored before installing geosite-delta")
	}

	recovery := wave1WorkflowJob(t, wf, "recovery")
	for _, want := range []string{
		"needs: build-toolchain",
		"if: github.ref == 'refs/heads/main' && (github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && inputs.recovery_transaction != ''))",
		"recover-scheduled",
		"id: recover",
		"contents: write",
		"persist-credentials: false",
		`recover --transaction-id "$RECOVERY_TRANSACTION_ID"`,
	} {
		if !strings.Contains(recovery, want) {
			t.Fatalf("recovery job missing %q", want)
		}
	}
	if strings.Contains(recovery, "needs: build\n") || strings.Contains(recovery, "needs: [build") {
		t.Fatalf("recovery job must not depend on build")
	}
	if !strings.Contains(build, "github.event_name != 'schedule' && needs.recovery.result == 'skipped'") {
		t.Fatal("ordinary workflow_dispatch builds must proceed when recovery is skipped")
	}
	weekly := wave1WorkflowJob(t, wf, "weekly-review")
	for _, want := range []string{
		"needs.build.outputs.upstream_drift == 'true' || needs.build.outputs.publish_allowed == 'true'",
		"needs.build.outputs.upstream_drift != 'true' && needs.build.outputs.publish_allowed == 'true'",
		"if: needs.build.outputs.upstream_drift == 'true'",
		"Close stale weekly review when upstream is stable",
		"No upstream drift detected; RU additions are handled by auto-promotion.",
	} {
		if !strings.Contains(weekly, want) {
			t.Fatalf("weekly-review contract missing %q", want)
		}
	}
	if !strings.Contains(wf, "promotion-transactions/") || !strings.Contains(wf, "sha\" != \"$active_sha\"") {
		t.Fatal("promotion transaction GC must protect the active transaction SHA")
	}

	reachable := map[string]bool{"build": true}
	pending := map[string]bool{
		"publish": true, "post-publish": true, "publication-check": true,
		"corporate-audit": true, "official-endpoints": true,
		"weekly-vpn-plan": true, "weekly-vpn-reserve": true, "weekly-vpn-kit": true,
		"weekly-vpn-measure": true, "weekly-vpn-collect": true, "weekly-vpn-quarantine": true,
		"weekly-review": true, "auto-promotion": true,
	}
	needsRe := regexp.MustCompile(`(?m)^    needs: (.+)$`)
	tokRe := regexp.MustCompile(`[\w-]+`)
	for len(pending) > 0 {
		progressed := false
		for name := range pending {
			m := needsRe.FindStringSubmatch(wave1WorkflowJob(t, wf, name))
			if len(m) < 2 {
				continue
			}
			deps := tokRe.FindAllString(m[1], -1)
			allOK := len(deps) > 0
			for _, d := range deps {
				if !reachable[d] {
					allOK = false
					break
				}
			}
			if allOK {
				reachable[name] = true
				delete(pending, name)
				progressed = true
			}
		}
		if !progressed {
			t.Fatalf("jobs without transitive build dependency: %v", pending)
		}
	}
}

func TestScheduleWatchdogDoesNotRejectUTCDateRollover(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(wave1RepoRoot(t), ".github", "workflows", "schedule-watchdog.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `test "$(date -u +%F)" = "$day"`) {
		t.Fatal("schedule-watchdog must not compare dates across separate UTC reads")
	}
}

func TestWave1WorkflowPostPublishTargetedRepair(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(wave1RepoRoot(t), ".github", "workflows", "blank.yml"))
	if err != nil {
		t.Fatal(err)
	}
	post := wave1WorkflowJob(t, string(raw), "post-publish")
	if !strings.Contains(post, "needs.publish.result == 'success'") {
		t.Fatalf("post-publish missing publish success condition")
	}
	if strings.Count(post, " delivery verify ") != 1 {
		t.Fatalf("expected exactly one delivery verify call in post-publish")
	}
	if !strings.Contains(post, `delivery verify dist/release-bundle.sha256sum "$BUNDLE_SHA" "$GITHUB_REPOSITORY" "$GITHUB_STEP_SUMMARY" --repair-cdn`) {
		t.Fatalf("post-publish missing targeted --repair-cdn invocation")
	}
}

func TestWave1RecoveryBuildPublishGraph(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(wave1RepoRoot(t), ".github", "workflows", "blank.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := string(raw)
	for name, want := range map[string]string{
		"build":        "needs: [build-toolchain, recovery]",
		"publish":      "needs: build",
		"post-publish": "needs: [build, publish]",
	} {
		if !strings.Contains(wave1WorkflowJob(t, wf, name), want) {
			t.Fatalf("%s does not preserve recovery → build → publish → post-publish graph", name)
		}
	}
}

func TestWave1RetiredVPNYashaAbsent(t *testing.T) {
	root := wave1RepoRoot(t)
	for _, rel := range []string{
		".github/workflows/blank.yml",
		"tools/build_geosite_dat.sh",
		"tools/ru-geosite-filter/build.go",
	} {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(string(raw)), "vpnyasha") {
			t.Fatalf("retired source vpnyasha found in %s", rel)
		}
	}
}

func TestWave1CheckedInRoutingAssertions(t *testing.T) {
	path := filepath.Join(wave1RepoRoot(t), "tests", "routing_assertions.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		MustMatchRU    []string `json:"must_match_ru"`
		MustNotMatchRU []string `json:"must_not_match_ru"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	hasMatch := func(list []string, target string) bool {
		for _, v := range list {
			if v == target {
				return true
			}
		}
		return false
	}
	if !hasMatch(cfg.MustMatchRU, "gosuslugi.ru") {
		t.Fatalf("gosuslugi.ru missing from must_match_ru")
	}
	if !hasMatch(cfg.MustNotMatchRU, "habr.com") {
		t.Fatalf("habr.com missing from must_not_match_ru")
	}
	broken := rules{roots: map[string]bool{"com": true}, full: map[string]bool{}, opaque: map[string]bool{}}
	if err := checkFormatAssertions(path, broken, "broken"); err == nil {
		t.Fatalf("expected checkFormatAssertions to reject broken RU rules")
	}
}

func TestLoadRoutingAssertionsFileRequiresMustMatchRU(t *testing.T) {
	root := wave1RepoRoot(t)
	doc, err := loadRoutingAssertionsFile(filepath.Join(root, "tests", "routing_assertions.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.MustMatchRU) == 0 {
		t.Fatal("checked-in routing assertions have no must_match_ru entries")
	}
	empty := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(empty, []byte(`{"must_match_ru":[],"must_not_match_ru":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRoutingAssertionsFile(empty); err == nil {
		t.Fatal("empty must_match_ru should be rejected")
	}
}

func TestBlankWorkflowNeedsBuildOutputsAreDeclared(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(wave1RepoRoot(t), ".github", "workflows", "blank.yml"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	job := wave1WorkflowJob(t, s, "build")
	outputsStart := strings.Index(job, "    outputs:\n")
	if outputsStart < 0 {
		t.Fatal("build outputs not found")
	}
	outputsEnd := regexp.MustCompile(`(?m)^    [A-Za-z_-]+:`).FindStringIndex(job[outputsStart+len("    outputs:\n"):])
	if len(outputsEnd) == 0 {
		t.Fatal("build outputs end not found")
	}
	outputs := job[outputsStart : outputsStart+len("    outputs:\n")+outputsEnd[0]]
	for _, match := range regexp.MustCompile(`needs\.build\.outputs\.([A-Za-z_][A-Za-z0-9_]*)`).FindAllStringSubmatch(s, -1) {
		if !regexp.MustCompile(`(?m)^      ` + regexp.QuoteMeta(match[1]) + `:`).MatchString(outputs) {
			t.Errorf("needs.build.outputs.%s is not declared", match[1])
		}
	}
}
