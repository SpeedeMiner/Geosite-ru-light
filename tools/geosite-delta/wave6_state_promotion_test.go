package main

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWave6StateCodecCLIAndRoundtrip(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	state := map[string]any{
		"schema_version": json.Number("2"),
		"domains":        map[string]any{},
		"daily_plan":     map[string]any{"cycle_key": "2026-12-10", "candidates": []any{}},
	}
	raw, err := stateSerializeVersion(state, 2)
	if err != nil {
		t.Fatalf("serialize v2: %v", err)
	}
	legacyPath := filepath.Join(dir, "legacy.json")
	compactPath := filepath.Join(dir, "compact.json")
	restoredPath := filepath.Join(dir, "restored.json")
	if err := os.WriteFile(legacyPath, raw, 0644); err != nil {
		t.Fatal(err)
	}
	if err := stateCodecCommand([]string{"compare", legacyPath}); err != nil {
		t.Fatalf("state-codec compare: %v", err)
	}
	if err := stateCodecCommand([]string{"convert", legacyPath, "--compact", "--output", compactPath}); err != nil {
		t.Fatalf("state-codec convert --compact: %v", err)
	}
	if err := stateCodecCommand([]string{"convert", compactPath, "--expand", "--output", restoredPath}); err != nil {
		t.Fatalf("state-codec convert --expand: %v", err)
	}
	if err := stateCodecCommand([]string{"verify-roundtrip", legacyPath, compactPath, restoredPath}); err != nil {
		t.Fatalf("state-codec verify-roundtrip: %v", err)
	}
	compactBytes, err := os.ReadFile(compactPath)
	if err != nil {
		t.Fatal(err)
	}
	compactParsed, err := stateParseRaw(compactBytes)
	if err != nil {
		t.Fatal(err)
	}
	if compactParsed["schema_version"] != json.Number("3") {
		t.Fatalf("expected schema_version 3, got %v", compactParsed["schema_version"])
	}
}

func TestWave6AutoPromoModeAndReport(t *testing.T) {
	t.Parallel()
	mode, err := autoPromoEffectiveMode("apply", "schedule", "refs/heads/main", true, "shadow")
	if err != nil || mode != "apply" {
		t.Fatalf("expected apply, got %q err=%v", mode, err)
	}
	mode, err = autoPromoEffectiveMode("apply", "schedule", "refs/heads/main", true, "validate")
	if err != nil || mode != "dry-run" {
		t.Fatalf("validate mode must force dry-run, got %q err=%v", mode, err)
	}
	mode, err = autoPromoEffectiveMode("apply", "pull_request", "refs/heads/main", true, "shadow")
	if err != nil || mode != "dry-run" {
		t.Fatalf("PR must force dry-run, got %q err=%v", mode, err)
	}
	mode, err = autoPromoEffectiveMode("apply", "workflow_dispatch", "refs/heads/main", true, "apply")
	if err != nil || mode != "apply" {
		t.Fatalf("parking apply should follow the main write gate, got %q err=%v", mode, err)
	}
	mode, err = autoPromoEffectiveMode("apply", "schedule", "refs/heads/main", false, "apply")
	if err != nil || mode != "dry-run" {
		t.Fatalf("parking apply without evidence must be dry-run, got %q err=%v", mode, err)
	}
	if _, err := autoPromoEffectiveMode("apply", "schedule", "refs/heads/main", true, "invalid"); err == nil {
		t.Fatal("expected error for invalid parking mode")
	}

	receipt := map[string]any{
		"blocked_by_cap": false,
		"promotions":     []any{map[string]any{"host": "a.ru", "rule": "full:a.ru", "reasons": []any{"corporate_san_or_seed"}}},
		"exclusions":     []any{map[string]any{"host": "b.ru", "rule": "full:b.ru"}},
		"suffix_proposals": []any{
			map[string]any{"rule": "domain:c.ru", "full_hosts": []any{"1.c.ru", "2.c.ru", "3.c.ru", "4.c.ru", "5.c.ru"}},
		},
		"holds": []any{map[string]any{"host": "d.ru", "reason": "stale_cycle"}},
	}
	text := autoPromoReportText(receipt)
	for _, want := range []string{"# Auto-promotion review", "Safety cap exceeded: False", "full:a.ru", "full:b.ru", "domain:c.ru: 5 full hosts", "d.ru: stale_cycle"} {
		if !strings.Contains(text, want) {
			t.Fatalf("report missing %q:\n%s", want, text)
		}
	}
	paths := autoPromoMutationPaths(receipt)
	if len(paths) != 4 {
		t.Fatalf("expected 4 mutation paths for unregistered exclusion, got %v", paths)
	}
}

func TestWave6ReviewAndMaintenanceFormat(t *testing.T) {
	t.Parallel()
	body := reviewMakeWeeklyBody("# Semantic comparison: release DAT vs candidate\n\nOK\n", "https://github.com/o/r", "123", strings.Repeat("a", 40))
	if !strings.HasPrefix(body, weeklyReviewConfig.Marker+"\n") || !strings.Contains(body, "/actions/runs/123") {
		t.Fatalf("unexpected weekly body: %s", body)
	}
	capBody := reviewMakeCapBody("# Auto-promotion review\nSafety cap exceeded: True\n", "https://github.com/o/r", strings.Repeat("b", 40))
	if !strings.HasPrefix(capBody, promotionCapConfig.Marker+"\n") {
		t.Fatalf("unexpected cap body: %s", capBody)
	}
	maintBody := reviewMakeMaintenanceBody("# Geosite RU maintenance dossier\n", "https://github.com/o/r", "456", strings.Repeat("c", 40))
	if !strings.HasPrefix(maintBody, maintenanceDraftConfig.Marker+"\n") {
		t.Fatalf("unexpected maintenance body: %s", maintBody)
	}
	md, err := maintenanceMarkdown(map[string]any{
		"schema_version":               1,
		"production_authorization":     false,
		"parking_candidates":           []map[string]any{},
		"parking_holds":                []map[string]any{},
		"service_closed":               map[string]any{"candidates": []map[string]any{}},
		"suffix_proposals":             []map[string]any{},
		"weekly_hold_confirmed":        []map[string]any{},
		"weekly_hold_pending":          []map[string]any{},
		"official_endpoint_candidates": []any{},
		"official_source_health":       []any{},
		"input_provenance":             map[string]any{"mode": "read_only_pr_rehearsal"},
	})
	if err != nil {
		t.Fatalf("maintenanceMarkdown: %v", err)
	}
	if !strings.Contains(md, "READ-ONLY REHEARSAL") {
		t.Fatalf("expected rehearsal banner in markdown:\n%s", md)
	}
}

func TestWave7ZeroRepositoryPythonFiles(t *testing.T) {
	t.Parallel()
	root := wave1RepoRoot(t)
	var found []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "domain-list-community" || name == ".vpn-pilot" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(strings.ToLower(d.Name()), ".py") {
			rel, _ := filepath.Rel(root, path)
			found = append(found, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) > 0 {
		t.Fatalf("expected 0 repository .py files after Wave 7, found %v", found)
	}
}

func TestWave6StatePublicIPAndReport(t *testing.T) {
	t.Parallel()
	if !statePublicIP("1.1.1.1") || statePublicIP("10.0.0.1") || statePublicIP("127.0.0.1") || statePublicIP("not-an-ip") {
		t.Fatal("unexpected statePublicIP classification")
	}
	rep := stateReportText(stateEmpty(), nil)
	if !strings.Contains(rep, "No new cycles (idempotent)") || !strings.Contains(rep, "Deferred registration checks: 0") {
		t.Fatalf("unexpected empty state report:\n%s", rep)
	}
}
