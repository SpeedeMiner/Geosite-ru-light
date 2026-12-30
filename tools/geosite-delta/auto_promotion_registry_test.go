package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAutoPromotionReconcileRegistryBase(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_AUTHOR_NAME", "fixture")
	t.Setenv("GIT_AUTHOR_EMAIL", "fixture@example.org")
	t.Setenv("GIT_COMMITTER_NAME", "fixture")
	t.Setenv("GIT_COMMITTER_EMAIL", "fixture@example.org")
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("git", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %s %v", args, out, err)
		}
		return string(out)
	}
	git("init")
	if err := os.MkdirAll("data", 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("data", "retired-domains.json"), []byte(`{"schema_version":1,"domains":{},"unexpected":true}`), 0644); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("commit", "-m", "invalid registry")
	base := git("rev-parse", "HEAD")
	state := map[string]any{"domains": map[string]any{}}
	if _, err := autoPromotionReconcileReceipts(base[:40], state); err == nil {
		t.Fatal("accepted invalid base retirement registry on a no-op")
	}
}

func TestAutoPromotionRegistryHistory(t *testing.T) {
	host := "fixture.example"
	makeEntry := func(day, evidence string) map[string]any {
		t.Helper()
		date, err := time.Parse("2006-01-02", day)
		if err != nil {
			t.Fatal(err)
		}
		rule := "full:" + host
		id, err := journalLogicalDigest(map[string]any{"host": host, "rule": rule, "excluded_on": day, "evidence_sha256": evidence})
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"rule": rule, "reason": "confirmed_parked", "status": "retired", "excluded_on": day,
			"next_review_on": date.AddDate(0, 0, 14).Format("2006-01-02"), "evidence_sha256": evidence,
			"operation_id": id, "original_sources": []any{"data/v11-approved-effective-ru.txt"}, "history": []any{}}
	}
	old := makeEntry("2026-12-01", strings.Repeat("a", 64))
	newer := makeEntry("2026-12-20", strings.Repeat("b", 64))
	event := map[string]any{"operation_id": old["operation_id"], "restored_on": "2026-12-16", "evidence_sha256": strings.Repeat("c", 64)}
	id, err := journalLogicalDigest(event)
	if err != nil {
		t.Fatal(err)
	}
	event["recovery_id"] = id
	history := map[string]any{"generations": map[string][]any{host: {old, newer}},
		"recoveries": map[string]any{journalString(old["operation_id"]): map[string]any{"host": host, "event": event}}}
	expected, err := autoPromotionExpectedRegistry(history)
	if err != nil {
		t.Fatal(err)
	}
	completed := journalObject(expected["completed"])[host].([]any)
	if len(completed) != 1 || journalObject(completed[0])["status"] != "restored" || old["status"] != "retired" {
		t.Fatal(expected)
	}
	raw, err := json.Marshal(expected)
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	t.Chdir(root)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_AUTHOR_NAME", "fixture")
	t.Setenv("GIT_AUTHOR_EMAIL", "fixture@example.org")
	t.Setenv("GIT_COMMITTER_NAME", "fixture")
	t.Setenv("GIT_COMMITTER_EMAIL", "fixture@example.org")
	git := func(args ...string) string {
		t.Helper()
		out, e := exec.Command("git", args...).CombinedOutput()
		if e != nil {
			t.Fatalf("git %v: %s %v", args, out, e)
		}
		return string(out)
	}
	git("init")
	git("commit", "--allow-empty", "-m", "missing")
	base := strings.TrimSpace(git("rev-parse", "HEAD"))
	if err := autoPromotionReconcileRegistry(base, history); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("missing: %v", err)
	}
	if err := os.MkdirAll("data", 0755); err != nil {
		t.Fatal(err)
	}
	write := func(body []byte) string {
		t.Helper()
		if err := os.WriteFile(filepath.Join("data", "retired-domains.json"), body, 0644); err != nil {
			t.Fatal(err)
		}
		git("add", ".")
		git("commit", "-m", "registry")
		return strings.TrimSpace(git("rev-parse", "HEAD"))
	}
	base = write(raw)
	if err := autoPromotionReconcileRegistry(base, history); err != nil {
		t.Fatal(err)
	}
	auditHost := "audit.example"
	auditRule := "full:" + auditHost
	auditEvidence := strings.Repeat("d", 64)
	auditID, err := journalLogicalDigest(map[string]any{"host": auditHost, "rule": auditRule, "excluded_on": "2026-12-01", "evidence_sha256": auditEvidence})
	if err != nil {
		t.Fatal(err)
	}
	journalObject(expected["domains"])[auditHost] = map[string]any{"rule": auditRule, "reason": "confirmed_service_closed", "status": "retired", "excluded_on": "2026-12-01", "next_review_on": "2026-12-15", "evidence_sha256": auditEvidence, "operation_id": auditID, "original_sources": []any{"audit-dead"}, "history": []any{}}
	withAudit, err := json.Marshal(expected)
	if err != nil {
		t.Fatal(err)
	}
	auditBase := write(withAudit)
	if err := autoPromotionReconcileRegistry(auditBase, history); err != nil {
		t.Fatalf("audit-dead entry without receipt: %v", err)
	}
	journalObject(journalObject(expected["domains"])[host])["original_sources"] = []any{"audit-dead"}
	changedReceipt, err := json.Marshal(expected)
	if err != nil {
		t.Fatal(err)
	}
	if err := autoPromotionReconcileRegistry(write(changedReceipt), history); err == nil {
		t.Fatal("accepted changed receipt-backed audit-sourced entry")
	}
	if err := autoPromotionReconcileRegistry(base, map[string]any{"generations": map[string][]any{}, "recoveries": map[string]any{}}); err == nil {
		t.Fatal("accepted divergent registry")
	}
	changed := strings.Replace(string(raw), "confirmed_parked", "confirmed_service_closed", 1)
	base = write([]byte(changed))
	if err := autoPromotionReconcileRegistry(base, history); err == nil || !strings.Contains(err.Error(), "diverges") {
		t.Fatalf("divergence: %v", err)
	}
}
