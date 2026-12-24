package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exercise the actual prepare/verify/push boundary against a disposable remote.
func TestStatePersistPreparePushLocalRemote(t *testing.T) {
	for _, mode := range []string{"research-only", "reserve"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
			t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
			t.Setenv("GIT_AUTHOR_NAME", "fixture")
			t.Setenv("GIT_AUTHOR_EMAIL", "fixture@example.org")
			t.Setenv("GIT_COMMITTER_NAME", "fixture")
			t.Setenv("GIT_COMMITTER_EMAIL", "fixture@example.org")
			run := func(dir string, args ...string) string {
				t.Helper()
				cmd := exec.Command("git", args...)
				cmd.Dir = dir
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("git %v: %s %v", args, out, err)
				}
				return strings.TrimSpace(string(out))
			}
			write := func(path string, raw []byte) {
				t.Helper()
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			sum := func(raw []byte) string {
				s := sha256.Sum256(raw)
				return hex.EncodeToString(s[:])
			}
			remote, work := filepath.Join(root, "remote.git"), filepath.Join(root, "work")
			run(root, "init", "--bare", remote)
			run(root, "init", "-b", "main", work)
			run(work, "commit", "--allow-empty", "-m", "base")
			base := run(work, "rev-parse", "HEAD")
			run(work, "remote", "add", "origin", remote)
			run(work, "push", "origin", "main")
			t.Chdir(work)
			day := time.Now().UTC().Format("2006-01-02")
			t.Setenv("GITHUB_REF", "refs/heads/main")
			t.Setenv("GITHUB_EVENT_NAME", "schedule")
			t.Setenv("GITHUB_SHA", base)
			t.Setenv("GITHUB_RUN_ID", "1")
			t.Setenv("GITHUB_RUN_ATTEMPT", "1")
			t.Setenv("GITHUB_OUTPUT", "")
			t.Setenv("GEOSITE_STATE_STORAGE", "expanded")
			t.Setenv("VPN_CYCLE_KEY", day)
			plan := bindingFixture(0)
			if mode == "reserve" {
				plan = bindingFixture(1)
			}
			plan["cycle_key"], plan["source_sha"] = day, base
			plan["event"], plan["full_weekly_run"] = "schedule", false
			plan["evidence_contract"] = json.Number("2")
			plan["canary_required"], plan["tls_trust_store_required"] = true, true
			plan["research_queue"], plan["scheduler_seen"], plan["scheduler_first_observation"] = map[string]any{}, map[string]any{}, map[string]any{}
			plan["week_key"] = nil
			raw, err := json.Marshal(plan)
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("VPN_PLAN_SHA256", sum(raw))
			report, state, receipt := filepath.Join(root, "plan.json"), filepath.Join(root, "state.json"), filepath.Join(root, "receipt.json")
			write(report, raw)
			flag := "--" + mode
			if err := statePersistCLICommand([]string{"prepare", report, state, receipt, "--summary", filepath.Join(root, "summary.md"), flag}); err != nil {
				t.Fatalf("prepare: %v", err)
			}
			proof, err := os.ReadFile(receipt)
			if err != nil {
				t.Fatal(err)
			}
			push := func() error { return statePersistCLICommand([]string{"push", report, state, receipt, flag}) }
			t.Setenv("STATE_RECEIPT_SHA256", strings.Repeat("0", 64))
			if push() == nil {
				t.Fatal("accepted wrong receipt digest")
			}
			for _, change := range []struct {
				key   string
				value any
			}{
				{"receipt_version", json.Number("3")}, {"sha256", strings.Repeat("0", 64)}, {"tip", strings.Repeat("a", 40)},
			} {
				bad, err := stateParseRaw(proof)
				if err != nil {
					t.Fatal(err)
				}
				bad[change.key] = change.value
				encoded, err := json.Marshal(bad)
				if err != nil {
					t.Fatal(err)
				}
				write(receipt, encoded)
				t.Setenv("STATE_RECEIPT_SHA256", sum(encoded))
				if push() == nil {
					t.Fatalf("accepted altered %s", change.key)
				}
			}
			write(receipt, proof)
			t.Setenv("STATE_RECEIPT_SHA256", sum(proof))
			if err := push(); err != nil {
				t.Fatalf("push: %v", err)
			}
			if run(work, "ls-remote", "origin", journalMainRef) != base+"\t"+journalMainRef {
				t.Fatal("main changed")
			}
			if mode == "reserve" && push() == nil {
				t.Fatal("accepted replay with stale State tip")
			}
		})
	}
}

