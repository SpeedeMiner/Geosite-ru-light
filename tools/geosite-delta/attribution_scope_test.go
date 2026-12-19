package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAttributionScope(t *testing.T) {
	t.Chdir(t.TempDir())
	git := func(args ...string) string {
		t.Helper()
		out, err := attributionGit(args...)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(out)
	}
	write := func(name string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte("fixture\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	commit := func() string {
		t.Helper()
		git("add", "-A")
		git("commit", "-m", "fixture")
		return git("rev-parse", "HEAD")
	}
	git("init", "-b", "main")
	git("config", "user.name", "fixture")
	git("config", "user.email", "fixture@example.org")
	git("config", "core.filemode", "true")
	write("tools/build.py")
	write("docs/audit/report.md")
	base := commit()
	if err := attributionCommand([]string{"scope", "scope.json"}); err == nil {
		t.Fatal("single-parent checkout must not authorize skip")
	}
	git("checkout", "-b", "audit")
	write("docs/audit/second.md")
	if err := os.WriteFile("docs/audit/report.md", []byte("updated"), 0644); err != nil {
		t.Fatal(err)
	}
	head := commit()
	check := func(base, head string, force, required bool, reason string, count int) map[string]any {
		t.Helper()
		got, err := attributionScope(base, head, force)
		if err != nil {
			t.Fatal(err)
		}
		if got["required"] != required || got["reason"] != reason || got["changed_paths"] != count || got["forced"] != force {
			t.Fatalf("unexpected scope: %#v", got)
		}
		return got
	}
	got := check(base, head, false, false, "audit_markdown_only", 2)
	if got["base_projection"] != got["head_projection"] {
		t.Fatal("audit-only changed projection")
	}
	check(base, head, true, true, "forced", 2)
	check(head, head, false, true, "full_audit", 0)
	git("checkout", "main")
	git("merge", "--no-ff", "audit", "-m", "synthetic merge")
	t.Setenv("GITHUB_OUTPUT", "github-output")
	if err := attributionCommand([]string{"scope", "scope.json"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("scope.json")
	if err != nil {
		t.Fatal(err)
	}
	var receipt map[string]any
	if err := json.Unmarshal(raw, &receipt); err != nil || receipt["required"] != false || receipt["base"] != base {
		t.Fatalf("invalid receipt: %s (%v)", raw, err)
	}
	if out, err := os.ReadFile("github-output"); err != nil || string(out) != "required=false\n" {
		t.Fatalf("invalid GitHub output %q: %v", out, err)
	}
	os.Remove("scope.json")
	os.Remove("github-output")
	for _, name := range []string{"tools/build.go", "internal/filter.go", "data/geosite-inputs.lock.json", "local/ru.txt", "docs/release-recovery.md", "docs/audit/input.tsv", ".github/workflows/blank.yml", "future-source.bin", "docs/audit/sub/report.md", "docs/audit/é.md", "docs/audit/line\n.md", "raw\xff"} {
		t.Run(name, func(t *testing.T) {
			git("reset", "--hard", base)
			write(name)
			got := check(base, commit(), false, true, "full_audit", 1)
			if got["base_projection"] == got["head_projection"] {
				t.Fatal("tracked change did not alter projection")
			}
		})
	}
	git("reset", "--hard", base)
	git("mv", "tools/build.py", "docs/audit/build.md")
	check(base, commit(), false, true, "full_audit", 2)
	git("reset", "--hard", base)
	if err := os.Chmod("docs/audit/report.md", 0755); err != nil {
		t.Fatal(err)
	}
	check(base, commit(), false, true, "full_audit", 1)
	git("reset", "--hard", base)
	if err := os.Remove("docs/audit/report.md"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../tools/build.py", "docs/audit/report.md"); err != nil {
		t.Fatal(err)
	}
	check(base, commit(), false, true, "full_audit", 1)
	if _, err := attributionScope(strings.Repeat("a", 40), base, false); err == nil {
		t.Fatal("missing Git object accepted")
	}
	if _, err := attributionTree("HEAD"); err == nil {
		t.Fatal("non-exact commit accepted")
	}
}

func TestAttributionWithoutGitHubOutput(t *testing.T) {
	t.Setenv("GITHUB_OUTPUT", "")
	t.Chdir(t.TempDir())
	git := func(args ...string) {
		t.Helper()
		if _, err := attributionGit(args...); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-b", "main")
	git("config", "user.name", "fixture")
	git("config", "user.email", "fixture@example.org")
	if err := os.WriteFile("seed", []byte("base"), 0600); err != nil {
		t.Fatal(err)
	}
	git("add", "seed")
	git("commit", "-m", "base")
	git("checkout", "-b", "audit")
	if err := os.WriteFile("seed", []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	git("commit", "-am", "change")
	git("checkout", "main")
	git("merge", "--no-ff", "audit", "-m", "merge")
	if err := attributionCommand([]string{"scope", "scope.json"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("scope.json"); err != nil {
		t.Fatal(err)
	}
}
