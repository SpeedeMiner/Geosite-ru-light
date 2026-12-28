package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestReviewPushArgs(t *testing.T) {
	cfg := reviewDraftConfig{Branch: "auto/test-review"}
	for _, tc := range []struct {
		name string
		tip  string
		want string
	}{
		{name: "new branch", tip: "", want: "--force-with-lease=refs/heads/auto/test-review:"},
		{name: "existing branch", tip: "0123456789abcdef0123456789abcdef01234567", want: "--force-with-lease=refs/heads/auto/test-review:0123456789abcdef0123456789abcdef01234567"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := reviewPushArgs("fedcba9876543210fedcba9876543210fedcba98", tc.tip, cfg)
			want := []string{"push", tc.want, "origin", "fedcba9876543210fedcba9876543210fedcba98:refs/heads/auto/test-review"}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("reviewPushArgs() = %#v, want %#v", got, want)
			}
		})
	}
}

func TestReviewReportCommitHasSingleParentAndOnlyReportDiff(t *testing.T) {
	root := t.TempDir()
	work := filepath.Join(root, "work")
	bare := filepath.Join(root, "origin.git")
	gitTestRun(t, root, "init", "--bare", bare)
	if err := os.Mkdir(work, 0o755); err != nil {
		t.Fatal(err)
	}
	gitTestRun(t, work, "init")
	gitTestRun(t, work, "config", "user.name", "test")
	gitTestRun(t, work, "config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitTestRun(t, work, "add", "README.md")
	gitTestRun(t, work, "commit", "-m", "base")
	base := strings.TrimSpace(gitTestRun(t, work, "rev-parse", "HEAD"))
	cfg := reviewDraftConfig{Branch: "auto/test-review", ReportPath: "reviews/report.md"}
	index := filepath.Join(root, "index")
	env := append(os.Environ(), "GIT_INDEX_FILE="+index)
	gitTestRunEnv(t, work, env, "read-tree", base)
	cmd := exec.Command("git", "hash-object", "-w", "--stdin")
	cmd.Dir = work
	cmd.Env = env
	cmd.Stdin = strings.NewReader("report\n")
	blob, err := cmd.Output()
	if err != nil {
		t.Fatalf("git hash-object: %v", err)
	}
	gitTestRunEnv(t, work, env, "update-index", "--add", "--cacheinfo", "100644,"+strings.TrimSpace(string(blob))+","+cfg.ReportPath)
	tree := strings.TrimSpace(gitTestRunEnv(t, work, env, "write-tree"))
	commit := strings.TrimSpace(gitTestRunEnv(t, work, env, "commit-tree", tree, "-p", base, "-m", "report"))
	gitTestRun(t, work, "remote", "add", "origin", bare)
	gitTestRun(t, work, reviewPushArgs(commit, "", cfg)...)

	parents := strings.Fields(gitTestRun(t, bare, "rev-list", "--parents", "-n", "1", cfg.branchRef()))
	if len(parents) != 2 || parents[1] != base {
		t.Fatalf("published commit parents = %v, want exactly [%s <base>].", parents, base)
	}
	diff := strings.TrimSpace(gitTestRun(t, bare, "diff-tree", "--no-commit-id", "--name-only", "-r", base, commit))
	if diff != cfg.ReportPath {
		t.Fatalf("report diff = %q, want %q", diff, cfg.ReportPath)
	}
}

func gitTestRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	return gitTestRunEnv(t, dir, os.Environ(), args...)
}

func gitTestRunEnv(t *testing.T, dir string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}
