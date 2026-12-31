package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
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

func TestReviewConfirmDraft(t *testing.T) {
	readErr := errors.New("lookup failed")
	valid := &reviewPRInfo{Number: 7, HeadRefOid: "commit", Body: " body \n"}
	for _, tc := range []struct {
		name        string
		reads       []*reviewPRInfo
		lookupErr   error
		wantCalls   int
		wantErr     error
		wantMessage string
	}{
		{name: "immediate", reads: []*reviewPRInfo{valid}, wantCalls: 1},
		{name: "stale then current", reads: []*reviewPRInfo{nil, {Number: 8, HeadRefOid: "commit", Body: "body"}, {Number: 7, HeadRefOid: "old", Body: "body"}, valid}, wantCalls: 4},
		{name: "body remains stale", reads: []*reviewPRInfo{{Number: 7, HeadRefOid: "commit", Body: "old"}}, wantCalls: 6, wantMessage: "draft update not confirmed; inspect before retrying"},
		{name: "lookup error", lookupErr: readErr, wantCalls: 1, wantErr: readErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			var sleeps []time.Duration
			err := reviewConfirmDraft(&reviewPRInfo{Number: 7}, "commit", "body", func() (*reviewPRInfo, error) {
				calls++
				if tc.lookupErr != nil {
					return nil, tc.lookupErr
				}
				i := calls - 1
				if i >= len(tc.reads) {
					i = len(tc.reads) - 1
				}
				return tc.reads[i], nil
			}, func(d time.Duration) { sleeps = append(sleeps, d) })
			if calls != tc.wantCalls || len(sleeps) != calls-1 {
				t.Fatalf("calls = %d, sleeps = %v", calls, sleeps)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantMessage != "" && (err == nil || err.Error() != tc.wantMessage) {
				t.Fatalf("error = %v, want %q", err, tc.wantMessage)
			}
			if tc.wantErr == nil && tc.wantMessage == "" && err != nil {
				t.Fatal(err)
			}
		})
	}
}
