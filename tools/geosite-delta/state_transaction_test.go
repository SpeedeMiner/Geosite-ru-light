package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestStateTransactionLocalRemote(t *testing.T) {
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
	remote := filepath.Join(root, "remote.git")
	work := filepath.Join(root, "work")
	run(root, "init", "--bare", remote)
	run(root, "init", "-b", "main", work)
	run(work, "commit", "--allow-empty", "-m", "base")
	base := run(work, "rev-parse", "HEAD")
	run(work, "remote", "add", "origin", remote)
	run(work, "push", "origin", "main")
	t.Chdir(work)
	git := journalGitCommand
	snapshot, err := stateTransactionRead(git, stateTransactionRequest{Base: base, CheckTip: true})
	if err != nil || snapshot.Tip != nil || len(snapshot.Data) != 0 {
		t.Fatalf("initial: %+v %v", snapshot, err)
	}
	raw := []byte("{\"schema_version\":1,\"domains\":{}}\n")
	request := stateTransactionRequest{Base: base, Changed: true, SHA: fingerprintSHA(raw), Data: raw}
	tip, err := stateTransactionPush(git, request)
	if err != nil || tip == nil {
		t.Fatalf("push: %v %v", tip, err)
	}
	if run(work, "rev-parse", "HEAD") != base {
		t.Fatal("working branch changed")
	}
	snapshot, err = stateTransactionRead(git, stateTransactionRequest{Base: base, Tip: tip, CheckTip: true, ReservedParent: base})
	if err != nil || !stateSameTip(snapshot.Tip, tip) || !bytes.Equal(snapshot.Data, raw) {
		t.Fatalf("read: %+v %v", snapshot, err)
	}
	if _, err = stateTransactionRead(git, stateTransactionRequest{Base: base, CheckTip: true}); err == nil {
		t.Fatal("missing tip accepted")
	}
	if _, err = stateTransactionRead(git, stateTransactionRequest{Base: base, Tip: tip, CheckTip: true, ReservedParent: *tip}); err == nil {
		t.Fatal("wrong parent accepted")
	}
	request.Tip = tip
	request.Changed = false
	got, err := stateTransactionPush(git, request)
	if err != nil || !stateSameTip(got, tip) {
		t.Fatalf("noop: %v %v", got, err)
	}
	// Promotion target creation is confined to a detached worktree in this
	// repository and never updates a remote ref.
	targetWork := filepath.Join(root, "target")
	run(work, "worktree", "add", "--detach", targetWork, base)
	paths := []string{journalLocal, journalApproved, "data/auto-promotion-receipts/" + *tip + ".json"}
	for _, name := range paths {
		path := filepath.Join(targetWork, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("fixture\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := promotionTargetCommit(git, base, *tip, targetWork, append(paths, "unrelated")); err == nil {
		t.Fatal("unexpected promotion path accepted")
	}
	commit, err := promotionTargetCommit(git, base, *tip, targetWork, paths)
	if err != nil || run(targetWork, "rev-parse", "HEAD") != commit {
		t.Fatalf("promotion target: %s %v", commit, err)
	}
	if run(work, "rev-parse", "HEAD") != base || run(work, "ls-remote", "origin", journalMainRef) != base+"\t"+journalMainRef {
		t.Fatal("promotion changed main")
	}
	run(work, "worktree", "remove", "--force", targetWork)
	request.SHA = strings.Repeat("0", 64)
	if _, err = stateTransactionPush(git, request); err == nil {
		t.Fatal("bad digest accepted")
	}
	request.SHA = fingerprintSHA(raw)
	request.Tip = nil
	if _, err = stateTransactionPush(git, request); err == nil {
		t.Fatal("stale ref accepted")
	}
	run(work, "commit", "--allow-empty", "-m", "advance")
	run(work, "push", "origin", "main")
	request.Tip = tip
	if _, err = stateTransactionPush(git, request); err == nil {
		t.Fatal("advanced main accepted")
	}
}

func TestStateTransactionCommandRejectsInvalidRequests(t *testing.T) {
	for _, raw := range []string{
		`{"mode":"current","base":"unexpected"}`,
		`{"mode":"current","unknown":true}`,
		`{"mode":"current"} {}`,
		`{"mode":"push","base":"invalid"}`,
		`{"mode":"other"}`,
	} {
		var out bytes.Buffer
		git := func([]string, []byte, int, ...string) ([]byte, error) {
			t.Fatal("unexpected Git call")
			return nil, nil
		}
		if err := stateTransactionCommand(strings.NewReader(raw), &out, git); err == nil {
			t.Fatalf("accepted %s", raw)
		}
		if json.Valid(out.Bytes()) {
			t.Fatal("unexpected result")
		}
	}
}
