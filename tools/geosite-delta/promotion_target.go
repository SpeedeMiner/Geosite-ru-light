package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Commit only the admitted mutation inventory in the isolated promotion
// worktree. Publication still requires the independent journal authority.
func promotionTargetCommit(git journalGit, base, tip, work string, paths []string) (string, error) {
	if !officialOID.MatchString(base) || !officialOID.MatchString(tip) || !filepath.IsAbs(work) {
		return "", fmt.Errorf("invalid promotion target identity")
	}
	receipt := "data/auto-promotion-receipts/" + tip + ".json"
	allowed := map[string]bool{journalLocal: true, journalApproved: true, journalUnregistered: true, journalFullLosses: true, journalRegistry: true, receipt: true}
	selected := map[string]bool{}
	for _, path := range paths {
		if !allowed[path] || selected[path] {
			return "", fmt.Errorf("unexpected promotion target path")
		}
		selected[path] = true
	}
	if !selected[receipt] || !selected[journalLocal] || !selected[journalApproved] {
		return "", fmt.Errorf("incomplete promotion target paths")
	}
	if _, err := stateTransactionRefs(git, base, &tip, true); err != nil {
		return "", err
	}
	run := func(env []string, args ...string) (string, error) {
		raw, err := git(env, nil, 64*1024, append([]string{"-C", work}, args...)...)
		return strings.TrimSpace(string(raw)), err
	}
	common, err := git(nil, nil, 4096, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return "", err
	}
	other, err := run(nil, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return "", err
	}
	a, e1 := os.Stat(strings.TrimSpace(string(common)))
	b, e2 := os.Stat(other)
	if e1 != nil || e2 != nil || !os.SameFile(a, b) {
		return "", fmt.Errorf("promotion worktree belongs to another repository")
	}
	head, err := run(nil, "rev-parse", "HEAD")
	if err != nil || head != base {
		return "", fmt.Errorf("promotion worktree base changed")
	}
	branch, err := run(nil, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil || branch != "HEAD" {
		return "", fmt.Errorf("promotion worktree must be detached")
	}
	staged, err := run(nil, "diff", "--cached", "--name-only", "-z")
	if err != nil || staged != "" {
		return "", fmt.Errorf("promotion worktree index is not empty")
	}
	if _, err = run(nil, append([]string{"add", "--"}, paths...)...); err != nil {
		return "", err
	}
	staged, err = run(nil, "diff", "--cached", "--name-only", "-z")
	if err != nil {
		return "", err
	}
	foundReceipt := false
	for _, path := range strings.Split(strings.TrimSuffix(staged, "\x00"), "\x00") {
		if !selected[path] {
			return "", fmt.Errorf("unexpected promotion staged diff")
		}
		if path == receipt {
			foundReceipt = true
		}
	}
	if !foundReceipt {
		return "", fmt.Errorf("missing promotion receipt")
	}
	env := []string{"GIT_AUTHOR_NAME=github-actions[bot]", "GIT_AUTHOR_EMAIL=" + journalStateBot,
		"GIT_COMMITTER_NAME=github-actions[bot]", "GIT_COMMITTER_EMAIL=" + journalStateBot}
	if _, err = run(env, "commit", "-m", "chore: apply verified domain promotion "+tip[:12]); err != nil {
		return "", err
	}
	commit, err := run(nil, "rev-parse", "HEAD")
	if err != nil || !officialOID.MatchString(commit) {
		return "", fmt.Errorf("invalid promotion commit")
	}
	parent, err := run(nil, "rev-list", "--parents", "-n", "1", commit)
	if err != nil || parent != commit+" "+base {
		return "", fmt.Errorf("promotion commit parent changed")
	}
	return commit, nil
}

func promotionTargetCommand(in io.Reader, out io.Writer, git journalGit) error {
	d := json.NewDecoder(io.LimitReader(in, 64*1024))
	d.DisallowUnknownFields()
	var q struct {
		Base, Tip, Work string
		Paths           []string
	}
	if err := d.Decode(&q); err != nil || d.Decode(new(any)) != io.EOF {
		return fmt.Errorf("invalid promotion target request")
	}
	commit, err := promotionTargetCommit(git, q.Base, q.Tip, q.Work, q.Paths)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(commit)
}
