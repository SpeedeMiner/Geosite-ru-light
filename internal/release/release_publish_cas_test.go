package release

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPublishStagedChangesDistinguishesGitFailure(t *testing.T) {
	dir := t.TempDir()
	if _, err := publishStagedChanges(dir, os.Environ()); err == nil {
		t.Fatal("git failure outside a repository must stop publication")
	}
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	run("init", "--quiet")
	if changed, err := publishStagedChanges(dir, os.Environ()); err != nil || changed {
		t.Fatalf("empty index: changed=%v err=%v", changed, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fixture"), []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	run("add", "--", "fixture")
	if changed, err := publishStagedChanges(dir, os.Environ()); err != nil || !changed {
		t.Fatalf("staged index: changed=%v err=%v", changed, err)
	}
}

func TestPublishRollingCASPartialRetry(t *testing.T) {
	old := strings.Repeat("a", 64)
	candidate := strings.Repeat("b", 64)
	other := strings.Repeat("c", 64)
	before := publishReleaseJSON{ID: 7, TagName: "latest-optimized", Assets: []publishAssetEntry{
		{Name: "a", Digest: "sha256:" + old},
		{Name: "b", Digest: "sha256:" + old},
	}}
	files := []string{"a", "b"}
	hashes := map[string]string{"a": candidate, "b": candidate}
	current := before
	current.Assets = []publishAssetEntry{{Name: "a", Digest: "sha256:" + candidate}, {Name: "b", Digest: "sha256:" + old}}
	if err := publishRollingCAS(before, current, files, hashes); err != nil {
		t.Fatalf("partial retry: %v", err)
	}
	for _, assets := range [][]publishAssetEntry{
		{{Name: "a", Digest: "sha256:" + other}, {Name: "b", Digest: "sha256:" + old}},
		{{Name: "a", Digest: "sha256:" + candidate}},
		{{Name: "a", Digest: "sha256:" + candidate}, {Name: "a", Digest: "sha256:" + candidate}},
	} {
		current.Assets = assets
		if err := publishRollingCAS(before, current, files, hashes); err == nil {
			t.Fatalf("unsafe rolling state accepted: %v", assets)
		}
	}
	current = before
	current.ID++
	if err := publishRollingCAS(before, current, files, hashes); err == nil {
		t.Fatal("replaced release accepted")
	}
}

func TestPublishRollingTagCAS(t *testing.T) {
	for _, tc := range []struct {
		name, observed, current, target string
		patch, fail                     bool
	}{
		{"already published", "old", "target", "target", false, false},
		{"unchanged", "old", "old", "target", true, false},
		{"external change", "old", "other", "target", false, true},
		{"bootstrap", "", "", "target", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			patch, err := publishRollingTagCAS(tc.observed, tc.current, tc.target)
			if patch != tc.patch || (err != nil) != tc.fail || (err != nil && !strings.Contains(err.Error(), "rolling tag changed since observation")) {
				t.Fatalf("patch=%v err=%v", patch, err)
			}
		})
	}
}
