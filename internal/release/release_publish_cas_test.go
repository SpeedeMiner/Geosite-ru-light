package release

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

func TestPublishVerifyRollingTag(t *testing.T) {
	readErr := errors.New("read failed")
	for _, tc := range []struct {
		name                  string
		stale                 int
		readErr               error
		wantReads, wantSleeps int
		wantError             string
	}{
		{"immediate", 0, nil, 1, 0, ""},
		{"eventual", 3, nil, 4, 3, ""},
		{"exhausted", 6, nil, 6, 5, `got "old", want "target"`},
		{"read error", 0, readErr, 1, 0, "read failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads, sleeps := 0, 0
			err := publishVerifyRollingTag(func() (string, error) {
				reads++
				if tc.readErr != nil {
					return "", tc.readErr
				}
				if reads <= tc.stale {
					return " old\n", nil
				}
				return " target\n", nil
			}, func(time.Duration) { sleeps++ }, "target")
			if reads != tc.wantReads || sleeps != tc.wantSleeps {
				t.Fatalf("reads=%d sleeps=%d", reads, sleeps)
			}
			if tc.wantError == "" && err != nil || tc.wantError != "" && (err == nil || !strings.Contains(err.Error(), tc.wantError)) {
				t.Fatalf("error: %v", err)
			}
			if tc.readErr != nil && !errors.Is(err, tc.readErr) {
				t.Fatalf("read error not preserved: %v", err)
			}
		})
	}
}

func TestPublishVerifyLatestRelease(t *testing.T) {
	readErr := errors.New("read failed")
	for _, tc := range []struct {
		name                  string
		stale                 int
		readErr               error
		wantReads, wantSleeps int
		wantError             string
	}{
		{"immediate", 0, nil, 1, 0, ""},
		{"eventual", 2, nil, 3, 2, ""},
		{"exhausted", 6, nil, 6, 5, "rolling release metadata or Latest badge differs from the verified bundle"},
		{"read error", 0, readErr, 1, 0, "read failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads, sleeps := 0, 0
			err := publishVerifyLatestRelease(func() (publishReleaseJSON, error) {
				reads++
				if tc.readErr != nil {
					return publishReleaseJSON{}, tc.readErr
				}
				rel := publishReleaseJSON{ID: 7, TagName: "rolling", Name: "title", Body: "body", Assets: []publishAssetEntry{{Name: "geosite_RU.dat", Digest: "sha256:candidate"}}}
				if reads <= tc.stale {
					rel.ID = 6
				}
				return rel, nil
			}, func(time.Duration) { sleeps++ }, 7, "rolling", "title", "body", "candidate")
			if reads != tc.wantReads || sleeps != tc.wantSleeps {
				t.Fatalf("reads=%d sleeps=%d", reads, sleeps)
			}
			if tc.wantError == "" && err != nil || tc.wantError != "" && (err == nil || !strings.Contains(err.Error(), tc.wantError)) {
				t.Fatalf("error: %v", err)
			}
			if tc.readErr != nil && !errors.Is(err, tc.readErr) {
				t.Fatalf("read error not preserved: %v", err)
			}
		})
	}
}
