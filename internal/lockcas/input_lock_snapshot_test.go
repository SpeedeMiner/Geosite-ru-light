package lockcas

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReviewedSnapshot(t *testing.T) {
	for _, tc := range []struct{ name, source, reason, message string }{
		{"valid", "", "", ""},
		{"wrong lock", "", "", "different input lock"},
		{"missing payload", "fixture", "archive_invalid", "missing snapshot payload"},
		{"payload symlink", "fixture", "archive_invalid", "missing snapshot payload"},
		{"inputs symlink", "fixture", "archive_invalid", "missing snapshot payload"},
		{"wrong size", "fixture", "checksum_mismatch", "snapshot size mismatch"},
		{"wrong digest", "fixture", "checksum_mismatch", "snapshot SHA-256 mismatch"},
		{"wrong tree", "", "checksum_mismatch", "fingerprint mismatch"},
		{"tree symlink", "", "archive_invalid", "invalid v2fly archive tree"},
		{"missing snapshot", "", "", "invalid snapshot directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			snapshot := filepath.Join(root, "snapshot")
			tree := filepath.Join(snapshot, "domain-list-community")
			inputs := filepath.Join(snapshot, "inputs")
			payload := filepath.Join(inputs, "input.txt")
			write := func(path, value string) {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(value), 0644); err != nil {
					t.Fatal(err)
				}
			}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			write(payload, "abc")
			write(filepath.Join(tree, "LICENSE"), "license")
			write(filepath.Join(tree, "data", "example"), "example.test")
			write(filepath.Join(tree, "ignored.txt"), "not part of reviewed tree")
			digest, err := FingerprintDataTree(tree)
			must(err)
			rev := strings.Repeat("a", 40)
			lock := map[string]any{"schema": 1, "domain_list_community": map[string]any{"repository": "v2fly/domain-list-community", "revision": rev, "archive_tree_sha256": digest}, "sources": []any{map[string]any{"name": "fixture", "output": "input.txt", "repository": "test/fixture", "revision": rev, "url": "https://raw.githubusercontent.com/test/fixture/" + rev + "/input.txt", "size": 3, "sha256": fingerprintSHA([]byte("abc")), "asset": nil, "Output": "../ignored.txt"}}}
			raw, err := json.Marshal(lock)
			must(err)
			stored := filepath.Join(snapshot, "geosite-inputs.lock.json")
			write(stored, string(raw))
			switch tc.name {
			case "wrong lock":
				write(stored, string(raw)+"\n")
			case "missing payload":
				must(os.Remove(payload))
			case "payload symlink":
				must(os.Rename(payload, filepath.Join(root, "payload")))
				must(os.Symlink(filepath.Join(root, "payload"), payload))
			case "inputs symlink":
				must(os.Rename(inputs, filepath.Join(root, "inputs")))
				must(os.Symlink(filepath.Join(root, "inputs"), inputs))
			case "wrong size":
				write(payload, "a")
			case "wrong digest":
				write(payload, "xyz")
			case "wrong tree":
				write(filepath.Join(tree, "LICENSE"), "changed")
			case "tree symlink":
				must(os.Rename(tree, filepath.Join(root, "tree")))
				must(os.Symlink(filepath.Join(root, "tree"), tree))
			case "missing snapshot":
				must(os.RemoveAll(snapshot))
			}
			err = VerifyReviewedSnapshot(snapshot, raw)
			staged := filepath.Join(root, "staged")
			stageErr := stageReviewedSnapshot(snapshot, staged, raw)
			if (err == nil) != (stageErr == nil) || (err != nil && err.Error() != stageErr.Error()) {
				t.Fatalf("verification/staging mismatch: %v / %v", err, stageErr)
			}
			if tc.message == "" {
				if err != nil {
					t.Fatal(err)
				}
				stagedDigest, err := FingerprintDataTree(staged)
				must(err)
				if stagedDigest != digest {
					t.Fatal("staged tree digest differs")
				}
				if _, err := os.Lstat(filepath.Join(staged, "ignored.txt")); !os.IsNotExist(err) {
					t.Fatal("unreviewed root file copied")
				}
				if err := stageReviewedSnapshot(snapshot, staged, raw); err == nil {
					t.Fatal("overwrote existing stage")
				}
				return
			}
			if _, statErr := os.Lstat(staged); !os.IsNotExist(statErr) {
				t.Fatalf("invalid snapshot left a stage: %v", statErr)
			}
			if err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("wanted %q, got %v", tc.message, err)
			}
			failure, ok := err.(*snapshotFailure)
			if tc.reason == "" {
				if ok {
					t.Fatalf("unexpected source-specific failure: %+v", failure)
				}
				return
			}
			if !ok || failure.Source != tc.source || failure.Reason != tc.reason {
				t.Fatalf("unexpected diagnostic: %+v", failure)
			}
		})
	}
}
