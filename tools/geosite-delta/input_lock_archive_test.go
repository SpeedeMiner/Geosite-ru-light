package main

import (
	"archive/zip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReviewedArchive(t *testing.T) {
	root := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	tree := filepath.Join(root, "tree")
	must(os.MkdirAll(filepath.Join(tree, "data"), 0755))
	must(os.WriteFile(filepath.Join(tree, "LICENSE"), []byte("license"), 0644))
	must(os.WriteFile(filepath.Join(tree, "data", "example"), []byte("example.test"), 0644))
	digest, err := fingerprintDataTree(tree)
	must(err)
	rev := strings.Repeat("a", 40)
	raw, err := json.Marshal(map[string]any{"schema": 1, "sources": []any{map[string]any{"name": "fixture", "repository": "test/fixture", "revision": rev, "url": "https://raw.githubusercontent.com/test/fixture/" + rev + "/input.txt", "asset": nil, "output": "input.txt", "size": 3, "sha256": fingerprintSHA([]byte("abc"))}}, "domain_list_community": map[string]any{"repository": "v2fly/domain-list-community", "revision": rev, "archive_tree_sha256": digest}})
	must(err)
	for _, tc := range []struct{ name, message string }{
		{"valid", ""}, {"duplicate", "duplicate"}, {"traversal", "unexpected"}, {"symlink", "invalid"}, {"missing", "incomplete"}, {"wrong size", "payload size"}, {"wrong payload", "payload SHA-256"}, {"wrong lock", "differs"}, {"wrong tree", "fingerprint"}, {"oversize", "oversized"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			archive := filepath.Join(dir, "input.zip")
			stage := filepath.Join(dir, "stage")
			file, err := os.Create(archive)
			must(err)
			z := zip.NewWriter(file)
			entries := [][2]string{{"geosite-inputs.lock.json", string(raw)}, {"inputs/input.txt", "abc"}, {storeTreePrefix + "LICENSE", "license"}, {storeTreePrefix + "data/example", "example.test"}}
			switch tc.name {
			case "duplicate":
				entries = append(entries, entries[1])
			case "traversal":
				entries = append(entries, [2]string{"../escape", "bad"})
			case "missing":
				entries = entries[:3]
			case "wrong size":
				entries[1][1] = "ab"
			case "wrong payload":
				entries[1][1] = "xyz"
			case "wrong lock":
				entries[0][1] = strings.Repeat("x", len(raw))
			case "wrong tree":
				entries[3][1] = "other.test"
			case "oversize":
				entries[3][1] = strings.Repeat("x", reviewedTreeMaxBytes+1)
			}
			for _, entry := range entries {
				h := &zip.FileHeader{Name: entry[0], Method: zip.Deflate}
				h.SetMode(0644)
				if tc.name == "symlink" && entry[0] == "inputs/input.txt" {
					h.SetMode(os.ModeSymlink | 0777)
				}
				w, err := z.CreateHeader(h)
				must(err)
				_, err = w.Write([]byte(entry[1]))
				must(err)
			}
			must(z.Close())
			must(file.Close())
			err = verifyReviewedArchive(archive, stage, raw)
			if tc.message == "" {
				must(err)
				must(verifyReviewedSnapshot(stage, raw))
				output := filepath.Join(dir, "output")
				must(restoreReviewedArchive(archive, output, raw))
				must(verifyReviewedSnapshot(output, raw))
				if err := restoreReviewedArchive(archive, output, raw); err == nil || !strings.Contains(err.Error(), "already exists") {
					t.Fatalf("existing destination accepted: %v", err)
				}
				link := filepath.Join(dir, "dangling")
				must(os.Symlink(filepath.Join(dir, "absent"), link))
				if err := restoreReviewedArchive(archive, link, raw); err == nil || !strings.Contains(err.Error(), "already exists") {
					t.Fatalf("dangling destination accepted: %v", err)
				}
				store := filepath.Join(dir, "store")
				must(ingestReviewedArchive(archive, store, raw))
				must(ingestReviewedArchive(archive, store, raw))
				readback := filepath.Join(dir, "readback")
				must(restoreReviewedStore(store, readback, raw))
				must(verifyReviewedSnapshot(readback, raw))
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("expected %q, got %v", tc.message, err)
			}
			output := filepath.Join(dir, "output")
			if err := restoreReviewedArchive(archive, output, raw); err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("restore: expected %q, got %v", tc.message, err)
			}
			if _, err := os.Lstat(output); !os.IsNotExist(err) {
				t.Fatal("invalid archive published a snapshot")
			}
			if matches, err := filepath.Glob(filepath.Join(dir, ".geosite-restore-*")); err != nil || len(matches) != 0 {
				t.Fatalf("restore left staging data: %v, %v", matches, err)
			}
			store := filepath.Join(dir, "store")
			if err := ingestReviewedArchive(archive, store, raw); err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("ingest: expected %q, got %v", tc.message, err)
			}
			if _, err := os.Lstat(store); !os.IsNotExist(err) {
				t.Fatal("invalid archive touched the store")
			}
			if tc.name == "duplicate" || tc.name == "traversal" || tc.name == "missing" || tc.name == "symlink" || tc.name == "oversize" || tc.name == "wrong size" {
				if _, err := os.Stat(stage); !os.IsNotExist(err) {
					t.Fatal("invalid inventory was extracted")
				}
			}
		})
	}
}
