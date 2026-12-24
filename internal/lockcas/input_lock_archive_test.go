package lockcas

import (
	"archive/zip"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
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
	digest, err := FingerprintDataTree(tree)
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
				must(VerifyReviewedSnapshot(stage, raw))
				output := filepath.Join(dir, "output")
				must(RestoreReviewedArchive(archive, output, raw))
				must(VerifyReviewedSnapshot(output, raw))
				if err := RestoreReviewedArchive(archive, output, raw); err == nil || !strings.Contains(err.Error(), "already exists") {
					t.Fatalf("existing destination accepted: %v", err)
				}
				link := filepath.Join(dir, "dangling")
				must(os.Symlink(filepath.Join(dir, "absent"), link))
				if err := RestoreReviewedArchive(archive, link, raw); err == nil || !strings.Contains(err.Error(), "already exists") {
					t.Fatalf("dangling destination accepted: %v", err)
				}
				store := filepath.Join(dir, "store")
				must(IngestReviewedArchive(archive, store, raw))
				must(IngestReviewedArchive(archive, store, raw))
				readback := filepath.Join(dir, "readback")
				must(RestoreReviewedStore(store, readback, raw))
				must(VerifyReviewedSnapshot(readback, raw))
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("expected %q, got %v", tc.message, err)
			}
			output := filepath.Join(dir, "output")
			if err := RestoreReviewedArchive(archive, output, raw); err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("restore: expected %q, got %v", tc.message, err)
			}
			if _, err := os.Lstat(output); !os.IsNotExist(err) {
				t.Fatal("invalid archive published a snapshot")
			}
			if matches, err := filepath.Glob(filepath.Join(dir, ".geosite-restore-*")); err != nil || len(matches) != 0 {
				t.Fatalf("restore left staging data: %v, %v", matches, err)
			}
			store := filepath.Join(dir, "store")
			if err := IngestReviewedArchive(archive, store, raw); err == nil || !strings.Contains(err.Error(), tc.message) {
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

func TestArchivePackPlans(t *testing.T) {
	root := t.TempDir()
	tree := filepath.Join(root, "domain-list-community")
	inputs := filepath.Join(root, "inputs")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(tree, "data"), 0755))
	must(os.Mkdir(inputs, 0755))
	must(os.WriteFile(filepath.Join(tree, "LICENSE"), []byte("license"), 0644))
	data := filepath.Join(tree, "data", "example")
	must(os.WriteFile(data, []byte("example.test"), 0644))
	payload := filepath.Join(inputs, "input.txt")
	must(os.WriteFile(payload, []byte("abc"), 0644))
	rev := strings.Repeat("a", 40)
	lockPath := filepath.Join(root, "geosite-inputs.lock.json")
	makeLock := func(extra bool) []byte {
		t.Helper()
		digest, err := FingerprintDataTree(tree)
		must(err)
		lock := map[string]any{"schema": 1, "sources": []any{map[string]any{"name": "fixture", "repository": "test/fixture", "revision": rev, "url": "https://raw.githubusercontent.com/test/fixture/" + rev + "/input.txt", "asset": nil, "output": "input.txt", "size": 3, "sha256": fingerprintSHA([]byte("abc"))}}, "domain_list_community": map[string]any{"repository": "v2fly/domain-list-community", "revision": rev, "archive_tree_sha256": digest}}
		if extra {
			lock["extra"] = true
		}
		raw, err := json.Marshal(lock)
		must(err)
		must(os.WriteFile(lockPath, raw, 0644))
		return raw
	}
	raw := makeLock(false)
	want := map[string]string{storeTreePrefix + "LICENSE": filepath.Join(tree, "LICENSE"), storeTreePrefix + "data/example": data}
	got, err := releaseArchivePaths(root, raw)
	must(err)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("release plan: %v", got)
	}
	want["inputs/input.txt"] = payload
	want["geosite-inputs.lock.json"] = lockPath
	got, err = privateArchivePaths(inputs, tree, lockPath, raw)
	must(err)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("private plan: %v", got)
	}
	must(os.WriteFile(payload, []byte("abcd"), 0644))
	if _, err := privateArchivePaths(inputs, tree, lockPath, raw); err == nil || !strings.Contains(err.Error(), "input size mismatch") {
		t.Fatalf("wrong size: %v", err)
	}
	if _, err := releaseArchivePaths(root, raw); err == nil {
		t.Fatal("invalid snapshot accepted")
	}
	must(os.WriteFile(payload, []byte("abc"), 0644))
	must(os.WriteFile(data, []byte("different"), 0644))
	if _, err := privateArchivePaths(inputs, tree, lockPath, raw); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("wrong tree: %v", err)
	}
	if _, err := releaseArchivePaths(root, raw); err == nil {
		t.Fatal("invalid tree accepted")
	}
	raw = makeLock(true)
	if _, err := releaseArchivePaths(root, raw); err == nil || !strings.Contains(err.Error(), "unexpected lock fields") {
		t.Fatalf("extra fields: %v", err)
	}
	// A synthetic signature exercises screening, including across a read boundary.
	must(os.WriteFile(data, []byte(strings.Repeat(" ", 1024*1024-5)+"-----BEGIN PRIVATE KEY-----"), 0644))
	raw = makeLock(false)
	if _, err := releaseArchivePaths(root, raw); err == nil || !strings.Contains(err.Error(), "credential signature found") {
		t.Fatalf("credential screening: %v", err)
	}
}
