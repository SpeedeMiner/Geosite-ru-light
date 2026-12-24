package lockcas

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The fixture uses the same manifest shape and exact tree digest as the public
// Release writer. No network, credentials or upstream fallback is involved.
func TestReviewedRelease(t *testing.T) {
	root := t.TempDir()
	tree := filepath.Join(root, "tree")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(tree, "data"), 0755))
	must(os.WriteFile(filepath.Join(tree, "LICENSE"), []byte("license"), 0644))
	must(os.WriteFile(filepath.Join(tree, "data", "example"), []byte("example.test"), 0644))
	digest, err := FingerprintDataTree(tree)
	must(err)
	rev := strings.Repeat("a", 40)
	payload := []byte("example.test")
	sha := fingerprintSHA(payload)
	lock := map[string]any{"schema": 1, "sources": []any{map[string]any{"name": "fixture", "repository": "test/fixture", "revision": rev, "url": "https://raw.githubusercontent.com/test/fixture/" + rev + "/input.txt", "asset": nil, "output": "input.txt", "size": len(payload), "sha256": sha}}, "domain_list_community": map[string]any{"repository": "v2fly/domain-list-community", "revision": rev, "archive_tree_sha256": digest}}
	raw, err := json.Marshal(lock)
	must(err)
	var pack bytes.Buffer
	zw := zip.NewWriter(&pack)
	for _, row := range [][2]string{{storeTreePrefix + "LICENSE", "license"}, {storeTreePrefix + "data/example", "example.test"}} {
		h := &zip.FileHeader{Name: row[0], Method: zip.Deflate}
		h.SetMode(0644)
		w, err := zw.CreateHeader(h)
		must(err)
		_, err = w.Write([]byte(row[1]))
		must(err)
	}
	must(zw.Close())
	treeSHA := fingerprintSHA(pack.Bytes())
	name := "lock-" + fingerprintSHA(raw) + ".json"
	for _, tc := range []struct{ name, reason, source, message string }{
		{"valid", "", "", ""}, {"missing manifest", "snapshot_missing", "", "manifest missing"}, {"manifest network", "", "", "transport failure"}, {"missing object", "http_404", "fixture", "referenced object unavailable"}, {"wrong payload", "checksum_mismatch", "fixture", "SHA-256 mismatch"}, {"wrong tree", "checksum_mismatch", "", "SHA-256 mismatch"}, {"wrong pin", "", "", "source identity mismatch"}, {"noncanonical", "", "", "invalid Release CAS manifest"}, {"existing destination", "", "", "destination already exists"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			out := filepath.Join(t.TempDir(), "restored")
			entry := map[string]any{"size": len(payload), "sha256": sha}
			if tc.name == "wrong pin" {
				entry["sha256"] = strings.Repeat("0", 64)
			}
			manifest := map[string]any{"schema": 1, "lock_sha256": fingerprintSHA(raw), "sources": map[string]any{"input.txt": entry}, "tree": map[string]any{"size": pack.Len(), "sha256": treeSHA}}
			m, err := json.MarshalIndent(manifest, "", "  ")
			must(err)
			m = append(m, '\n')
			assets := map[string][]byte{name: m, "sha256-" + sha: payload, "sha256-" + treeSHA: pack.Bytes()}
			switch tc.name {
			case "missing manifest":
				delete(assets, name)
			case "missing object":
				delete(assets, "sha256-"+sha)
			case "wrong payload":
				assets["sha256-"+sha] = bytes.Repeat([]byte("x"), len(payload))
			case "wrong tree":
				assets["sha256-"+treeSHA] = bytes.Repeat([]byte("x"), pack.Len())
			case "noncanonical":
				assets[name] = bytes.TrimSpace(m)
			case "existing destination":
				must(os.Mkdir(out, 0755))
			}
			calls := 0
			fetch := func(url, dest string, limit int64) error {
				calls++
				if !strings.HasPrefix(url, releaseCASURL) {
					t.Fatalf("unexpected URL: %s", url)
				}
				asset := strings.TrimPrefix(url, releaseCASURL)
				if tc.name == "manifest network" {
					return liveTransferError{22, 503}
				}
				content, ok := assets[asset]
				if !ok {
					return liveTransferError{22, 404}
				}
				if int64(len(content)) > limit {
					t.Fatalf("unexpected limit %d for %s", limit, asset)
				}
				return os.WriteFile(dest, content, 0644)
			}
			err = restoreReviewedRelease(out, raw, fetch)
			if tc.message == "" {
				must(err)
				must(VerifyReviewedSnapshot(out, raw))
				if calls != 3 {
					t.Fatalf("fetches: %d", calls)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("got %v, want %s", err, tc.message)
			}
			if tc.reason == "snapshot_missing" {
				var missing storeMissing
				if !errors.As(err, &missing) {
					t.Fatalf("not a miss: %v", err)
				}
			} else {
				var missing storeMissing
				if errors.As(err, &missing) {
					t.Fatalf("corruption treated as miss: %v", err)
				}
				if tc.reason != "" {
					var failure *snapshotFailure
					if !errors.As(err, &failure) || failure.Reason != tc.reason || failure.Source != tc.source {
						t.Fatalf("wrong diagnostic: %#v", err)
					}
				}
			}
			if tc.name == "existing destination" {
				if calls != 0 {
					t.Fatal("fetched before checking destination")
				}
			} else if _, err := os.Lstat(out); !os.IsNotExist(err) {
				t.Fatal("failed restore installed output")
			}
		})
	}
}

func TestReleaseCASTreeEntries(t *testing.T) {
	for _, tc := range []struct {
		name, entry string
		mode        os.FileMode
		duplicate   bool
		size        int
	}{
		{"traversal", storeTreePrefix + "data/../bad", 0644, false, 1},
		{"unexpected", storeTreePrefix + "extra", 0644, false, 1},
		{"symlink", storeTreePrefix + "data/example", os.ModeSymlink | 0777, false, 1},
		{"duplicate", storeTreePrefix + "data/example", 0644, true, 1},
		{"expansion", storeTreePrefix + "data/example", 0644, false, reviewedTreeMaxBytes + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			pack := filepath.Join(root, "tree.zip")
			f, err := os.Create(pack)
			if err != nil {
				t.Fatal(err)
			}
			z := zip.NewWriter(f)
			count := 1
			if tc.duplicate {
				count++
			}
			for i := 0; i < count; i++ {
				h := &zip.FileHeader{Name: tc.entry, Method: zip.Deflate}
				h.SetMode(tc.mode)
				w, err := z.CreateHeader(h)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := w.Write(bytes.Repeat([]byte("x"), tc.size)); err != nil {
					t.Fatal(err)
				}
			}
			if err := z.Close(); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			if err := unpackReleaseCASTree(pack, filepath.Join(root, "stage")); err == nil {
				t.Fatal("accepted invalid tree pack")
			}
		})
	}
}

func TestReleaseCASHistoricalManifest(t *testing.T) {
	sha := strings.Repeat("a", 64)
	name := "lock-" + sha + ".json"
	entry := map[string]any{"size": 1, "sha256": sha}
	manifest := map[string]any{"schema": 1, "lock_sha256": sha, "sources": map[string]any{"input.txt": entry}, "tree": entry}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	if tree, err := parseReleaseCASManifest(raw, name, nil, nil); err != nil || tree.SHA != sha || tree.Size != 1 {
		t.Fatalf("valid historical manifest: %v, %v", tree, err)
	}
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{name + ".bak", raw},
		{"lock-" + strings.Repeat("b", 64) + ".json", raw},
		{name, bytes.TrimSpace(raw)},
		{name, bytes.Replace(raw, []byte(`"schema": 1`), []byte(`"schema": true`), 1)},
		{name, bytes.Replace(raw, []byte(`"schema": 1`), []byte(`"schema": 1, "schema": 1`), 1)},
		{name, bytes.Replace(raw, []byte(`"size": 1`), []byte(`"size": 1.0`), 1)},
		{name, bytes.Replace(raw, []byte(`"input.txt"`), []byte(`"../input.txt"`), 1)},
	} {
		if _, err := parseReleaseCASManifest(tc.raw, tc.name, nil, nil); err == nil {
			t.Errorf("accepted invalid historical manifest: %s %s", tc.name, tc.raw)
		}
	}
}
