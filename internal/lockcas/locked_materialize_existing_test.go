package lockcas

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMaterializeReviewedExistingArchive(t *testing.T) {
	t.Chdir(t.TempDir())
	write := func(path, value string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value), 0644); err != nil {
			t.Fatal(err)
		}
	}
	for _, tree := range []string{"domain-list-community", "snapshot/domain-list-community"} {
		write(filepath.Join(tree, "LICENSE"), "license")
		write(filepath.Join(tree, "data/example"), "example.test")
	}
	digest, err := FingerprintDataTree("domain-list-community")
	if err != nil {
		t.Fatal(err)
	}
	rev := strings.Repeat("a", 40)
	lock := map[string]any{"schema": 1, "domain_list_community": map[string]any{"repository": "v2fly/domain-list-community", "revision": rev, "archive_tree_sha256": digest}, "sources": []any{map[string]any{"name": "fixture", "output": "input.txt", "repository": "test/fixture", "revision": rev, "url": "https://raw.githubusercontent.com/test/fixture/" + rev + "/input.txt", "size": 3, "sha256": fingerprintSHA([]byte("abc")), "asset": nil}}}
	raw, err := json.MarshalIndent(lock, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	write("snapshot/geosite-inputs.lock.json", string(raw))
	write("snapshot/inputs/input.txt", "abc")
	if err := materializeReviewedExisting(raw, "snapshot"); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string][]byte{"input.txt": []byte("abc"), "geosite_RU_inputs.json": raw} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: %q %v", path, got, err)
		}
	}
	for _, tc := range []struct{ path, bad, good string }{
		{"snapshot/geosite-inputs.lock.json", string(raw) + "\n", string(raw)},
		{"snapshot/inputs/input.txt", "xyz", "abc"},
		{"snapshot/domain-list-community/LICENSE", "changed", "license"},
		{"domain-list-community/LICENSE", "changed", "license"},
	} {
		write(tc.path, tc.bad)
		write("input.txt", "unchanged")
		write("geosite_RU_inputs.json", "unchanged")
		if err := materializeReviewedExisting(raw, "snapshot"); err == nil {
			t.Fatalf("accepted %s", tc.path)
		}
		for _, path := range []string{"input.txt", "geosite_RU_inputs.json"} {
			got, err := os.ReadFile(path)
			if err != nil || string(got) != "unchanged" {
				t.Fatalf("rewrote %s", path)
			}
		}
		write(tc.path, tc.good)
	}
}
