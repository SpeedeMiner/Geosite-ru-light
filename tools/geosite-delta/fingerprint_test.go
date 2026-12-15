package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestFingerprintCanonicalJSON(t *testing.T) {
	value := map[string]any{"z": "<>&\x7fё😀\n\u2028", "a": 1}
	got, err := fingerprintJSON(value)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"a":1,"z":"<>&\u007f\u0451\ud83d\ude00\n\u2028"}`
	if string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestFingerprintObservation(t *testing.T) {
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
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("git", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	for key, path := range map[string]string{"LOCAL_RU_INPUT_FILE": "local/ru.txt", "LOCAL_BLOCK_INPUT_FILE": "local/block.txt", "RU_APPROVED_MANIFEST": "data/approved.txt"} {
		t.Setenv(key, path)
		write(path, "domain:example.org\n")
	}
	t.Setenv("MIN_RU_RULES", "1")
	git("add", ".")
	git("-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "-qm", "fixture")
	write("domain-list-community/LICENSE", "license\n")
	write("domain-list-community/data/category-ru", "domain:example.org\n")
	git("-C", "domain-list-community", "init", "-q")
	git("-C", "domain-list-community", "add", ".")
	git("-C", "domain-list-community", "-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "-qm", "tree")
	write("source.dat", "source-v1")
	write("filter", "filter-v1")
	write("delta", "delta-v1")
	config := fingerprintConfig{Sources: []liveSource{{Name: "fixture", URL: "https://example.org/data", Output: "source.dat", Tier: 1}}, Python: "fixture"}
	observe := func(mode string) map[string]any {
		t.Helper()
		got, err := fingerprintObserve(config, "filter", "delta", mode)
		if err != nil {
			t.Fatal(err)
		}
		if got["authorization"] != false {
			t.Fatal("unexpected authorization")
		}
		return got
	}
	first := observe("locked")
	if observe("locked")["fingerprint"] != first["fingerprint"] {
		t.Fatal("unstable fingerprint")
	}
	for path, change := range map[string]string{"source.dat": "source-v2", "filter": "filter-v2", "domain-list-community/data/category-ru": "domain:other.org"} {
		old, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		write(path, change)
		if observe("locked")["fingerprint"] == first["fingerprint"] {
			t.Fatalf("unbound input %s", path)
		}
		write(path, string(old))
	}
	if observe("live")["fingerprint"] == first["fingerprint"] {
		t.Fatal("unbound mode")
	}
	inputs := first["inputs"].(map[string]any)
	config.ArchivedRevision = inputs["v2fly_revision"].(string)
	config.ArchivedDigest = inputs["v2fly_data_sha256"].(string)
	if config.ArchivedDigest != "d156813c8836928bbab27d5394259e086facd646a7459af0825e130822dc207a" {
		t.Fatal("tree digest differs from Python reference")
	}
	if err := os.RemoveAll("domain-list-community/.git"); err != nil {
		t.Fatal(err)
	}
	if observe("locked")["fingerprint"] != first["fingerprint"] {
		t.Fatal("archive and checkout differ")
	}
	write("domain-list-community/data/category-ru", "changed")
	if _, err := fingerprintObserve(config, "filter", "delta", "locked"); err == nil {
		t.Fatal("accepted corrupt archive")
	}
	write("local/ru.txt", "changed")
	if _, err := fingerprintObserve(config, "filter", "delta", "locked"); err == nil || !strings.Contains(err.Error(), "tracked build files changed") {
		t.Fatalf("dirty tree: %v", err)
	}
}

func TestFingerprintRejectsInvalidTreeAndFile(t *testing.T) {
	dir := t.TempDir()
	tree := filepath.Join(dir, "tree")
	if err := os.MkdirAll(filepath.Join(tree, "data"), 0755); err != nil {
		t.Fatal(err)
	}
	license := filepath.Join(tree, "LICENSE")
	if err := os.WriteFile(license, []byte("license"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := fingerprintDataTree(tree); err == nil {
		t.Fatal("accepted empty data directory")
	}
	file := filepath.Join(tree, "data", "test")
	if err := os.Symlink(license, file); err != nil {
		t.Fatal(err)
	}
	if _, err := fingerprintDataTree(tree); err == nil {
		t.Fatal("accepted symlink")
	}
	if _, err := fingerprintFile(file); err == nil {
		t.Fatal("accepted symlink input")
	}
	// File identities support empty files, as did Python.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, nil, 0644); err != nil {
		t.Fatal(err)
	}
	identity, err := fingerprintFile(file)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(identity)
	if err != nil || string(raw) != `{"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","size":0}` {
		t.Fatalf("empty identity %s: %v", raw, err)
	}
}
