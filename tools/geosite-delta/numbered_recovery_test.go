package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func numberedFixture(t *testing.T) (string, string, numberedRelease, map[string][]byte) {
	t.Helper()
	root := t.TempDir()
	source := filepath.Join(root, "source")
	if err := os.Mkdir(source, 0755); err != nil {
		t.Fatal(err)
	}
	contents := map[string][]byte{}
	for _, name := range numberedNames {
		contents[name] = []byte(name + "\n")
	}
	contents[numberedCheck] = []byte(fingerprintSHA(contents[numberedDAT]) + "  " + numberedDAT + "\n")
	row := numberedRelease{Commit: strings.Repeat("a", 40), Assets: map[string]numberedPin{}}
	for name, raw := range contents {
		if err := os.WriteFile(filepath.Join(source, name), raw, 0644); err != nil {
			t.Fatal(err)
		}
		row.Assets[name] = numberedPin{int64(len(raw)), fingerprintSHA(raw)}
	}
	return root, source, row, contents
}

func writeNumberedRegistry(t *testing.T, path string, releases map[string]numberedRelease) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"schema": 1, "repository": numberedRepo, "releases": releases})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0644); err != nil {
		t.Fatal(err)
	}
}

func TestNumberedStaging(t *testing.T) {
	root, source, row, contents := numberedFixture(t)
	registry := filepath.Join(root, "registry.json")
	writeNumberedRegistry(t, registry, map[string]numberedRelease{"v1.2": row})
	noNetwork := func(string, string, int64) error { t.Fatal("unexpected network"); return nil }
	dest := filepath.Join(root, "restored")
	got, err := stageNumberedRelease("v1.2", dest, source, registry, noNetwork)
	if err != nil || !reflect.DeepEqual(got, row) {
		t.Fatalf("offline stage: %v %v", got, err)
	}
	pins, err := numberedPins(dest)
	if err != nil || !reflect.DeepEqual(pins, row.Assets) {
		t.Fatalf("pins: %v %v", pins, err)
	}
	if _, err = stageNumberedRelease("v1.2", dest, source, registry, noNetwork); err == nil {
		t.Fatal("overwrite admitted")
	}
	dest = filepath.Join(root, "downloaded")
	calls := 0
	download := func(url, path string, max int64) error {
		name := filepath.Base(path)
		if url != "https://github.com/"+numberedRepo+"/releases/download/v1.2/"+name || max != int64(len(contents[name])) {
			t.Fatalf("unexpected download: %s %d", url, max)
		}
		calls++
		return os.WriteFile(path, contents[name], 0644)
	}
	if _, err = stageNumberedRelease("v1.2", dest, "", registry, download); err != nil || calls != 5 {
		t.Fatalf("download stage: %v, calls=%d", err, calls)
	}
	for _, tc := range []struct {
		name, tag, asset string
		change           func(string)
	}{
		{"rolling", "latest-optimized", "", nil}, {"unknown", "v0.1", "", nil},
		{"missing", "v1.2", numberedNames[4], func(p string) { os.Remove(p) }},
		{"tamper", "v1.2", numberedDAT, func(p string) { os.WriteFile(p, bytes.Repeat([]byte("x"), len(contents[numberedDAT])), 0644) }},
		{"symlink", "v1.2", numberedDAT, func(p string) { os.Remove(p); os.Symlink(filepath.Join(dest, numberedDAT), p) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.change != nil {
				p := filepath.Join(source, tc.asset)
				tc.change(p)
				defer func() { os.Remove(p); os.WriteFile(p, contents[tc.asset], 0644) }()
			}
			out := filepath.Join(root, tc.name)
			if _, err := stageNumberedRelease(tc.tag, out, source, registry, noNetwork); err == nil {
				t.Fatal("invalid stage admitted")
			}
			if _, err := os.Lstat(out); !os.IsNotExist(err) {
				t.Fatal("failed stage left output")
			}
		})
	}
	bad := []byte(strings.Repeat("0", 64) + "  " + numberedDAT + "\n")
	if err := os.WriteFile(filepath.Join(source, numberedCheck), bad, 0644); err != nil {
		t.Fatal(err)
	}
	row.Assets[numberedCheck] = numberedPin{int64(len(bad)), fingerprintSHA(bad)}
	writeNumberedRegistry(t, registry, map[string]numberedRelease{"v1.2": row})
	if _, err := stageNumberedRelease("v1.2", filepath.Join(root, "bad-check"), source, registry, noNetwork); err == nil || !strings.Contains(err.Error(), "inconsistent") {
		t.Fatalf("bad checksum: %v", err)
	}
}

func TestNumberedRegistry(t *testing.T) {
	root, _, row, contents := numberedFixture(t)
	base, current := filepath.Join(root, "old.json"), filepath.Join(root, "new.json")
	old := map[string]numberedRelease{"v1.1": row}
	writeNumberedRegistry(t, base, old)
	writeNumberedRegistry(t, current, old)
	remoteCalls, downloads := 0, 0
	remote := func(string) (string, error) { remoteCalls++; return row.Commit, nil }
	download := func(_, path string, max int64) error {
		downloads++
		raw := contents[filepath.Base(path)]
		if int64(len(raw)) != max {
			t.Fatal("wrong max")
		}
		return os.WriteFile(path, raw, 0644)
	}
	var out bytes.Buffer
	if err := verifyNumberedRegistry(base, current, remote, download, &out); err != nil || remoteCalls != 0 || downloads != 0 {
		t.Fatalf("unchanged registry: %v", err)
	}
	writeNumberedRegistry(t, current, map[string]numberedRelease{"v1.1": row, "v1.2": row})
	if err := verifyNumberedRegistry(base, current, remote, download, &out); err != nil || remoteCalls != 2 || downloads != 5 {
		t.Fatalf("append: %v (%d/%d)", err, remoteCalls, downloads)
	}
	if err := verifyNumberedRegistry(base, current, func(string) (string, error) { return strings.Repeat("b", 40), nil }, download, &out); err == nil || downloads != 5 {
		t.Fatal("mismatch admitted or download attempted")
	}
	calls := 0
	if err := verifyNumberedRegistry(base, current, func(string) (string, error) {
		calls++
		if calls == 1 {
			return row.Commit, nil
		}
		return strings.Repeat("b", 40), nil
	}, download, &out); err == nil || !strings.Contains(err.Error(), "moved") {
		t.Fatalf("tag drift: %v", err)
	}
	writeNumberedRegistry(t, current, map[string]numberedRelease{})
	if _, err := numberedAddedTags(base, current); err == nil {
		t.Fatal("removed historical tag")
	}
	changed := row
	changed.Commit = strings.Repeat("c", 40)
	writeNumberedRegistry(t, current, map[string]numberedRelease{"v1.1": changed})
	if _, err := numberedAddedTags(base, current); err == nil {
		t.Fatal("modified historical tag")
	}
	many := map[string]numberedRelease{"v1.1": row}
	for i := 2; i <= 6; i++ {
		many[fmt.Sprintf("v1.%d", i)] = row
	}
	writeNumberedRegistry(t, current, many)
	if _, err := numberedAddedTags(base, current); err == nil {
		t.Fatal("too many tags")
	}
	ref := "refs/tags/v1.2"
	a, b := row.Commit, strings.Repeat("b", 40)
	for _, tc := range []struct{ raw, want string }{{a + "\t" + ref + "\n", a}, {a + "\t" + ref + "\n" + b + "\t" + ref + "^{}\n", b}, {"", ""}, {a + "\t" + ref + "\n" + b + "\t" + ref + "\n", ""}, {b + "\t" + ref + "^{}\n", ""}} {
		got, err := numberedRemoteCommit("v1.2", func(...string) ([]byte, error) { return []byte(tc.raw), nil })
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Fatalf("remote %q: %s %v", tc.raw, got, err)
		}
	}
}
