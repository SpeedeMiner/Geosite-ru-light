package journal

import (
	"bytes"
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The local test uses an in-memory Git object/command boundary. Existing CI
// exercises real isolated repositories, atomic ref transport and recovery.
type journalObjectFixture struct {
	t            *testing.T
	files        map[string][]byte
	parents      []string
	modeOverride map[string]string
	index        map[string][]byte
	blobs        map[string][]byte
	fail         string
	commands     []string
}

func (f *journalObjectFixture) run(env []string, input []byte, limit int, args ...string) ([]byte, error) {
	f.t.Helper()
	f.commands = append(f.commands, args[0])
	if args[0] == f.fail {
		return nil, fmt.Errorf("injected failure")
	}
	var out []byte
	switch args[0] {
	case "cat-file":
		_, name, _ := strings.Cut(args[2], ":")
		b, ok := f.files[name]
		if !ok {
			return nil, fmt.Errorf("missing blob")
		}
		if args[1] == "-s" {
			out = []byte(fmt.Sprintf("%d\n", len(b)))
		} else {
			out = b
		}
	case "rev-list":
		out = []byte(args[len(args)-1] + " " + strings.Join(f.parents, " ") + "\n")
	case "ls-tree":
		for _, n := range slices.Sorted(maps.Keys(f.files)) {
			mode := "100644"
			if m := f.modeOverride[n]; m != "" {
				mode = m
			}
			out = append(out, []byte(mode+" blob "+strings.Repeat("a", 40)+"\t"+n+"\x00")...)
		}
	case "read-tree", "hash-object", "update-index", "write-tree", "commit-tree":
		if len(env) != 5 || !strings.HasPrefix(env[0], "GIT_INDEX_FILE=") || env[2] != "GIT_AUTHOR_EMAIL=41898282+github-actions[bot]@users.noreply.github.com" {
			f.t.Fatalf("unsafe local Git env: %v", env)
		}
		switch args[0] {
		case "read-tree":
			f.index = map[string][]byte{}
			f.blobs = map[string][]byte{}
		case "hash-object":
			if !slices.Equal(args, []string{"hash-object", "-w", "--stdin", "--no-filters"}) {
				f.t.Fatal(args)
			}
			h := fmt.Sprintf("%x", sha1.Sum(append([]byte(fmt.Sprintf("blob %d\x00", len(input))), input...)))
			f.blobs[h] = bytes.Clone(input)
			out = []byte(h + "\n")
		case "update-index":
			parts := strings.SplitN(args[3], ",", 3)
			if len(parts) != 3 || parts[0] != "100644" || f.blobs[parts[1]] == nil {
				f.t.Fatal(args)
			}
			f.index[parts[2]] = f.blobs[parts[1]]
		case "write-tree":
			out = []byte(strings.Repeat("b", 40) + "\n")
		case "commit-tree":
			f.files = maps.Clone(f.index)
			f.parents = nil
			for i := 2; i < len(args)-2; i += 2 {
				if args[i] != "-p" {
					f.t.Fatal(args)
				}
				f.parents = append(f.parents, args[i+1])
			}
			out = []byte(strings.Repeat("c", 40) + "\n")
		}
	default:
		f.t.Fatalf("unexpected/remote Git command: %v", args)
	}
	if len(out) > limit {
		return nil, fmt.Errorf("output limit")
	}
	return out, nil
}
func journalObjectsBundle(t *testing.T) (string, map[string]any, map[string][]byte, string) {
	t.Helper()
	dir := t.TempDir()
	r, _, _ := journalReleaseFixture()
	assets := map[string][]byte{}
	for n := range deliveryInventory() {
		assets[n] = []byte("fixture:" + n)
	}
	dat := fingerprintSHA(assets["geosite_RU.dat"])
	assets["geosite_RU.dat.sha256sum"] = []byte(dat + "  geosite_RU.dat\n")
	var seal strings.Builder
	for _, n := range slices.Sorted(maps.Keys(assets)) {
		fmt.Fprintf(&seal, "%s  %s\n", fingerprintSHA(assets[n]), n)
	}
	assets[releaseSealName] = []byte(seal.String())
	r["dat_sha256"] = dat
	r["bundle_sha256"] = fingerprintSHA(assets[releaseSealName])
	r["target_state"] = strings.Repeat("4", 40)
	for n, b := range assets {
		if e := os.WriteFile(filepath.Join(dir, n), b, 0644); e != nil {
			t.Fatal(e)
		}
	}
	raw, e := stateCodecCanonical(r)
	if e != nil {
		t.Fatal(e)
	}
	return dir, r, assets, fingerprintSHA(raw)
}
func TestJournalObjectsRoundTrip(t *testing.T) {
	dir, r, assets, tx := journalObjectsBundle(t)
	f := &journalObjectFixture{t: t}
	q := map[string]any{"directory": dir, "record": r, "tx": tx}
	v, e := journalObjectRequest("object-prepare", q, f.run)
	if e != nil {
		t.Fatal(e)
	}
	commit := v.(string)
	q["commit"] = commit
	if len(f.files) != 45 || !slices.Equal(f.parents, []string{r["target_main"].(string), r["target_state"].(string)}) {
		t.Fatal("journal inventory/parents")
	}
	for n, b := range assets {
		if !bytes.Equal(f.files["bundle/"+n], b) {
			t.Fatal(n)
		}
	}
	raw, _ := stateCodecCanonical(r)
	if !bytes.Equal(f.files["transaction.json"], raw) {
		t.Fatal("descriptor bytes")
	}
	dest := filepath.Join(t.TempDir(), "bundle")
	q["destination"] = dest
	if _, e = journalObjectRequest("object-read", q, f.run); e != nil {
		t.Fatal(e)
	}
	restored, e := journalDirectoryBundle(dest, r)
	if e != nil || !reflect.DeepEqual(restored, assets) {
		t.Fatal("restore", e)
	}
	if _, e = journalObjectRequest("object-read", q, f.run); e == nil || !strings.Contains(e.Error(), "destination already exists") {
		t.Fatal(e)
	}
	for _, fault := range []string{"changed", "extra", "missing", "symlink", "parent", "descriptor", "size"} {
		t.Run(fault, func(t *testing.T) {
			bad := *f
			bad.files = maps.Clone(f.files)
			bad.modeOverride = map[string]string{}
			n := "bundle/geosite_RU.dat"
			switch fault {
			case "changed":
				bad.files[n] = []byte("bad")
			case "extra":
				bad.files["unexpected"] = []byte("x")
			case "missing":
				delete(bad.files, n)
			case "symlink":
				bad.modeOverride[n] = "120000"
			case "parent":
				bad.parents = []string{r["target_main"].(string)}
			case "descriptor":
				bad.files["transaction.json"] = append(bytes.Clone(raw), ' ')
			case "size":
				bad.files[n] = make([]byte, JournalMaxFile+1)
			}
			dest := filepath.Join(t.TempDir(), "bundle")
			q["destination"] = dest
			if _, e := journalObjectRequest("object-read", q, bad.run); e == nil {
				t.Fatal("accepted corrupt journal")
			}
			if _, e := os.Lstat(dest); !os.IsNotExist(e) {
				t.Fatal("partial destination", e)
			}
		})
	}
	for _, fault := range []string{"read-tree", "hash-object", "update-index", "write-tree", "commit-tree"} {
		bad := &journalObjectFixture{t: t, fail: fault}
		if _, e := journalObjectRequest("object-prepare", q, bad.run); e == nil {
			t.Fatal("accepted Git failure", fault)
		}
		if bad.commands[len(bad.commands)-1] != fault {
			t.Fatal("continued after failure")
		}
	}
}
func TestJournalObjectsLocalBundleAndRawTree(t *testing.T) {
	dir, r, assets, _ := journalObjectsBundle(t)
	q := map[string]any{"directory": dir, "record": r}
	never := func([]string, []byte, int, ...string) ([]byte, error) { t.Fatal("unexpected Git"); return nil, nil }
	if _, e := journalObjectRequest("bundle-verify", q, never); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "geosite_RU.dat")
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(filepath.Join(dir, releaseSealName), path); e != nil {
		t.Fatal(e)
	}
	if _, e := journalObjectRequest("bundle-verify", q, never); e == nil {
		t.Fatal("symlink accepted")
	}
	f := &journalObjectFixture{t: t, files: map[string][]byte{}}
	entries := map[string]any{}
	for n, b := range assets {
		if n == releaseSealName {
			continue
		}
		entries[n] = fingerprintSHA(b)
		if deliveryInventory()[n] {
			f.files[n] = b
		}
	}
	// Historical rulesets may still occur in the baseline raw tree.
	f.files["geosite_OLD.srs"] = []byte("old")
	entries["geosite_OLD.srs"] = fingerprintSHA(f.files["geosite_OLD.srs"])
	q = map[string]any{"commit": strings.Repeat("d", 40), "entries": entries}
	if _, e := journalObjectRequest("raw-tree", q, f.run); e != nil {
		t.Fatal(e)
	}
	f.files["geosite_OLD.srs"] = []byte("changed")
	if _, e := journalObjectRequest("raw-tree", q, f.run); e == nil {
		t.Fatal("wrong raw bytes accepted")
	}
}
func TestJournalObjectsCompletion(t *testing.T) {
	_, r, _, tx := journalObjectsBundle(t)
	commit := strings.Repeat("a", 40)
	proof := map[string]any{"schema_version": json.Number("1"), "phase": "VERIFIED", "transaction_id": tx, "journal_commit": commit, "target_main": r["target_main"], "target_state": r["target_state"], "bundle_sha256": r["bundle_sha256"], "dat_sha256": r["dat_sha256"], "run_id": r["run_id"], "run_attempt": r["run_attempt"], "downloads": map[string]any{"release": json.Number("43"), "cdn": json.Number("38")}, "tag_commit": r["target_main"], "release_id": json.Number("42"), "release_commit": strings.Repeat("d", 40)}
	q := map[string]any{"record": r, "tx": tx, "commit": commit, "proof": proof}
	f := &journalObjectFixture{t: t}
	for _, recovery := range []bool{false, true} {
		if recovery {
			proof["recovery_run_id"] = "43"
			proof["recovery_run_attempt"] = "1"
		}
		v, e := journalObjectRequest("completion-write", q, f.run)
		if e != nil {
			t.Fatal(e)
		}
		q["done"] = v
		v, e = journalObjectRequest("completion-read", q, f.run)
		if e != nil || !reflect.DeepEqual(v, proof) {
			t.Fatal(v, e)
		}
	}
	for _, mutation := range []struct {
		k string
		v any
	}{{"downloads", map[string]any{"release": json.Number("43"), "cdn": json.Number("37")}}, {"release_id", json.Number("43")}, {"schema_version", true}, {"recovery_run_id", "0"}, {"tag_commit", strings.Repeat("f", 40)}, {"extra", nil}} {
		bad := maps.Clone(proof)
		bad[mutation.k] = mutation.v
		q["proof"] = bad
		before := len(f.commands)
		if _, e := journalObjectRequest("completion-write", q, f.run); e == nil || len(f.commands) != before {
			t.Fatal("invalid completion wrote objects", mutation.k)
		}
		f.files["delivery.json"], _ = stateCodecCanonical(bad)
		if _, e := journalObjectRequest("completion-read", q, f.run); e == nil {
			t.Fatal("invalid completion accepted", mutation.k)
		}
	}
}

func TestJournalObjectsGitCommandBoundary(t *testing.T) {
	// This executable is a transport fixture, never a repository Git operation.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "git"), []byte("#!/bin/sh\ncase \"$1\" in\n echo) cat;;\n fail) exit 7;;\n *) exit 9;;\nesac\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	input := []byte("fixture\x00\xff\n")
	got, err := JournalGitCommand(nil, input, len(input), "echo")
	if err != nil || !bytes.Equal(got, input) {
		t.Fatal(got, err)
	}
	if _, err := JournalGitCommand(nil, input, len(input)-1, "echo"); err == nil {
		t.Fatal("unbounded Git output")
	}
	if _, err := JournalGitCommand(nil, nil, 64, "fail"); err == nil {
		t.Fatal("ignored Git failure")
	}
}
