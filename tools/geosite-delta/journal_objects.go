package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const journalMaxFile = 16 * 1024 * 1024
const journalMaxBundle = 64 * 1024 * 1024

// Bounded Git command boundary shared by local journal object handling and
// the fixed-shape remote transport. Authority and delivery stay independent.
type journalGit func(env []string, input []byte, limit int, args ...string) ([]byte, error)

func journalGitCommand(env []string, input []byte, limit int, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", args...)
	if env != nil {
		cmd.Env = append(os.Environ(), env...)
	}
	cmd.Stdin = bytes.NewReader(input)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(stdout, int64(limit)+1))
	if err != nil || len(raw) > limit {
		cancel()
		_ = cmd.Wait()
		return nil, fmt.Errorf("journal git output exceeds limit or cannot be read")
	}
	if err = cmd.Wait(); err != nil {
		return nil, fmt.Errorf("git %s failed: %w", args[0], err)
	}
	return raw, nil
}

func journalLocalFile(path string) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() {
		return nil, fmt.Errorf("invalid bundle file")
	}
	if before.Size() <= 0 || before.Size() > journalMaxFile {
		return nil, fmt.Errorf("invalid bundle file size")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, fmt.Errorf("bundle file changed")
	}
	raw, err := io.ReadAll(io.LimitReader(f, journalMaxFile+1))
	if err != nil {
		return nil, err
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) || int64(len(raw)) != before.Size() || after.Size() != before.Size() {
		return nil, fmt.Errorf("bundle file changed")
	}
	return raw, nil
}

func journalBlob(git journalGit, commit, name string) ([]byte, error) {
	if !officialOID.MatchString(commit) {
		return nil, fmt.Errorf("invalid transaction identity")
	}
	spec := commit + ":" + name
	sizeText, err := git(nil, nil, 64, "cat-file", "-s", spec)
	if err != nil {
		return nil, err
	}
	size, err := strconv.Atoi(strings.TrimSpace(string(sizeText)))
	if err != nil || size <= 0 || size > journalMaxFile {
		return nil, fmt.Errorf("journal blob exceeds size limit")
	}
	raw, err := git(nil, nil, size, "cat-file", "blob", spec)
	if err != nil {
		return nil, err
	}
	if len(raw) != size {
		return nil, fmt.Errorf("journal blob size mismatch")
	}
	return raw, nil
}

// NUL-delimited tree output avoids path quoting ambiguities. Every expected
// path is a fixed inventory member, and only ordinary 100644 blobs are legal.
var journalTreeMeta = regexp.MustCompile(`^100644 blob [0-9a-f]{40}$`)

func journalTree(git journalGit, commit string, expected map[string]bool, label string) error {
	if !officialOID.MatchString(commit) {
		return fmt.Errorf("invalid transaction identity")
	}
	raw, err := git(nil, nil, 64*1024, "ls-tree", "-r", "-z", commit)
	if err != nil {
		return err
	}
	if len(raw) > 0 && raw[len(raw)-1] != 0 {
		return fmt.Errorf("unexpected %s tree", label)
	}
	seen := map[string]bool{}
	if len(raw) > 0 {
		for _, row := range strings.Split(string(raw[:len(raw)-1]), "\x00") {
			meta, name, ok := strings.Cut(row, "\t")
			if !ok || !journalTreeMeta.MatchString(meta) || !expected[name] || seen[name] {
				return fmt.Errorf("unexpected %s tree", label)
			}
			seen[name] = true
		}
	}
	if len(seen) != len(expected) {
		return fmt.Errorf("incomplete %s tree", label)
	}
	return nil
}

func journalBundle(record map[string]any, read func(string) ([]byte, error), check func([]deliveryEntry) error) (map[string][]byte, error) {
	seal, err := read(releaseSealName)
	if err != nil {
		return nil, err
	}
	entries, err := deliveryManifestBytes(seal, journalString(record["bundle_sha256"]))
	if err != nil {
		return nil, err
	}
	if err = check(entries); err != nil {
		return nil, err
	}
	assets := map[string][]byte{releaseSealName: seal}
	total := len(seal)
	for _, entry := range entries {
		raw, err := read(entry.Name)
		if err != nil {
			return nil, err
		}
		total += len(raw)
		if total > journalMaxBundle || fingerprintSHA(raw) != entry.SHA {
			return nil, fmt.Errorf("bundle file hash or size mismatch")
		}
		assets[entry.Name] = raw
	}
	dat := journalString(record["dat_sha256"])
	if fingerprintSHA(assets["geosite_RU.dat"]) != dat {
		return nil, fmt.Errorf("DAT hash mismatch")
	}
	if string(assets["geosite_RU.dat.sha256sum"]) != dat+"  geosite_RU.dat\n" {
		return nil, fmt.Errorf("DAT checksum mismatch")
	}
	return assets, nil
}
func journalDirectoryBundle(directory string, record map[string]any) (map[string][]byte, error) {
	return journalBundle(record, func(name string) ([]byte, error) { return journalLocalFile(filepath.Join(directory, name)) }, func(entries []deliveryEntry) error {
		files, err := os.ReadDir(directory)
		if err != nil {
			return err
		}
		expected := map[string]bool{releaseSealName: true}
		for _, entry := range entries {
			expected[entry.Name] = true
		}
		if len(files) != len(expected) {
			return fmt.Errorf("unexpected bundle file set")
		}
		for _, file := range files {
			if !expected[file.Name()] {
				return fmt.Errorf("unexpected bundle file set")
			}
		}
		return nil
	})
}
func journalIdentity(record map[string]any, tx string) ([]byte, error) {
	if err := journalDescriptor(record); err != nil {
		return nil, err
	}
	raw, err := stateCodecCanonical(record)
	if err != nil {
		return nil, err
	}
	if fingerprintSHA(raw) != tx {
		return nil, fmt.Errorf("journal descriptor identity mismatch")
	}
	return raw, nil
}
func journalReadObjects(git journalGit, record map[string]any, commit, tx string) (map[string][]byte, error) {
	canonical, err := journalIdentity(record, tx)
	if err != nil {
		return nil, err
	}
	raw, err := journalBlob(git, commit, "transaction.json")
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(raw, canonical) {
		return nil, fmt.Errorf("journal descriptor identity mismatch")
	}
	parents, err := git(nil, nil, 256, "rev-list", "--parents", "-n", "1", commit)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(strings.Fields(string(parents)), []string{commit, journalString(record["target_main"]), journalString(record["target_state"])}) {
		return nil, fmt.Errorf("journal parent mismatch")
	}
	return journalBundle(record, func(name string) ([]byte, error) { return journalBlob(git, commit, "bundle/"+name) }, func(entries []deliveryEntry) error {
		expected := map[string]bool{"transaction.json": true, "bundle/" + releaseSealName: true}
		for _, entry := range entries {
			expected["bundle/"+entry.Name] = true
		}
		return journalTree(git, commit, expected, "journal")
	})
}
func journalRestore(assets map[string][]byte, dest string) error {
	if _, err := os.Lstat(dest); !os.IsNotExist(err) {
		return fmt.Errorf("recovery destination already exists or inaccessible")
	}
	root, err := os.MkdirTemp(filepath.Dir(dest), "recovery-bundle-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(root)
	stage := filepath.Join(root, "bundle")
	if err := os.Mkdir(stage, 0755); err != nil {
		return err
	}
	for name, raw := range assets {
		if err := os.WriteFile(filepath.Join(stage, name), raw, 0644); err != nil {
			return err
		}
	}
	if _, err := os.Lstat(dest); !os.IsNotExist(err) {
		return fmt.Errorf("recovery destination changed")
	}
	return os.Rename(stage, dest)
}
func journalRawObjects(git journalGit, commit string, entries map[string]string, label string) error {
	expected := map[string]bool{}
	for n := range entries {
		if journalCDN.MatchString(n) {
			expected[n] = true
		}
	}
	if err := journalTree(git, commit, expected, label); err != nil {
		return err
	}
	for n := range expected {
		raw, err := journalBlob(git, commit, n)
		if err != nil {
			return err
		}
		if fingerprintSHA(raw) != entries[n] {
			return fmt.Errorf("raw asset hash mismatch: differs from expected bundle")
		}
	}
	return nil
}

// Construct only local immutable objects with a private index. Publication
// continues to require independent readback and exact remote CAS in Python.
func journalWriteObjects(git journalGit, files map[string][]byte, parents []string, message string) (string, error) {
	return journalWriteObjectsFrom(git, files, parents, message, "")
}

// State commits seed their private index from the exact parent; journal and
// completion commits retain the empty-tree construction.
func journalWriteObjectsFrom(git journalGit, files map[string][]byte, parents []string, message, seed string) (string, error) {
	root, err := os.MkdirTemp("", "promotion-journal-index-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(root)
	env := []string{"GIT_INDEX_FILE=" + filepath.Join(root, "index"), "GIT_AUTHOR_NAME=github-actions[bot]", "GIT_AUTHOR_EMAIL=41898282+github-actions[bot]@users.noreply.github.com", "GIT_COMMITTER_NAME=github-actions[bot]", "GIT_COMMITTER_EMAIL=41898282+github-actions[bot]@users.noreply.github.com"}
	run := func(input []byte, args ...string) (string, error) {
		raw, err := git(env, input, 256, args...)
		return strings.TrimSpace(string(raw)), err
	}
	if seed == "" {
		seed = "--empty"
	} else if !officialOID.MatchString(seed) {
		return "", fmt.Errorf("invalid index parent OID")
	}
	if _, err = run(nil, "read-tree", seed); err != nil {
		return "", err
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, name := range names {
		oid, err := run(files[name], "hash-object", "-w", "--stdin", "--no-filters")
		if err != nil {
			return "", err
		}
		if !officialOID.MatchString(oid) {
			return "", fmt.Errorf("invalid journal blob OID")
		}
		if _, err = run(nil, "update-index", "--add", "--cacheinfo", "100644,"+oid+","+name); err != nil {
			return "", err
		}
	}
	tree, err := run(nil, "write-tree")
	if err != nil {
		return "", err
	}
	if !officialOID.MatchString(tree) {
		return "", fmt.Errorf("invalid journal tree OID")
	}
	args := []string{"commit-tree", tree}
	for _, p := range parents {
		if !officialOID.MatchString(p) {
			return "", fmt.Errorf("invalid journal parent OID")
		}
		args = append(args, "-p", p)
	}
	args = append(args, "-m", message)
	commit, err := run(nil, args...)
	if err != nil {
		return "", err
	}
	if !officialOID.MatchString(commit) {
		return "", fmt.Errorf("invalid journal commit OID")
	}
	return commit, nil
}
func journalCompletion(record, proof map[string]any, tx, commit string) error {
	if _, err := journalIdentity(record, tx); err != nil {
		return err
	}
	if !officialOID.MatchString(commit) {
		return fmt.Errorf("invalid transaction identity")
	}
	expected := map[string]any{"schema_version": json.Number("1"), "phase": "VERIFIED", "transaction_id": tx, "journal_commit": commit, "target_main": record["target_main"], "target_state": record["target_state"], "bundle_sha256": record["bundle_sha256"], "dat_sha256": record["dat_sha256"], "run_id": record["run_id"], "run_attempt": record["run_attempt"], "downloads": map[string]any{"release": json.Number("43"), "cdn": json.Number("38")}, "tag_commit": record["target_main"]}
	required := make([]string, 0, len(expected)+4)
	for k, v := range expected {
		required = append(required, k)
		if !reflect.DeepEqual(proof[k], v) {
			return fmt.Errorf("completion identity mismatch")
		}
	}
	required = append(required, "release_id", "release_commit")
	if len(proof) == len(required)+2 {
		required = append(required, "recovery_run_id", "recovery_run_attempt")
		for _, k := range required[len(required)-2:] {
			if !journalPositive.MatchString(journalString(proof[k])) {
				return fmt.Errorf("invalid transaction identity")
			}
		}
	}
	if !journalExactFields(proof, required...) {
		return fmt.Errorf("invalid completion fields")
	}
	if !journalIsInt(proof["release_id"]) {
		return fmt.Errorf("invalid completion release ID")
	}
	if !officialOID.MatchString(journalString(proof["release_commit"])) {
		return fmt.Errorf("invalid transaction identity")
	}
	if journalVersion(record["schema_version"], "2") && !reflect.DeepEqual(proof["release_id"], journalObject(record["release_baseline"])["release_id"]) {
		return fmt.Errorf("completion release ID mismatch")
	}
	return nil
}
func journalObjectRequest(mode string, q map[string]any, git journalGit) (any, error) {
	r := journalObject(q["record"])
	tx, commit := journalString(q["tx"]), journalString(q["commit"])
	switch mode {
	case "bundle-verify":
		_, err := journalDirectoryBundle(journalString(q["directory"]), r)
		return true, err
	case "object-read":
		assets, err := journalReadObjects(git, r, commit, tx)
		if err != nil {
			return nil, err
		}
		if dest := journalString(q["destination"]); dest != "" {
			err = journalRestore(assets, dest)
		}
		return true, err
	case "object-prepare":
		raw, err := journalIdentity(r, tx)
		if err != nil {
			return nil, err
		}
		assets, err := journalDirectoryBundle(journalString(q["directory"]), r)
		if err != nil {
			return nil, err
		}
		files := map[string][]byte{"transaction.json": raw}
		for n, b := range assets {
			files["bundle/"+n] = b
		}
		return journalWriteObjects(git, files, []string{journalString(r["target_main"]), journalString(r["target_state"])}, "prepare promotion "+tx)
	case "raw-tree":
		entries, err := journalInventory(q["entries"])
		if err != nil {
			return nil, err
		}
		label := "raw"
		if q["delivery"] == true {
			label = "release"
		}
		return true, journalRawObjects(git, commit, entries, label)
	case "completion-write":
		proof := journalObject(q["proof"])
		if err := journalCompletion(r, proof, tx, commit); err != nil {
			return nil, err
		}
		raw, err := stateCodecCanonical(proof)
		if err != nil {
			return nil, err
		}
		return journalWriteObjects(git, map[string][]byte{"delivery.json": raw}, []string{commit}, "verify promotion "+tx)
	case "completion-read":
		done := journalString(q["done"])
		if !officialOID.MatchString(done) {
			return nil, fmt.Errorf("invalid transaction identity")
		}
		parents, err := git(nil, nil, 256, "rev-list", "--parents", "-n", "1", done)
		if err != nil {
			return nil, err
		}
		if !slices.Equal(strings.Fields(string(parents)), []string{done, commit}) {
			return nil, fmt.Errorf("target commit does not descend directly from expected source")
		}
		if err := journalTree(git, done, map[string]bool{"delivery.json": true}, "completion"); err != nil {
			return nil, err
		}
		raw, err := journalBlob(git, done, "delivery.json")
		if err != nil {
			return nil, err
		}
		proof, err := stateCodecParse(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid completion bytes")
		}
		if err = journalCompletion(r, proof, tx, commit); err != nil {
			return nil, err
		}
		return proof, nil
	}
	return nil, fmt.Errorf("invalid journal release mode")
}
