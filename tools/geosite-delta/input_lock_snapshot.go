package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Snapshot failures retain the reviewed source and diagnostic reason across
// the compatibility CLI. Only the resolver may classify absence as a miss.
type snapshotFailure struct {
	Source, Reason, Message string
}

func (e *snapshotFailure) Error() string { return e.Message }

func snapshotError(source, reason, message string) error {
	return &snapshotFailure{source, reason, message}
}

func verifyReviewedSnapshot(snapshot string, raw []byte) error {
	if err := validateInputLock(bytes.NewReader(raw)); err != nil {
		return err
	}
	// Use the same exact JSON keys as lock validation (not case-insensitive
	// struct decoding, which could give unknown fields precedence).
	var lock map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&lock); err != nil {
		return err
	}
	info, err := os.Lstat(snapshot)
	if err != nil || !info.IsDir() {
		return fmt.Errorf("invalid snapshot directory")
	}
	p := filepath.Join(snapshot, "geosite-inputs.lock.json")
	info, err = os.Lstat(p)
	if err != nil || !info.Mode().IsRegular() || info.Size() != int64(len(raw)) {
		return fmt.Errorf("restored snapshot uses a different input lock")
	}
	stored, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(stored, raw) {
		return fmt.Errorf("restored snapshot uses a different input lock")
	}
	for _, value := range lock["sources"].([]any) {
		row := value.(map[string]any)
		source := lockString(row, "name")
		name := "inputs/" + lockString(row, "output")
		p := filepath.Join(snapshot, name)
		parent, parentErr := os.Lstat(filepath.Dir(p))
		info, err := os.Lstat(p)
		if parentErr != nil || !parent.IsDir() || err != nil || !info.Mode().IsRegular() {
			return snapshotError(source, "archive_invalid", "missing snapshot payload: "+name)
		}
		if info.Size() != lockInt(row, "size") {
			return snapshotError(source, "checksum_mismatch", "snapshot size mismatch: "+name)
		}
		digest, err := liveHash(p)
		if err != nil {
			return err
		}
		if digest != lockString(row, "sha256") {
			return snapshotError(source, "checksum_mismatch", "snapshot SHA-256 mismatch: "+name)
		}
	}
	digest, err := fingerprintDataTree(filepath.Join(snapshot, "domain-list-community"))
	if err != nil {
		return snapshotError("", "archive_invalid", "invalid v2fly archive tree")
	}
	if digest != lockString(lock["domain_list_community"].(map[string]any), "archive_tree_sha256") {
		return snapshotError("", "checksum_mismatch", "v2fly data archive fingerprint mismatch")
	}
	return nil
}

// Stage only the verified compiler tree; payload installation remains in
// lockedMaterialize, after the staged tree has passed its own digest check.
func stageReviewedSnapshot(snapshot, destination string, raw []byte) (err error) {
	if err := verifyReviewedSnapshot(snapshot, raw); err != nil {
		return err
	}
	var lock map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&lock); err != nil {
		return err
	}
	expected := lockString(lock["domain_list_community"].(map[string]any), "archive_tree_sha256")
	source := filepath.Join(snapshot, "domain-list-community")
	names, err := reviewedTreePaths(source)
	if err != nil {
		return snapshotError("", "archive_invalid", "invalid v2fly archive tree")
	}
	if err := os.Mkdir(destination, 0755); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.RemoveAll(destination)
		}
	}()
	if err := os.Mkdir(filepath.Join(destination, "data"), 0755); err != nil {
		return err
	}
	remaining := int64(reviewedTreeMaxBytes)
	for _, name := range names {
		n, err := copyReviewedTreeFile(filepath.Join(source, name), filepath.Join(destination, name), remaining)
		if err != nil {
			return err
		}
		remaining -= n
	}
	digest, err := fingerprintDataTree(destination)
	if err != nil {
		return snapshotError("", "archive_invalid", "invalid v2fly archive tree")
	}
	if digest != expected {
		return snapshotError("", "checksum_mismatch", "v2fly data archive fingerprint mismatch")
	}
	return nil
}

func copyReviewedTreeFile(source, destination string, remaining int64) (int64, error) {
	info, err := os.Lstat(source)
	if err != nil || !info.Mode().IsRegular() || info.Size() > remaining {
		return 0, snapshotError("", "archive_invalid", "invalid or oversized v2fly data")
	}
	in, err := os.Open(source)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	content, err := io.ReadAll(io.LimitReader(in, info.Size()+1))
	if err != nil {
		return 0, err
	}
	if int64(len(content)) != info.Size() {
		return 0, snapshotError("", "archive_invalid", "v2fly data changed while staging")
	}
	return int64(len(content)), os.WriteFile(destination, content, 0644)
}

func reviewedSnapshotCommand(args []string) error {
	if len(args) != 1 && len(args) != 2 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree snapshot SNAPSHOT [STAGED_TREE] < lock.json")
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	if len(args) == 2 {
		err = stageReviewedSnapshot(args[0], args[1], raw)
	} else {
		err = verifyReviewedSnapshot(args[0], raw)
	}
	if failure, ok := err.(*snapshotFailure); ok {
		if encodeErr := json.NewEncoder(os.Stdout).Encode(failure); encodeErr != nil {
			return encodeErr
		}
	}
	return err
}
