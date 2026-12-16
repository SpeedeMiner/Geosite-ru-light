package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Verify the private ZIP inventory before extracting any bytes. The caller
// supplies a private staging directory and publishes it only after verification.
func verifyReviewedArchive(archive, stage string, raw []byte) error {
	if err := validateInputLock(bytes.NewReader(raw)); err != nil {
		return err
	}
	lock, err := storeJSON(raw)
	if err != nil {
		return err
	}
	const lockName = "geosite-inputs.lock.json"
	payloads := map[string]map[string]any{}
	for _, value := range lock["sources"].([]any) {
		row := value.(map[string]any)
		payloads["inputs/"+lockString(row, "output")] = row
	}
	z, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer z.Close()
	names := map[string]bool{}
	var treeBytes uint64
	treeCount := 0
	for _, f := range z.File {
		name := f.Name
		if names[name] || f.ExternalAttrs>>16&0170000 != 0100000 || f.Flags&(1|1<<5|1<<6) != 0 {
			return fmt.Errorf("invalid or duplicate archive entry: %q", name)
		}
		names[name] = true
		switch {
		case name == lockName:
			if f.UncompressedSize64 != uint64(len(raw)) {
				return fmt.Errorf("archive lock size mismatch")
			}
		case payloads[name] != nil:
			if f.UncompressedSize64 != uint64(lockInt(payloads[name], "size")) {
				return fmt.Errorf("archive payload size mismatch: %s", name)
			}
		case name == storeTreePrefix+"LICENSE" || (strings.HasPrefix(name, storeTreePrefix+"data/") && fingerprintDataName.MatchString(strings.TrimPrefix(name, storeTreePrefix+"data/")) && name != storeTreePrefix+"data/." && name != storeTreePrefix+"data/.."):
			treeCount++
			if treeCount > 4096 || f.UncompressedSize64 > uint64(reviewedTreeMaxBytes)-treeBytes {
				return fmt.Errorf("oversized v2fly archive")
			}
			treeBytes += f.UncompressedSize64
		default:
			return fmt.Errorf("unexpected archive entry: %q", name)
		}
	}
	if !names[lockName] || !names[storeTreePrefix+"LICENSE"] || treeCount <= 1 {
		return fmt.Errorf("incomplete archive")
	}
	for name := range payloads {
		if !names[name] {
			return fmt.Errorf("incomplete archive")
		}
	}
	for _, f := range z.File {
		target := filepath.Join(stage, f.Name)
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return err
		}
		if err := unpackReleaseCASFile(f, target); err != nil {
			return err
		}
		if row := payloads[f.Name]; row != nil {
			sha, err := liveHash(target)
			if err != nil {
				return err
			}
			if sha != lockString(row, "sha256") {
				return fmt.Errorf("archive payload SHA-256 mismatch: %s", f.Name)
			}
		}
	}
	stored, err := os.ReadFile(filepath.Join(stage, lockName))
	if err != nil {
		return err
	}
	if !bytes.Equal(stored, raw) {
		return fmt.Errorf("archive lock differs from reviewed lock")
	}
	digest, err := fingerprintDataTree(filepath.Join(stage, "domain-list-community"))
	if err != nil {
		return snapshotError("", "archive_invalid", "invalid v2fly archive tree")
	}
	if digest != lockString(lock["domain_list_community"].(map[string]any), "archive_tree_sha256") {
		return snapshotError("", "checksum_mismatch", "v2fly data archive fingerprint mismatch")
	}
	return nil
}

func reviewedArchiveCommand(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree verify-archive ARCHIVE STAGE < lock.json")
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	err = verifyReviewedArchive(args[0], args[1], raw)
	if failure, ok := err.(*snapshotFailure); ok {
		if e := json.NewEncoder(os.Stdout).Encode(failure); e != nil {
			return e
		}
	}
	return err
}
