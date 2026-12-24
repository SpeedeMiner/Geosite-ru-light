package lockcas

import (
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
	if err := ValidateInputLock(bytes.NewReader(raw)); err != nil {
		return err
	}
	lock, err := StoreJSON(raw)
	if err != nil {
		return err
	}
	const lockName = "geosite-inputs.lock.json"
	payloads := map[string]map[string]any{}
	for _, value := range lock["sources"].([]any) {
		row := value.(map[string]any)
		payloads["inputs/"+LockString(row, "output")] = row
	}
	file, z, err := OpenReviewedZIP(archive)
	if err != nil {
		return err
	}
	defer file.Close()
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
			if sha != LockString(row, "sha256") {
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
	digest, err := FingerprintDataTree(filepath.Join(stage, "domain-list-community"))
	if err != nil {
		return snapshotError("", "archive_invalid", "invalid v2fly archive tree")
	}
	if digest != LockString(lock["domain_list_community"].(map[string]any), "archive_tree_sha256") {
		return snapshotError("", "checksum_mismatch", "v2fly data archive fingerprint mismatch")
	}
	return nil
}

// Restore a private archive only after verification in a sibling staging
// directory. As with the durable readers, a pre-existing destination is an
// error and partial extraction must not escape the private workspace.
func RestoreReviewedArchive(archive, output string, raw []byte) error {
	if err := StoreDestinationAbsent(output); err != nil {
		return err
	}
	work, err := os.MkdirTemp(filepath.Dir(output), ".geosite-restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	stage := filepath.Join(work, "verified")
	if err := verifyReviewedArchive(archive, stage, raw); err != nil {
		return err
	}
	if err := StoreDestinationAbsent(output); err != nil {
		return err
	}
	return os.Rename(stage, output)
}

// Validate the durable lock before extraction and do not touch the store
// until the entire archive has passed exact-lock verification.
func IngestReviewedArchive(archive, store string, raw []byte) error {
	if err := ValidateInputLock(bytes.NewReader(raw)); err != nil {
		return err
	}
	lock, err := StoreJSON(raw)
	if err != nil {
		return err
	}
	if err := validateStoreLock(lock); err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "geosite-ingest-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	snapshot := filepath.Join(work, "snapshot")
	if err := verifyReviewedArchive(archive, snapshot, raw); err != nil {
		return err
	}
	return ingestReviewedStore(snapshot, store, raw)
}

// Plan the exact private archive inventory while retaining the existing ZIP
// encoder. The encoded archive is still independently verified before publish.
func privateArchivePaths(inputs, tree, lockPath string, raw []byte) (map[string]string, error) {
	if err := ValidateInputLock(bytes.NewReader(raw)); err != nil {
		return nil, err
	}
	lock, err := StoreJSON(raw)
	if err != nil {
		return nil, err
	}
	v2fly := lock["domain_list_community"].(map[string]any)
	if _, err := os.Stat(filepath.Join(tree, ".git")); err == nil {
		if err := VerifyReviewedCheckout(tree, LockString(v2fly, "revision")); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	digest, err := FingerprintDataTree(tree)
	if err != nil {
		return nil, snapshotError("", "archive_invalid", "invalid v2fly archive tree")
	}
	if digest != LockString(v2fly, "archive_tree_sha256") {
		return nil, snapshotError("", "checksum_mismatch", "v2fly data archive fingerprint mismatch")
	}
	paths, err := archiveTreePaths(tree, false)
	if err != nil {
		return nil, err
	}
	paths["geosite-inputs.lock.json"] = lockPath
	for _, value := range lock["sources"].([]any) {
		row := value.(map[string]any)
		output := LockString(row, "output")
		name := "inputs/" + output
		path := filepath.Join(inputs, output)
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if info.Size() != lockInt(row, "size") {
			return nil, fmt.Errorf("input size mismatch: %s", name)
		}
		paths[name] = path
	}
	return paths, nil
}

func archiveTreePaths(tree string, screen bool) (map[string]string, error) {
	names, err := reviewedTreePaths(tree)
	if err != nil {
		return nil, err
	}
	paths := make(map[string]string, len(names))
	for _, name := range names {
		path := filepath.Join(tree, name)
		if screen {
			if err := screenStoreObject(path, ""); err != nil {
				return nil, err
			}
		}
		paths[storeTreePrefix+name] = path
	}
	return paths, nil
}

// Release packing must validate the entire snapshot and durable lock before
// encoding any bytes. Publication separately verifies the encoded tree.
func releaseArchivePaths(snapshot string, raw []byte) (map[string]string, error) {
	if err := VerifyReviewedSnapshot(snapshot, raw); err != nil {
		return nil, err
	}
	lock, err := StoreJSON(raw)
	if err != nil {
		return nil, err
	}
	if err := validateStoreLock(lock); err != nil {
		return nil, err
	}
	return archiveTreePaths(filepath.Join(snapshot, "domain-list-community"), true)
}

func archivePackPlanCommand(mode string, args []string) error {
	if (mode == "archive-pack-plan" && len(args) != 3) || (mode == "release-pack-plan" && len(args) != 1) {
		return fmt.Errorf("invalid %s arguments", mode)
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	var paths map[string]string
	if mode == "archive-pack-plan" {
		paths, err = privateArchivePaths(args[0], args[1], args[2], raw)
	} else {
		paths, err = releaseArchivePaths(args[0], raw)
	}
	if failure, ok := err.(*snapshotFailure); ok {
		if e := json.NewEncoder(os.Stdout).Encode(failure); e != nil {
			return e
		}
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(paths)
}

func reviewedArchiveCommand(mode string, args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree %s ARCHIVE DESTINATION < lock.json", mode)
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	switch mode {
	case "verify-archive":
		err = verifyReviewedArchive(args[0], args[1], raw)
	case "restore-archive":
		err = RestoreReviewedArchive(args[0], args[1], raw)
	case "ingest-archive":
		err = IngestReviewedArchive(args[0], args[1], raw)
	default:
		return fmt.Errorf("unknown archive mode: %s", mode)
	}
	if failure, ok := err.(*snapshotFailure); ok {
		if e := json.NewEncoder(os.Stdout).Encode(failure); e != nil {
			return e
		}
	}
	return err
}
