package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// Resolve in the caller's private temporary directory. The private ZIP used
// by the old seed path never left that directory: stage the same exact
// snapshot directly, retaining the independently verified Release tree pack
// encoding in the caller. The resolver permits fallback only on a CAS miss.
func prepareReleaseSeed(raw []byte) error {
	if _, err := os.Lstat("snapshot"); !os.IsNotExist(err) {
		return fmt.Errorf("seed snapshot destination must not exist")
	}
	// The resolver's report is temporary and not part of the snapshot or
	// published inventory. The exact lock already describes its provenance.
	if err := resolveReviewed(reviewedResolveConfig{Lock: string(raw), ReportJSON: string(raw), Release: true}); err != nil {
		return err
	}
	lock, err := storeJSON(raw)
	if err != nil {
		return err
	}
	stage, err := os.MkdirTemp(".", ".release-seed-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err := os.Mkdir(filepath.Join(stage, "inputs"), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(stage, "geosite-inputs.lock.json"), raw, 0644); err != nil {
		return err
	}
	for _, value := range lock["sources"].([]any) {
		name := lockString(value.(map[string]any), "output")
		if err := os.Rename(name, filepath.Join(stage, "inputs", name)); err != nil {
			return err
		}
	}
	const tree = "domain-list-community"
	paths, err := reviewedTreePaths(tree)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(stage, tree, "data"), 0755); err != nil {
		return err
	}
	// Only the reviewed inventory is admitted; never include .git or other
	// checkout files in the snapshot.
	for _, name := range paths {
		if err := os.Rename(filepath.Join(tree, name), filepath.Join(stage, tree, name)); err != nil {
			return err
		}
	}
	if err := verifyReviewedSnapshot(stage, raw); err != nil {
		return err
	}
	return os.Rename(stage, "snapshot")
}

func releaseSeedPrepareCommand(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree release-seed-prepare REVIEWED_LOCK CANDIDATE_OR_EMPTY (private working directory)")
	}
	if err := requireReleaseCASWriter(os.Getenv); err != nil {
		return err
	}
	if err := privateStoreDir("."); err != nil {
		return err
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return fmt.Errorf("seed working directory must be empty")
	}
	reviewed, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	raw, err := releaseSeedLock(reviewed, args[1], releaseCASGH)
	if err != nil {
		return err
	}
	return prepareReleaseSeed(raw)
}
