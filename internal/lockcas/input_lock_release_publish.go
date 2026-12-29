package lockcas

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// Publish a verified snapshot using the existing immutable Release CAS
// transport. Keep the original ZIP bytes; the caller owns their encoding.
func publishReleaseSnapshot(snapshot, pack, work string, raw []byte, gh func(...string) ([]byte, error), maintainRelease bool) error {
	if err := VerifyReviewedSnapshot(snapshot, raw); err != nil {
		return err
	}
	info, err := os.Lstat(pack)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > releaseCASMaxPack {
		return fmt.Errorf("invalid Release CAS object identity")
	}
	checked := filepath.Join(work, "checked-tree")
	if err := os.Mkdir(checked, 0700); err != nil {
		return err
	}
	if err := verifyReleaseTree(pack, checked, raw); err != nil {
		return err
	}
	root := filepath.Join(checked, "domain-list-community")
	paths, err := reviewedTreePaths(root)
	if err != nil {
		return err
	}
	for _, name := range paths {
		if err := screenStoreObject(filepath.Join(root, name), ""); err != nil {
			return err
		}
	}
	pending, err := stageReleaseCAS(snapshot, pack, work, raw)
	if err != nil {
		return err
	}
	if maintainRelease {
		if err := ensureReleaseCAS(livePublicAPIStatus, gh, func() string { return os.Getenv("GITHUB_SHA") }); err != nil {
			return err
		}
	}
	inventory, err := releaseInventory(gh)
	if err != nil {
		return err
	}
	assets := make([]releaseGCAsset, 0, len(inventory))
	manifest := pending[len(pending)-1]
	exists := false
	for _, value := range inventory {
		var asset releaseGCAsset
		if err := json.Unmarshal(value, &asset); err != nil {
			return err
		}
		assets = append(assets, asset)
		exists = exists || asset.Name == manifest
	}
	readback := func() error {
		return restoreReviewedRelease(filepath.Join(work, "readback"), raw, liveCurlLimit)
	}
	if !maintainRelease {
		// Automated proposals may add objects to the existing release only.
		if !exists {
			if err := uploadReleaseAssets(work, releaseUploadRequest{Assets: assets, Pending: pending}, liveCurlLimit, gh); err != nil {
				return err
			}
		}
		return readback()
	}
	gc := releaseGCRequest{Assets: assets, Now: time.Now().UTC()}
	if exists {
		// A different valid ZIP must never replace an admitted manifest.
		if err := readback(); err != nil {
			return err
		}
		_, err := cleanupReleaseOrphans(filepath.Join(work, "gc"), gc, liveCurlLimit, gh)
		return err
	}
	gc.Pending = pending[:len(pending)-1]
	removed, err := cleanupReleaseOrphans(filepath.Join(work, "gc"), gc, liveCurlLimit, gh)
	if err != nil {
		return err
	}
	deleted := make(map[string]bool, len(removed))
	for _, name := range removed {
		deleted[name] = true
	}
	remaining := assets[:0]
	for _, asset := range assets {
		if !deleted[asset.Name] {
			remaining = append(remaining, asset)
		}
	}
	if err := uploadReleaseAssets(work, releaseUploadRequest{Assets: remaining, Pending: pending}, liveCurlLimit, gh); err != nil {
		return err
	}
	return readback()
}

func releasePublishCommand(args []string) error {
	if len(args) != 3 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree release-publish SNAPSHOT PACK WORK < lock.json")
	}
	if err := requireReleaseCASWriter(os.Getenv); err != nil {
		return err
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	err = publishReleaseSnapshot(args[0], args[1], args[2], raw, releaseCASGH, true)
	switch failure := err.(type) {
	case storeMissing:
		if e := json.NewEncoder(os.Stdout).Encode(snapshotFailure{"", "snapshot_missing", failure.Error()}); e != nil {
			return e
		}
	case *snapshotFailure:
		if e := json.NewEncoder(os.Stdout).Encode(failure); e != nil {
			return e
		}
	}
	return err
}
