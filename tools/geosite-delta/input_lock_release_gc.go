package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

var releaseCASObjectName = regexp.MustCompile(`^sha256-[0-9a-f]{64}$`)

type releaseGCAsset struct {
	Name      string `json:"name"`
	ID        int64  `json:"id"`
	Size      int64  `json:"size"`
	Digest    string `json:"digest"`
	State     string `json:"state"`
	UpdatedAt string `json:"updated_at"`
}
type releaseGCRequest struct {
	Assets  []releaseGCAsset `json:"assets"`
	Pending []string         `json:"pending"`
	Now     time.Time        `json:"now"`
}

// Share the inventory identity checks between GC and upload planning.
func indexReleaseAssets(inventory []releaseGCAsset) (map[string]releaseGCAsset, error) {
	assets := map[string]releaseGCAsset{}
	ids := map[int64]bool{}
	for _, asset := range inventory {
		if (!releaseCASObjectName.MatchString(asset.Name) && !releaseCASManifestName.MatchString(asset.Name)) || asset.ID <= 0 || asset.Size < 0 || ids[asset.ID] || assets[asset.Name].ID != 0 {
			return nil, fmt.Errorf("unexpected CAS asset inventory")
		}
		assets[asset.Name] = asset
		ids[asset.ID] = true
	}
	return assets, nil
}

// Plan only: verify all admitted manifests and referenced objects before
// returning any deletion candidates. No remote mutations here.
func planReleaseGC(work string, request releaseGCRequest) ([]string, error) {
	if request.Now.IsZero() {
		return nil, fmt.Errorf("missing Release CAS GC time")
	}
	assets, err := indexReleaseAssets(request.Assets)
	if err != nil {
		return nil, err
	}
	protected := map[string]bool{}
	for _, name := range request.Pending {
		if !releaseCASObjectName.MatchString(name) {
			return nil, fmt.Errorf("invalid pending CAS object name")
		}
		protected[name] = true
	}
	for _, asset := range request.Assets {
		if !releaseCASManifestName.MatchString(asset.Name) {
			continue
		}
		path := filepath.Join(work, asset.Name)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > storeMaxManifest {
			return nil, fmt.Errorf("invalid Release CAS manifest size")
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if asset.State != "uploaded" || asset.Size != int64(len(raw)) || asset.Digest != "sha256:"+fingerprintSHA(raw) {
			return nil, fmt.Errorf("existing Release CAS asset differs; refusing overwrite")
		}
		tree, err := parseReleaseCASManifest(raw, asset.Name, nil, nil)
		if err != nil {
			return nil, err
		}
		manifest, err := storeJSON(raw)
		if err != nil {
			return nil, err
		}
		protect := func(entry storeEntry) error {
			name := "sha256-" + entry.sha
			obj := assets[name]
			if obj.State != "uploaded" || obj.Size != entry.size || obj.Digest != "sha256:"+entry.sha {
				return fmt.Errorf("referenced CAS asset missing or corrupt; refusing GC")
			}
			protected[name] = true
			return nil
		}
		for _, value := range manifest["sources"].(map[string]any) {
			entry, err := releaseCASIdentity(value, liveMaxBytes)
			if err != nil {
				return nil, err
			}
			if err := protect(entry); err != nil {
				return nil, err
			}
		}
		if err := protect(tree); err != nil {
			return nil, err
		}
	}
	remove := []string{}
	for _, asset := range request.Assets {
		if !releaseCASObjectName.MatchString(asset.Name) || protected[asset.Name] {
			continue
		}
		updated, err := time.Parse(time.RFC3339Nano, asset.UpdatedAt)
		if err != nil {
			return nil, fmt.Errorf("invalid Release CAS asset update time")
		}
		if !updated.After(request.Now.Add(-7 * 24 * time.Hour)) {
			remove = append(remove, asset.Name)
		}
	}
	return remove, nil
}

func releaseGCCommand(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree release-gc-plan WORK < inventory.json")
	}
	var request releaseGCRequest
	if err := json.NewDecoder(os.Stdin).Decode(&request); err != nil {
		return err
	}
	remove, err := planReleaseGC(args[0], request)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(remove)
}
