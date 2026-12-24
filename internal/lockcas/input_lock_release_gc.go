package lockcas

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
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
		manifest, err := StoreJSON(raw)
		if err != nil {
			return nil, err
		}
		protect := func(entry storeEntry) error {
			name := "sha256-" + entry.SHA
			obj := assets[name]
			if obj.State != "uploaded" || obj.Size != entry.Size || obj.Digest != "sha256:"+entry.SHA {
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

// Fetch every admitted manifest before planning, then apply only the fully
// validated deletion list. Return the successful prefix on transport failure
// so the compatibility caller can keep its in-memory inventory accurate.
func cleanupReleaseOrphans(work string, request releaseGCRequest, download func(string, string, int64) error, gh func(...string) ([]byte, error)) ([]string, error) {
	removed := []string{}
	assets, err := indexReleaseAssets(request.Assets)
	if err != nil {
		return removed, err
	}
	if err := os.Mkdir(work, 0700); err != nil {
		return removed, err
	}
	for _, asset := range request.Assets {
		if !releaseCASManifestName.MatchString(asset.Name) {
			continue
		}
		if err := download(releaseCASURL+asset.Name, filepath.Join(work, asset.Name), storeMaxManifest); err != nil {
			var transfer liveTransferError
			if errors.As(err, &transfer) && transfer.status == 404 {
				return removed, storeMissing("Release CAS exact-lock manifest missing")
			}
			return removed, fmt.Errorf("Release CAS manifest transport failure")
		}
	}
	plan, err := planReleaseGC(work, request)
	if err != nil {
		return removed, err
	}
	for _, name := range plan {
		if _, err := gh("api", "--method", "DELETE", releaseCASAPI+"/assets/"+strconv.FormatInt(assets[name].ID, 10)); err != nil {
			return removed, err
		}
		removed = append(removed, name)
	}
	return removed, nil
}

func releaseGCCommand(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree release-gc WORK < inventory.json")
	}
	if err := requireReleaseCASWriter(os.Getenv); err != nil {
		return err
	}
	var request releaseGCRequest
	if err := json.NewDecoder(os.Stdin).Decode(&request); err != nil {
		return err
	}
	removed, err := cleanupReleaseOrphans(args[0], request, liveCurlLimit, releaseCASGH)
	if encodeErr := json.NewEncoder(os.Stdout).Encode(removed); encodeErr != nil {
		return encodeErr
	}
	return err
}
