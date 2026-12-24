package lockcas

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Prepare immutable upload objects and the canonical manifest in a private
// work directory. The caller still owns ZIP encoding, checked-tree validation,
// admission, remote writes and independent public readback.
func stageReleaseCAS(snapshot, pack, work string, raw []byte) ([]string, error) {
	if err := ValidateInputLock(bytes.NewReader(raw)); err != nil {
		return nil, err
	}
	lock, err := StoreJSON(raw)
	if err != nil {
		return nil, err
	}
	if err := validateStoreLock(lock); err != nil {
		return nil, err
	}
	rows := map[string]any{}
	seen := map[string]bool{}
	names := []string{}
	for _, value := range lock["sources"].([]any) {
		row := value.(map[string]any)
		output := LockString(row, "output")
		entry := storeEntry{Source: LockString(row, "name"), SHA: LockString(row, "sha256"), Size: lockInt(row, "size")}
		src := filepath.Join(snapshot, "inputs", output)
		name := "sha256-" + entry.SHA
		if seen[name] {
			if err := verifyStoreObject(src, entry); err != nil {
				return nil, err
			}
		} else {
			target := filepath.Join(work, name)
			if err := CopyStoreObject(src, target, entry); err != nil {
				return nil, err
			}
			if err := screenStoreObject(target, entry.Source); err != nil {
				return nil, err
			}
			seen[name] = true
			names = append(names, name)
		}
		rows[output] = map[string]any{"size": row["size"], "sha256": entry.SHA}
	}
	info, err := os.Lstat(pack)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > releaseCASMaxPack {
		return nil, fmt.Errorf("invalid Release CAS object identity")
	}
	sha, err := liveHash(pack)
	if err != nil {
		return nil, err
	}
	treeName := "sha256-" + sha
	if !seen[treeName] {
		if err := os.Link(pack, filepath.Join(work, treeName)); err != nil {
			return nil, err
		}
		names = append(names, treeName)
	}
	lockSHA := fingerprintSHA(raw)
	name := "lock-" + lockSHA + ".json"
	var manifest bytes.Buffer
	enc := json.NewEncoder(&manifest)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(map[string]any{"schema": 1, "lock_sha256": lockSHA, "sources": rows, "tree": map[string]any{"size": info.Size(), "sha256": sha}}); err != nil {
		return nil, err
	}
	if _, err := parseReleaseCASManifest(manifest.Bytes(), name, raw, lock); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(work, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return nil, err
	}
	_, err = f.Write(manifest.Bytes())
	closeErr := f.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return append(names, name), nil
}

func releaseCASStageCommand(args []string) error {
	if len(args) != 3 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree stage-release SNAPSHOT PACK WORK < lock.json")
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	names, err := stageReleaseCAS(args[0], args[1], args[2], raw)
	if failure, ok := err.(*snapshotFailure); ok {
		if e := json.NewEncoder(os.Stdout).Encode(failure); e != nil {
			return e
		}
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(names)
}

const releaseCASMaxAssets = 900

type releaseUploadRequest struct {
	Assets  []releaseGCAsset `json:"assets"`
	Pending []string         `json:"pending"`
}

// Plan uploads in staged order, checking all reused assets and capacity
// before the first upload. The manifest must be last, even on retry.
func planReleaseUploads(work string, request releaseUploadRequest) ([]string, error) {
	assets, err := indexReleaseAssets(request.Assets)
	if err != nil {
		return nil, err
	}
	if len(request.Pending) < 2 {
		return nil, fmt.Errorf("invalid pending Release CAS inventory")
	}
	seen := map[string]bool{}
	newNames := []string{}
	var growth int64
	for i, name := range request.Pending {
		valid := releaseCASObjectName.MatchString(name)
		if i == len(request.Pending)-1 {
			valid = releaseCASManifestName.MatchString(name)
		}
		if !valid || seen[name] {
			return nil, fmt.Errorf("invalid pending Release CAS inventory")
		}
		seen[name] = true
		path := filepath.Join(work, name)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > liveMaxBytes {
			return nil, fmt.Errorf("invalid staged Release CAS asset")
		}
		if asset, ok := assets[name]; ok {
			sha, err := liveHash(path)
			if err != nil {
				return nil, err
			}
			if asset.State != "uploaded" || asset.Size != info.Size() || asset.Digest != "sha256:"+sha {
				return nil, fmt.Errorf("existing Release CAS asset differs; refusing overwrite")
			}
		} else {
			newNames = append(newNames, name)
			if info.Size() > storeMaxBytes-growth {
				return nil, fmt.Errorf("Release CAS capacity exceeded")
			}
			growth += info.Size()
		}
	}
	if len(assets)+len(newNames) > releaseCASMaxAssets {
		return nil, fmt.Errorf("Release CAS capacity exceeded")
	}
	// Subtract each size from the remaining capacity rather than summing
	// untrusted inventory sizes (which could overflow int64).
	remaining := int64(storeMaxBytes) - growth
	for _, asset := range request.Assets {
		if asset.Size > remaining {
			return nil, fmt.Errorf("Release CAS capacity exceeded")
		}
		remaining -= asset.Size
	}
	return newNames, nil
}

// Upload only after the complete inventory and capacity check. Read back each
// object (including reused assets) through public transport before proceeding
// to the next one. The caller independently restores the entire snapshot.
func uploadReleaseAssets(work string, request releaseUploadRequest, download func(string, string, int64) error, gh func(...string) ([]byte, error)) error {
	newNames, err := planReleaseUploads(work, request)
	if err != nil {
		return err
	}
	newAssets := map[string]bool{}
	for _, name := range newNames {
		newAssets[name] = true
	}
	for _, name := range request.Pending {
		path := filepath.Join(work, name)
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		sha, err := liveHash(path)
		if err != nil {
			return err
		}
		if newAssets[name] {
			if _, err := gh("release", "upload", releaseCASTag, path, "--repo", releaseCASRepo); err != nil {
				return err
			}
		}
		downloaded := filepath.Join(work, "readback-asset")
		if err := download(releaseCASURL+name, downloaded, info.Size()); err != nil {
			return err
		}
		if err := verifyStoreObject(downloaded, storeEntry{SHA: sha, Size: info.Size()}); err != nil {
			return fmt.Errorf("Release CAS upload readback mismatch")
		}
		if err := os.Remove(downloaded); err != nil {
			return err
		}
	}
	return nil
}

func releaseUploadCommand(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree release-upload WORK < inventory.json")
	}
	if err := requireReleaseCASWriter(os.Getenv); err != nil {
		return err
	}
	var request releaseUploadRequest
	if err := json.NewDecoder(os.Stdin).Decode(&request); err != nil {
		return err
	}
	return uploadReleaseAssets(args[0], request, liveCurlLimit, releaseCASGH)
}
