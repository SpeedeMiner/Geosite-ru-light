package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"time"
)

const (
	releaseCASRepo = "SpeedeMiner/Geosite-ru-light"
	releaseCASTag  = "locked-inputs-cas"
	releaseCASAPI  = "repos/" + releaseCASRepo + "/releases"
)

// Inventory uses the same authenticated, trusted-main context as the writer.
// Public CAS downloads continue to use the separate credential-free transport.
func requireReleaseCASWriter(env func(string) string) error {
	if env("GITHUB_ACTIONS") != "true" || env("GITHUB_REPOSITORY") != releaseCASRepo ||
		env("GITHUB_REF") != "refs/heads/main" || env("GITHUB_EVENT_NAME") != "workflow_dispatch" ||
		env("GITHUB_WORKFLOW_REF") != releaseCASRepo+"/.github/workflows/locked-inputs-cas.yml@refs/heads/main" || env("GH_TOKEN") == "" {
		return fmt.Errorf("Release CAS writes require trusted main workflow_dispatch")
	}
	return nil
}

func releaseInventoryGH(args ...string) ([]byte, error) {
	if err := requireReleaseCASWriter(os.Getenv); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "gh", args...).Output()
	if err != nil {
		return nil, fmt.Errorf("Release CAS inventory transport failure: %w", err)
	}
	return out, nil
}

// Read all pages before admitting any asset. Retain raw metadata and page
// order for the existing writer; reuse the upload/GC identity checks.
func releaseInventory(gh func(...string) ([]byte, error)) ([]json.RawMessage, error) {
	raw, err := gh("api", releaseCASAPI+"/tags/"+releaseCASTag)
	if err != nil {
		return nil, err
	}
	release, err := storeJSON(raw)
	id := lockInt(release, "id")
	if err != nil || release["tag_name"] != releaseCASTag || release["draft"] != false || release["prerelease"] != true || id <= 0 {
		return nil, fmt.Errorf("unexpected CAS release metadata")
	}
	raw, err = gh("api", "--paginate", "--slurp", releaseCASAPI+"/"+strconv.FormatInt(id, 10)+"/assets?per_page=100")
	if err != nil {
		return nil, err
	}
	var pages [][]json.RawMessage
	if err := json.Unmarshal(raw, &pages); err != nil || pages == nil {
		return nil, fmt.Errorf("unexpected CAS asset inventory")
	}
	assets := []json.RawMessage{}
	identities := []releaseGCAsset{}
	for _, page := range pages {
		if page == nil {
			return nil, fmt.Errorf("unexpected CAS asset inventory")
		}
		for _, asset := range page {
			identity, err := storeJSON(asset)
			sizeNumber, ok := identity["size"].(json.Number)
			size, sizeErr := sizeNumber.Int64()
			if err != nil || !ok || sizeErr != nil {
				return nil, fmt.Errorf("unexpected CAS asset inventory")
			}
			identities = append(identities, releaseGCAsset{Name: lockString(identity, "name"), ID: lockInt(identity, "id"), Size: size})
			assets = append(assets, asset)
		}
	}
	if _, err := indexReleaseAssets(identities); err != nil {
		return nil, err
	}
	return assets, nil
}

func releaseInventoryCommand(args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree release-inventory")
	}
	assets, err := releaseInventory(releaseInventoryGH)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(assets)
}
