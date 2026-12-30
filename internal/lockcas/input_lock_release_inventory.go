package lockcas

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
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
		env("GITHUB_WORKFLOW_REF") != releaseCASRepo+"/.github/workflows/source-lock-proposal.yml@refs/heads/main" || env("GH_TOKEN") == "" {
		return fmt.Errorf("Release CAS writes require trusted main workflow_dispatch")
	}
	return nil
}

func releaseCASGH(args ...string) ([]byte, error) {
	if err := requireReleaseCASWriter(os.Getenv); err != nil {
		return nil, err
	}
	return runReleaseCASGH(args...)
}

func runReleaseCASGH(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "gh", args...).Output()
	if err != nil {
		return nil, fmt.Errorf("Release CAS gh transport failure: %w", err)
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
	release, err := StoreJSON(raw)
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
			identity, err := StoreJSON(asset)
			sizeNumber, ok := identity["size"].(json.Number)
			size, sizeErr := sizeNumber.Int64()
			if err != nil || !ok || sizeErr != nil {
				return nil, fmt.Errorf("unexpected CAS asset inventory")
			}
			identities = append(identities, releaseGCAsset{Name: LockString(identity, "name"), ID: lockInt(identity, "id"), Size: size})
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
	assets, err := releaseInventory(releaseCASGH)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(assets)
}

// Only a confirmed public 404 admits release creation. Inventory validation
// remains mandatory before any upload or deletion.
func ensureReleaseCAS(status func(string) int, gh func(...string) ([]byte, error), target func() string) error {
	switch status(releaseCASAPI + "/tags/" + releaseCASTag) {
	case 200:
		return nil
	case 404:
		sha := target()
		if !lockedRevision.MatchString(sha) {
			return fmt.Errorf("CAS release target must be an exact commit SHA")
		}
		_, err := gh("release", "create", releaseCASTag, "--repo", releaseCASRepo, "--target", sha,
			"--prerelease", "--latest=false", "--title", "Locked inputs CAS",
			"--notes", "Service storage only. Not a GeoSite distribution release.")
		return err
	default:
		return fmt.Errorf("CAS release lookup failed")
	}
}

func releaseEnsureCommand(args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree release-ensure")
	}
	if err := requireReleaseCASWriter(os.Getenv); err != nil {
		return err
	}
	return ensureReleaseCAS(livePublicAPIStatus, releaseCASGH, func() string { return os.Getenv("GITHUB_SHA") })
}

func releaseCandidateLock(candidate string, gh func(...string) ([]byte, error)) ([]byte, error) {
	if !lockedRevision.MatchString(candidate) {
		return nil, fmt.Errorf("candidate must be an exact commit SHA")
	}
	return gh("api", "-H", "Accept: application/vnd.github.raw+json",
		"repos/"+releaseCASRepo+"/contents/data/geosite-inputs.lock.json?ref="+candidate)
}

// Select the exact lock for a seed operation, without re-encoding its bytes.
// Pins may change, but the reviewed source registry may not.
func releaseSeedLock(reviewed []byte, candidate string, gh func(...string) ([]byte, error)) ([]byte, error) {
	if err := ValidateInputLock(bytes.NewReader(reviewed)); err != nil {
		return nil, err
	}
	base, err := StoreJSON(reviewed)
	if err != nil {
		return nil, err
	}
	raw := reviewed
	if candidate != "" {
		raw, err = releaseCandidateLock(candidate, gh)
		if err != nil {
			return nil, err
		}
		if err := ValidateInputLock(bytes.NewReader(raw)); err != nil {
			return nil, err
		}
	}
	lock, err := StoreJSON(raw)
	if err != nil {
		return nil, err
	}
	if err := validateStoreLock(lock); err != nil {
		return nil, err
	}
	type sourceIdentity struct {
		name, repository, output string
		raw                      bool
	}
	registry := func(lock map[string]any) map[sourceIdentity]bool {
		out := map[sourceIdentity]bool{}
		for _, value := range lock["sources"].([]any) {
			row := value.(map[string]any)
			out[sourceIdentity{LockString(row, "name"), LockString(row, "repository"), LockString(row, "output"), row["asset"] == nil}] = true
		}
		return out
	}
	if !maps.Equal(registry(base), registry(lock)) {
		return nil, fmt.Errorf("candidate source registry changed")
	}
	return raw, nil
}

func releaseSeedLockCommand(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree release-seed-lock REVIEWED_LOCK CANDIDATE_OR_EMPTY")
	}
	if err := requireReleaseCASWriter(os.Getenv); err != nil {
		return err
	}
	reviewed, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	raw, err := releaseSeedLock(reviewed, args[1], releaseCASGH)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(raw)
	return err
}
