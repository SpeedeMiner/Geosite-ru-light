package lockcas

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
)

// Resolve in the caller's private temporary directory. The private ZIP used
// by the old seed path never left that directory: stage the same exact
// snapshot directly, retaining the independently verified Release tree pack
// encoding. The resolver permits fallback only on a CAS miss.
func prepareReleaseSeed(raw []byte) error {
	if _, err := os.Lstat("snapshot"); !os.IsNotExist(err) {
		return fmt.Errorf("seed snapshot destination must not exist")
	}
	// The resolver's report is temporary and not part of the snapshot or
	// published inventory. The exact lock already describes its provenance.
	if err := resolveReviewed(reviewedResolveConfig{Lock: string(raw), ReportJSON: string(raw), Release: true}); err != nil {
		return err
	}
	lock, err := StoreJSON(raw)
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
		name := LockString(value.(map[string]any), "output")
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
	if err := VerifyReviewedSnapshot(stage, raw); err != nil {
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

func isSourceProposalSeed(env func(string) string, lock, candidate string) bool {
	event := env("GITHUB_EVENT_NAME")
	return env("GITHUB_ACTIONS") == "true" &&
		env("GITHUB_REPOSITORY") == releaseCASRepo &&
		env("GITHUB_REF") == "refs/heads/main" &&
		env("GITHUB_WORKFLOW_REF") == releaseCASRepo+"/.github/workflows/source-lock-proposal.yml@refs/heads/main" &&
		(event == "schedule" || event == "workflow_dispatch") &&
		env("GH_TOKEN") != "" &&
		lock == "data/geosite-inputs.lock.json" && candidate == ""
}

// The seed CLI owns its private workspace. Only the resolver needs a working
// directory; restore the caller's cwd before invoking the existing publisher.
func releaseSeedCommand(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree release-seed REVIEWED_LOCK CANDIDATE_OR_EMPTY")
	}
	proposal := isSourceProposalSeed(os.Getenv, args[0], args[1])
	gh := releaseCASGH
	if proposal {
		gh = runReleaseCASGH
	} else if err := requireReleaseCASWriter(os.Getenv); err != nil {
		return err
	}
	reviewed, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	raw, err := releaseSeedLock(reviewed, args[1], gh)
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "release-cas-seed-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	absolute, err := filepath.Abs(work)
	if err != nil {
		return err
	}
	cwd, err := os.Open(".")
	if err != nil {
		return err
	}
	defer cwd.Close()
	if err := os.Chdir(absolute); err != nil {
		return err
	}
	prepareErr := prepareReleaseSeed(raw)
	if err := cwd.Chdir(); err != nil {
		return err
	}
	if prepareErr != nil {
		return prepareErr
	}
	if err := packAndPublishRelease(filepath.Join(absolute, "snapshot"), raw, gh, !proposal); err != nil {
		return err
	}
	fmt.Printf("RELEASE_CAS verified lock_sha256=%x\n", sha256.Sum256(raw))
	return nil
}
