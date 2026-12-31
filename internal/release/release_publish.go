package release

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
)

var (
	publishRulesetRe = regexp.MustCompile(`^geosite_[A-Z0-9]+(-[A-Z0-9]+)*\.(srs|mrs)$`)
	publishGitSHARe  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	publishTagRe     = regexp.MustCompile(`^v[0-9]+\.[0-9]+(\.[0-9]+)?$`)
	publishNotesRe   = regexp.MustCompile(`^docs/[a-zA-Z0-9][a-zA-Z0-9._-]+\.md$`)
)

type publishReleaseJSON struct {
	ID              int64               `json:"id"`
	TagName         string              `json:"tag_name"`
	Name            string              `json:"name"`
	Body            string              `json:"body"`
	Draft           bool                `json:"draft"`
	Prerelease      bool                `json:"prerelease"`
	TargetCommitish string              `json:"target_commitish"`
	Assets          []publishAssetEntry `json:"assets"`
}

type publishAssetEntry struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

func (r *publishReleaseJSON) assetDigest(name string) (string, bool) {
	for _, a := range r.Assets {
		if a.Name == name && a.Digest != "" {
			return a.Digest, true
		}
	}
	return "", false
}

func (r *publishReleaseJSON) hasAsset(name string) bool {
	for _, a := range r.Assets {
		if a.Name == name {
			return true
		}
	}
	return false
}

// publishRetryRead retries stale successful reads, but propagates read errors immediately.
func publishRetryRead(read func() (bool, error), sleep func(time.Duration)) error {
	backoff := [...]time.Duration{time.Second, 2 * time.Second, 2 * time.Second, 3 * time.Second, 4 * time.Second}
	for attempt := 0; ; attempt++ {
		matched, err := read()
		if err != nil {
			return err
		}
		if matched {
			return nil
		}
		if attempt == len(backoff) {
			return errPublishStaleRead
		}
		sleep(backoff[attempt])
	}
}

var errPublishStaleRead = errors.New("publish read did not converge")

func publishVerifyRollingTag(read func() (string, error), sleep func(time.Duration), want string) error {
	var got string
	err := publishRetryRead(func() (bool, error) {
		sha, err := read()
		if err != nil {
			return false, err
		}
		got = strings.TrimSpace(sha)
		return got == want, nil
	}, sleep)
	if err == errPublishStaleRead {
		return fmt.Errorf("rolling tag SHA mismatch: got %q, want %q", got, want)
	}
	return err
}

func publishVerifyLatestRelease(read func() (publishReleaseJSON, error), sleep func(time.Duration), id int64, tag, title, body, candidateSHA string) error {
	err := publishRetryRead(func() (bool, error) {
		rel, err := read()
		if err != nil {
			return false, err
		}
		digest, hasDat := rel.assetDigest("geosite_RU.dat")
		return rel.ID == id && rel.TagName == tag && rel.Name == title && rel.Body == body && hasDat && digest == "sha256:"+candidateSHA, nil
	}, sleep)
	if err == errPublishStaleRead {
		return fmt.Errorf("rolling release metadata or Latest badge differs from the verified bundle")
	}
	return err
}

type publishHooks struct {
	authorizePublication func(bundle string) error
	recoveryCheck        func(bundle, metadataPath string) (string, error)
}

func publishResolveBinary(name string, env []string) string {
	if filepath.IsAbs(name) || strings.ContainsRune(name, filepath.Separator) {
		return name
	}
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == "PATH" {
			for _, dir := range filepath.SplitList(v) {
				if dir == "" {
					continue
				}
				cand := filepath.Join(dir, name)
				if info, err := os.Stat(cand); err == nil && !info.IsDir() {
					return cand
				}
			}
			break
		}
	}
	return name
}

func publishRunCmd(dir string, env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(publishResolveBinary(name, env), args...)
	cmd.Dir = dir
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return stdout.Bytes(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, msg)
		}
		return stdout.Bytes(), fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return stdout.Bytes(), nil
}

func publishDefaultHooks(root string, envMap map[string]string) publishHooks {
	d := currentDeps()
	return publishHooks{
		authorizePublication: func(bundle string) error {
			if d.AuthorizePublication == nil {
				return fmt.Errorf("publication authorization dependency unavailable")
			}
			return d.AuthorizePublication(root, bundle, envMap)
		},
		recoveryCheck: func(bundle, metadataPath string) (string, error) {
			if d.RecoveryCheck == nil {
				return "", fmt.Errorf("recovery dependency unavailable")
			}
			return d.RecoveryCheck(root, bundle, metadataPath, envMap)
		},
	}
}

func deliveryPublish(bundle, root string, envMap map[string]string) error {
	return deliveryPublishWithHooks(bundle, root, envMap, publishDefaultHooks(root, envMap))
}

func deliveryPublishWithHooks(bundle, root string, envMap map[string]string, hooks publishHooks) error {
	var err error
	if bundle, err = filepath.Abs(bundle); err != nil {
		return err
	}
	if bundle, err = filepath.EvalSymlinks(bundle); err != nil {
		return err
	}
	if root, err = filepath.Abs(root); err != nil {
		return err
	}
	if root, err = filepath.EvalSymlinks(root); err != nil {
		return err
	}

	githubRef := envMap["GITHUB_REF"]
	githubEvent := envMap["GITHUB_EVENT_NAME"]
	candidateSHA := envMap["CANDIDATE_SHA"]
	bundleSHA := envMap["BUNDLE_SHA"]
	rollingSHA := envMap["ROLLING_SHA"]
	githubSHA := envMap["GITHUB_SHA"]
	githubRepo := envMap["GITHUB_REPOSITORY"]
	rollingOnly := envMap["GEOSITE_ROLLING_ONLY"] == "true"
	numberedRelease := envMap["NUMBERED_RELEASE"]
	numberedDatSHA := envMap["NUMBERED_DAT_SHA"]
	numberedBaseline := envMap["NUMBERED_RECOVERY_BASELINE"]
	numberedNotes := envMap["NUMBERED_RELEASE_NOTES"]
	recoverySHA := envMap["RECOVERY_SHA"]
	recoveryMode := envMap["GEOSITE_RECOVERY_MODE"] == "true"

	if githubRef != "refs/heads/main" || githubEvent == "pull_request" {
		return fmt.Errorf("publish requires refs/heads/main non-PR event")
	}
	if !liveSHA.MatchString(candidateSHA) || !liveSHA.MatchString(bundleSHA) || !liveSHA.MatchString(rollingSHA) {
		return fmt.Errorf("invalid CANDIDATE_SHA, BUNDLE_SHA or ROLLING_SHA")
	}
	if !publishGitSHARe.MatchString(githubSHA) {
		return fmt.Errorf("invalid GITHUB_SHA")
	}
	if !deliveryRepo.MatchString(githubRepo) {
		return fmt.Errorf("invalid GITHUB_REPOSITORY")
	}

	datPath := filepath.Join(bundle, "geosite_RU.dat")
	coreFiles := []string{
		"geosite_RU.dat",
		"geosite_RU.dat.sha256sum",
		"geosite_RU_categories.txt",
		"geosite_RU_hydra_appended_categories.txt",
		"geosite_RU_new_sources.txt",
	}
	srsAssets, err := verifyFormatAssets(datPath, bundle, "srs")
	if err != nil {
		return err
	}
	mrsAssets, err := verifyFormatAssets(datPath, bundle, "mrs")
	if err != nil {
		return err
	}
	ruleAssets := make([]string, 0, len(srsAssets)+len(mrsAssets))
	ruleAssets = append(ruleAssets, srsAssets...)
	ruleAssets = append(ruleAssets, mrsAssets...)
	files := make([]string, 0, len(coreFiles)+len(ruleAssets))
	files = append(files, coreFiles...)
	files = append(files, ruleAssets...)

	currentRulesetSet := make(map[string]bool, len(ruleAssets))
	rawFiles := []string{"geosite_RU.dat"}
	for _, f := range ruleAssets {
		currentRulesetSet[f] = true
		if publishRulesetRe.MatchString(f) {
			rawFiles = append(rawFiles, f)
		}
	}

	// Verify canonical bundle manifest and DAT checksum locally.
	fileHashes := make(map[string]string, len(files))
	var expectedManifest strings.Builder
	for _, name := range files {
		raw, err := os.ReadFile(filepath.Join(bundle, name))
		if err != nil {
			return fmt.Errorf("read bundle asset %s: %w", name, err)
		}
		sha := fingerprintSHA(raw)
		fileHashes[name] = sha
		fmt.Fprintf(&expectedManifest, "%s  %s\n", sha, name)
	}
	actualManifestBytes, err := os.ReadFile(filepath.Join(bundle, releaseSealName))
	if err != nil {
		return err
	}
	if string(actualManifestBytes) != expectedManifest.String() {
		return fmt.Errorf("release-bundle.sha256sum does not match bundle contents")
	}
	if fingerprintSHA(actualManifestBytes) != bundleSHA {
		fmt.Println("release-bundle.sha256sum: FAILED")
		return fmt.Errorf("release-bundle.sha256sum digest mismatch")
	}
	datSumBytes, err := os.ReadFile(filepath.Join(bundle, "geosite_RU.dat.sha256sum"))
	if err != nil {
		return err
	}
	if string(datSumBytes) != candidateSHA+"  geosite_RU.dat\n" {
		return fmt.Errorf("geosite_RU.dat.sha256sum does not match CANDIDATE_SHA")
	}
	if fileHashes["geosite_RU.dat"] != candidateSHA {
		return fmt.Errorf("geosite_RU.dat digest does not match CANDIDATE_SHA")
	}

	// Local numbered recovery receipt check precedes any release API call.
	if githubEvent != "schedule" && !rollingOnly && numberedRelease != "" {
		if !publishTagRe.MatchString(numberedRelease) {
			return fmt.Errorf("invalid NUMBERED_RELEASE: %q", numberedRelease)
		}
		if !liveSHA.MatchString(numberedDatSHA) {
			return fmt.Errorf("invalid NUMBERED_DAT_SHA")
		}
		if candidateSHA == numberedDatSHA {
			d := currentDeps()
			if d.VerifyNumberedReceipt == nil {
				return fmt.Errorf("numbered receipt dependency unavailable")
			}
			if err := d.VerifyNumberedReceipt(
				numberedRelease, numberedDatSHA, numberedBaseline, bundle, recoverySHA,
				filepath.Join(bundle, numberedReceipt),
				filepath.Join(root, numberedRegistry),
				filepath.Join(root, numberedLock),
			); err != nil {
				return err
			}
		}
	}

	tmp, err := os.MkdirTemp("", "geosite-publish-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	envSlice := common.EnvSliceFromMap(envMap)
	repo := "https://github.com/" + githubRepo
	api := "repos/" + githubRepo
	const rolling = "latest-optimized"

	mainOut, err := publishRunCmd(bundle, envSlice, "gh", "api", api+"/git/ref/heads/main", "--jq", ".object.sha")
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(mainOut)) != githubSHA {
		return fmt.Errorf("main changed; rerun the gate before publishing")
	}

	// Check singleton promotion lock from source checkout.
	if err := hooks.authorizePublication(bundle); err != nil {
		return err
	}

	fetchRelease := func(endpoint, dest string) (publishReleaseJSON, error) {
		raw, err := publishRunCmd(bundle, envSlice, "gh", "api", endpoint)
		if err != nil {
			return publishReleaseJSON{}, err
		}
		if err := os.WriteFile(dest, raw, 0600); err != nil {
			return publishReleaseJSON{}, err
		}
		var rel publishReleaseJSON
		if err := json.Unmarshal(raw, &rel); err != nil {
			return publishReleaseJSON{}, err
		}
		return rel, nil
	}

	releaseJSONPath := filepath.Join(tmp, "release.json")
	rollingRel, err := fetchRelease(api+"/releases/tags/"+rolling, releaseJSONPath)
	if err != nil {
		return err
	}
	// Matching refs returns an empty result for a missing bootstrap tag.
	readRollingTag := func() (string, error) {
		filter := fmt.Sprintf(`.[] | select(.ref == "refs/tags/%s") | .object.sha`, rolling)
		raw, err := publishRunCmd(bundle, envSlice, "gh", "api", api+"/git/matching-refs/tags/"+rolling, "--jq", filter)
		return strings.TrimSpace(string(raw)), err
	}
	observedTag, err := readRollingTag()
	if err != nil {
		return err
	}

	recoveryRaw := ""
	if recoveryMode {
		recoveryRaw, err = hooks.recoveryCheck(bundle, releaseJSONPath)
		if err != nil {
			return err
		}
		if !publishGitSHARe.MatchString(recoveryRaw) {
			return fmt.Errorf("invalid recovery raw commit: %q", recoveryRaw)
		}
		if !rollingOnly {
			return fmt.Errorf("recovery mode requires GEOSITE_ROLLING_ONLY=true")
		}
	} else {
		publishedDat, ok := rollingRel.assetDigest("geosite_RU.dat")
		if !ok || (publishedDat != "sha256:"+rollingSHA && publishedDat != "sha256:"+candidateSHA) {
			return fmt.Errorf("rolling release changed since the gate; rerun validation")
		}
	}

	// Publish numbered snapshot if configured and allowed.
	if githubEvent != "schedule" && !rollingOnly && numberedRelease != "" {
		if !publishTagRe.MatchString(numberedRelease) || !liveSHA.MatchString(numberedDatSHA) {
			return fmt.Errorf("invalid numbered release configuration")
		}
		findNumberedID := func() (int64, bool, error) {
			raw, err := publishRunCmd(bundle, envSlice, "gh", "api", "--paginate", "--slurp", api+"/releases?per_page=100")
			if err != nil {
				return 0, false, err
			}
			var pages [][]publishReleaseJSON
			if err := json.Unmarshal(raw, &pages); err != nil {
				return 0, false, err
			}
			for _, page := range pages {
				for _, rel := range page {
					if rel.TagName == numberedRelease {
						return rel.ID, true, nil
					}
				}
			}
			return 0, false, nil
		}
		id, found, err := findNumberedID()
		if err != nil {
			return err
		}
		if !found {
			if candidateSHA != numberedDatSHA {
				return fmt.Errorf("candidate DAT is not the approved numbered snapshot")
			}
			if !publishNotesRe.MatchString(numberedNotes) {
				return fmt.Errorf("invalid NUMBERED_RELEASE_NOTES: %q", numberedNotes)
			}
			notesPath := filepath.Join(root, filepath.FromSlash(numberedNotes))
			if info, err := os.Stat(notesPath); err != nil || info.Size() == 0 {
				return fmt.Errorf("missing or empty numbered release notes: %s", numberedNotes)
			}
			createArgs := append([]string{"release", "create", numberedRelease}, files...)
			createArgs = append(createArgs,
				"--repo", githubRepo,
				"--draft", "--target", githubSHA, "--latest=false",
				"--title", "GeoSite RU Light "+numberedRelease,
				"--notes-file", notesPath,
			)
			if _, err := publishRunCmd(bundle, envSlice, "gh", createArgs...); err != nil {
				return err
			}
			id, found, err = findNumberedID()
			if err != nil {
				return err
			}
			if !found {
				return fmt.Errorf("created numbered release not found: %s", numberedRelease)
			}
		}
		numberedJSONPath := filepath.Join(tmp, "numbered.json")
		numberedRel, err := fetchRelease(fmt.Sprintf("%s/releases/%d", api, id), numberedJSONPath)
		if err != nil {
			return err
		}
		if numberedRel.Prerelease {
			return fmt.Errorf("numbered release must not be a prerelease")
		}
		if numberedRel.Draft {
			if candidateSHA != numberedDatSHA || numberedRel.TargetCommitish != githubSHA {
				return fmt.Errorf("draft numbered release mismatch")
			}
			for _, f := range files {
				if d, ok := numberedRel.assetDigest(f); !ok || d != "sha256:"+fileHashes[f] {
					return fmt.Errorf("draft numbered asset digest mismatch: %s", f)
				}
			}
			if _, err := publishRunCmd(bundle, envSlice, "gh", "release", "edit", numberedRelease, "--draft=false", "--latest=false", "--repo", githubRepo); err != nil {
				return err
			}
		}
		numberedRel, err = fetchRelease(api+"/releases/tags/"+numberedRelease, numberedJSONPath)
		if err != nil {
			return err
		}
		if numberedRel.TagName != numberedRelease || numberedRel.Draft || numberedRel.Prerelease {
			return fmt.Errorf("numbered release state mismatch")
		}
		if d, ok := numberedRel.assetDigest("geosite_RU.dat"); !ok || d != "sha256:"+numberedDatSHA {
			return fmt.Errorf("numbered release geosite_RU.dat digest mismatch")
		}
		if candidateSHA == numberedDatSHA {
			for _, f := range coreFiles {
				if d, ok := numberedRel.assetDigest(f); !ok || d != "sha256:"+fileHashes[f] {
					return fmt.Errorf("numbered core asset mismatch: %s", f)
				}
			}
			var missingRulesets []string
			for _, f := range ruleAssets {
				if numberedRel.hasAsset(f) {
					if d, ok := numberedRel.assetDigest(f); !ok || d != "sha256:"+fileHashes[f] {
						return fmt.Errorf("numbered rule-set asset differs: %s", f)
					}
				} else {
					missingRulesets = append(missingRulesets, f)
				}
			}
			if len(missingRulesets) > 0 {
				uploadArgs := append([]string{"release", "upload", numberedRelease}, missingRulesets...)
				uploadArgs = append(uploadArgs, "--repo", githubRepo)
				if _, err := publishRunCmd(bundle, envSlice, "gh", uploadArgs...); err != nil {
					return err
				}
				numberedRel, err = fetchRelease(api+"/releases/tags/"+numberedRelease, numberedJSONPath)
				if err != nil {
					return err
				}
			}
			for _, f := range files {
				if d, ok := numberedRel.assetDigest(f); !ok || d != "sha256:"+fileHashes[f] {
					return fmt.Errorf("numbered asset verification failed: %s", f)
				}
			}
		}
	}

	// Update release branch (fast-forward history).
	if _, err := publishRunCmd(bundle, envSlice, "gh", "auth", "setup-git", "--hostname", "github.com"); err != nil {
		return err
	}
	rawDir := filepath.Join(tmp, "raw")
	if _, err := publishRunCmd(bundle, envSlice, "git", "clone", "--quiet", "--depth=1", "--single-branch", "--branch", "release", repo+".git", rawDir); err != nil {
		return err
	}
	if recoveryRaw != "" {
		headOut, err := publishRunCmd(rawDir, envSlice, "git", "rev-parse", "HEAD")
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(headOut)) != recoveryRaw {
			return fmt.Errorf("raw branch changed after recovery admission")
		}
	}

	lsRulesets, err := publishRunCmd(rawDir, envSlice, "git", "ls-files", "--", "geosite_*.srs", "geosite_*.mrs")
	if err != nil {
		return err
	}
	for _, old := range strings.Split(strings.TrimSpace(string(lsRulesets)), "\n") {
		old = strings.TrimSpace(old)
		if old != "" && publishRulesetRe.MatchString(old) && !currentRulesetSet[old] {
			if _, err := publishRunCmd(rawDir, envSlice, "git", "rm", "--", old); err != nil {
				return err
			}
		}
	}
	for _, legacy := range []string{
		"geosite_RU.dat.sha256sum", "geosite_RU_categories.txt",
		"geosite_RU_hydra_appended_categories.txt", "geosite_RU_new_sources.txt",
		"geosite_srs.sha256sum", "geosite_mrs.sha256sum",
	} {
		if _, err := publishRunCmd(rawDir, envSlice, "git", "ls-files", "--error-unmatch", "--", legacy); err == nil {
			if _, err := publishRunCmd(rawDir, envSlice, "git", "rm", "--", legacy); err != nil {
				return err
			}
		}
	}
	for _, f := range rawFiles {
		data, err := os.ReadFile(filepath.Join(bundle, f))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(rawDir, f), data, 0644); err != nil {
			return err
		}
	}
	addArgs := append([]string{"add", "--"}, rawFiles...)
	if _, err := publishRunCmd(rawDir, envSlice, "git", addArgs...); err != nil {
		return err
	}
	trackedOut, err := publishRunCmd(rawDir, envSlice, "git", "ls-files")
	if err != nil {
		return err
	}
	for _, p := range strings.Split(strings.TrimSpace(string(trackedOut)), "\n") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if p != "geosite_RU.dat" && !publishRulesetRe.MatchString(p) {
			return fmt.Errorf("unexpected file in CDN branch: %s", p)
		}
	}
	stagedChanges, err := publishStagedChanges(rawDir, envSlice)
	if err != nil {
		return err
	}
	if stagedChanges {
		if _, err := publishRunCmd(rawDir, envSlice, "git",
			"-c", "user.name=github-actions[bot]",
			"-c", "user.email=41898282+github-actions[bot]@users.noreply.github.com",
			"commit", "-m", "Publish verified GeoSite "+candidateSHA); err != nil {
			return err
		}
		if _, err := publishRunCmd(rawDir, envSlice, "git", "push", "origin", "HEAD:refs/heads/release"); err != nil {
			return err
		}
	}
	rawHeadOut, err := publishRunCmd(rawDir, envSlice, "git", "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	rawCommit := strings.TrimSpace(string(rawHeadOut))
	lsRemoteOut, err := publishRunCmd(rawDir, envSlice, "git", "ls-remote", "origin", "refs/heads/release")
	if err != nil {
		return err
	}
	remoteFields := strings.Fields(string(lsRemoteOut))
	if len(remoteFields) == 0 || remoteFields[0] != rawCommit {
		return fmt.Errorf("origin refs/heads/release mismatch")
	}

	rawAssetTmp := filepath.Join(tmp, "raw-asset")
	for _, f := range []string{"geosite_RU.dat", "geosite_RU.srs", "geosite_RU.mrs", "geosite_BLOCK.mrs"} {
		url := fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s", githubRepo, rawCommit, f)
		if _, err := publishRunCmd(bundle, envSlice, "curl", "-fsSL", "--retry", "2", "--connect-timeout", "10", "--max-time", "25", url, "-o", rawAssetTmp); err != nil {
			return err
		}
		wantBytes, err := os.ReadFile(filepath.Join(bundle, f))
		if err != nil {
			return err
		}
		gotBytes, err := os.ReadFile(rawAssetTmp)
		if err != nil {
			return err
		}
		if !bytes.Equal(wantBytes, gotBytes) {
			return fmt.Errorf("raw.githubusercontent.com asset mismatch: %s", f)
		}
	}

	// Recheck the observed release before overwriting assets. A completed upload
	// from an earlier attempt is safe to skip; a third version requires a new gate.
	freshRolling, err := fetchRelease(api+"/releases/tags/"+rolling, releaseJSONPath)
	if err != nil {
		return err
	}
	if err := publishRollingCAS(rollingRel, freshRolling, files, fileHashes); err != nil {
		return err
	}

	// Upload changed assets to latest-optimized.
	var changed []string
	for _, f := range files {
		want := "sha256:" + fileHashes[f]
		have, _ := freshRolling.assetDigest(f)
		if want != have {
			changed = append(changed, f)
		}
	}
	if recoveryRaw != "" {
		checkedRaw, err := hooks.recoveryCheck(bundle, releaseJSONPath)
		if err != nil {
			return err
		}
		if checkedRaw != rawCommit {
			return fmt.Errorf("recovery recheck raw commit mismatch")
		}
	}
	if len(changed) > 0 {
		uploadArgs := append([]string{"release", "upload", rolling}, changed...)
		uploadArgs = append(uploadArgs, "--clobber", "--repo", githubRepo)
		if _, err := publishRunCmd(bundle, envSlice, "gh", uploadArgs...); err != nil {
			return err
		}
	}
	rollingRel, err = fetchRelease(api+"/releases/tags/"+rolling, releaseJSONPath)
	if err != nil {
		return err
	}
	removedRulesets := false
	for _, a := range rollingRel.Assets {
		if publishRulesetRe.MatchString(a.Name) && !currentRulesetSet[a.Name] {
			if _, err := publishRunCmd(bundle, envSlice, "gh", "release", "delete-asset", rolling, a.Name, "--repo", githubRepo, "--yes"); err != nil {
				return err
			}
			removedRulesets = true
		}
	}
	if removedRulesets {
		rollingRel, err = fetchRelease(api+"/releases/tags/"+rolling, releaseJSONPath)
		if err != nil {
			return err
		}
	}
	for _, f := range files {
		if d, ok := rollingRel.assetDigest(f); !ok || d != "sha256:"+fileHashes[f] {
			return fmt.Errorf("rolling asset digest mismatch after upload: %s", f)
		}
	}

	currentTag, err := readRollingTag()
	if err != nil {
		return err
	}
	needsPatch, err := publishRollingTagCAS(observedTag, currentTag, githubSHA)
	if err != nil {
		return err
	}
	if needsPatch {
		var args []string
		if currentTag == "" {
			args = []string{"api", "--method", "POST", api + "/git/refs", "-f", "ref=refs/tags/" + rolling, "-f", "sha=" + githubSHA}
		} else {
			args = []string{"api", "--method", "PATCH", api + "/git/refs/tags/" + rolling, "-f", "sha=" + githubSHA, "-F", "force=true"}
		}
		if _, err := publishRunCmd(bundle, envSlice, "gh", args...); err != nil {
			return err
		}
	}
	if err := publishVerifyRollingTag(func() (string, error) {
		out, err := publishRunCmd(bundle, envSlice, "gh", "api", api+"/git/ref/tags/"+rolling, "--jq", ".object.sha")
		return string(out), err
	}, time.Sleep, githubSHA); err != nil {
		return err
	}

	// Keep GitHub's Latest badge and stable rolling metadata.
	const rollingTitle = "Optimized RU GeoSite Light"
	var notes strings.Builder
	notes.WriteString("The rolling GeoSite RU Light build. The download URL stays the same.\n\n")
	if numberedRelease != "" && candidateSHA == numberedDatSHA {
		fmt.Fprintf(&notes, "Current DAT matches [%s](%s/releases/tag/%s).\n\n", numberedRelease, repo, numberedRelease)
	} else if numberedRelease != "" {
		notes.WriteString("Current build: unnumbered rolling snapshot.\n\n")
		fmt.Fprintf(&notes, "Latest configured numbered snapshot: [%s](%s/releases/tag/%s).\n\n", numberedRelease, repo, numberedRelease)
	} else {
		notes.WriteString("Current build: unnumbered rolling snapshot.\n\n")
	}
	notes.WriteString("For sing-box, download `geosite_RU.srs`, `geosite_BLOCK.srs` or individual categories below. Verify their digests with `geosite_srs.sha256sum`.\n\n")
	notes.WriteString("For mihomo, use the `geosite_*.mrs` domain providers with `geosite_mrs.sha256sum`.\n\n")
	fmt.Fprintf(&notes, "- Source commit: [`%s`](%s/commit/%s)\n- DAT SHA-256: `%s`\n", githubSHA, repo, githubSHA, candidateSHA)
	notesPath := filepath.Join(tmp, "rolling-notes.md")
	if err := os.WriteFile(notesPath, []byte(notes.String()), 0600); err != nil {
		return err
	}

	latestJSONPath := filepath.Join(tmp, "latest.json")
	latestRel, err := fetchRelease(api+"/releases/latest", latestJSONPath)
	if err != nil {
		return err
	}
	if latestRel.ID != rollingRel.ID || latestRel.Name != rollingTitle || latestRel.Body != notes.String() {
		if _, err := publishRunCmd(bundle, envSlice, "gh", "api", "--method", "PATCH",
			api+"/releases/"+strconv.FormatInt(rollingRel.ID, 10),
			"-f", "name="+rollingTitle, "-F", "body=@"+notesPath, "-f", "make_latest=true"); err != nil {
			return err
		}
	}
	if err := publishVerifyLatestRelease(func() (publishReleaseJSON, error) {
		return fetchRelease(api+"/releases/latest", latestJSONPath)
	}, time.Sleep, rollingRel.ID, rolling, rollingTitle, notes.String(), candidateSHA); err != nil {
		return err
	}

	// Mutable CDN delivery is verified independently in post-publish or journal completion.
	if summaryPath := envMap["GITHUB_STEP_SUMMARY"]; summaryPath != "" {
		summary := fmt.Sprintf("### Verified GeoSite origin\n\n- GitHub Release: %s/releases/tag/%s\n- Verified raw commit: `%s`\n- DAT SHA-256: `%s`\n- CDN delivery: pending independent sealed verification\n",
			repo, rolling, rawCommit, candidateSHA)
		if err := deliveryAppend(summaryPath, summary); err != nil {
			return err
		}
	}
	return nil
}

func deliveryPublishCommand(args []string) error {
	if len(args) < 1 || len(args) > 3 {
		return fmt.Errorf("usage: delivery publish BUNDLE [--root DIR]")
	}
	bundle := args[0]
	root := "."
	if len(args) == 3 {
		if args[1] != "--root" {
			return fmt.Errorf("usage: delivery publish BUNDLE [--root DIR]")
		}
		root = args[2]
	} else if len(args) == 2 {
		return fmt.Errorf("usage: delivery publish BUNDLE [--root DIR]")
	}
	envMap := map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			envMap[k] = v
		}
	}
	err := deliveryPublish(bundle, root, envMap)
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() > 0 {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(exitErr.ExitCode())
		}
	}
	return err
}

func publishStagedChanges(dir string, env []string) (bool, error) {
	_, err := publishRunCmd(dir, env, "git", "diff", "--cached", "--quiet")
	if err == nil {
		return false, nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return true, nil
	}
	return false, err
}

func publishRollingTagCAS(observed, current, target string) (bool, error) {
	if current == target {
		return false, nil
	}
	if observed != "" && current != observed {
		return false, fmt.Errorf("rolling tag changed since observation")
	}
	return true, nil
}

func publishRollingCAS(before, current publishReleaseJSON, files []string, hashes map[string]string) error {
	if before.ID <= 0 || before.ID != current.ID || before.TagName != current.TagName || current.TagName != "latest-optimized" || current.Draft || current.Prerelease {
		return fmt.Errorf("rolling release identity changed")
	}
	unique := func(release publishReleaseJSON) (map[string]string, error) {
		assets := make(map[string]string, len(release.Assets))
		for _, asset := range release.Assets {
			if _, exists := assets[asset.Name]; exists || asset.Name == "" {
				return nil, fmt.Errorf("duplicate or empty rolling asset")
			}
			assets[asset.Name] = asset.Digest
		}
		return assets, nil
	}
	oldAssets, err := unique(before)
	if err != nil {
		return err
	}
	newAssets, err := unique(current)
	if err != nil {
		return err
	}
	for _, name := range files {
		want, ok := hashes[name]
		if !ok || !liveSHA.MatchString(want) {
			return fmt.Errorf("invalid sealed asset: %s", name)
		}
		old, hadOld := oldAssets[name]
		actual, hasActual := newAssets[name]
		if hasActual && actual == "sha256:"+want {
			continue
		}
		if hadOld != hasActual || old != actual {
			return fmt.Errorf("rolling asset changed since observation: %s", name)
		}
	}
	return nil
}
