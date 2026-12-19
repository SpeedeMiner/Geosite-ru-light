package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
)

type fingerprintConfig struct {
	Sources          []liveSource
	Python           string
	ArchivedRevision string
	ArchivedDigest   string
}

func fingerprintSHA(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

// Match the original sorted, compact, ensure_ascii=True Python JSON. The
// observation contains only string-keyed maps, strings, integers and booleans.
func fingerprintJSON(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	var result strings.Builder
	for _, r := range strings.TrimSuffix(buf.String(), "\n") {
		if r < 127 {
			result.WriteRune(r)
		} else if r <= 0xffff {
			fmt.Fprintf(&result, `\u%04x`, r)
		} else {
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&result, `\u%04x\u%04x`, hi, lo)
		}
	}
	return []byte(result.String()), nil
}

func fingerprintFile(path string) (map[string]any, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("invalid fingerprint input: %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return nil, err
	}
	after, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if n != info.Size() || after.Size() != n || !os.SameFile(info, after) {
		return nil, fmt.Errorf("input changed while hashing")
	}
	return map[string]any{"size": n, "sha256": fmt.Sprintf("%x", h.Sum(nil))}, nil
}

const reviewedTreeMaxBytes = 16 * 1024 * 1024

var fingerprintDataName = regexp.MustCompile(`^[a-zA-Z0-9_!.-]+$`)

// Reviewed v2fly inventory is shared by fingerprint observation and archive consumers.
func reviewedTreePaths(tree string) ([]string, error) {
	for _, dir := range []string{tree, filepath.Join(tree, "data")} {
		info, err := os.Lstat(dir)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("invalid v2fly directory: %s", dir)
		}
	}
	entries, err := os.ReadDir(filepath.Join(tree, "data"))
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 || len(entries)+1 > 4096 {
		return nil, fmt.Errorf("invalid number of v2fly files")
	}
	names := []string{"LICENSE"}
	for _, entry := range entries {
		if !fingerprintDataName.MatchString(entry.Name()) || entry.Name() == "." || entry.Name() == ".." {
			return nil, fmt.Errorf("invalid v2fly filename: %s", entry.Name())
		}
		names = append(names, "data/"+entry.Name())
	}
	return names, nil
}

// Bind relative filenames, sizes and bytes, including LICENSE, in the existing
// geosite-v2fly-data-v1 format used by reviewed locks and durable archives.
func fingerprintDataTree(tree string) (string, error) {
	names, err := reviewedTreePaths(tree)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	fmt.Fprint(h, "geosite-v2fly-data-v1\n")
	var total int64
	for _, name := range names {
		path := filepath.Join(tree, name)
		info, err := os.Lstat(path)
		if err != nil {
			return "", err
		}
		total += info.Size()
		if !info.Mode().IsRegular() || total > reviewedTreeMaxBytes {
			return "", fmt.Errorf("invalid or oversized v2fly data")
		}
		// Bound the actual read as well as the declared file size.
		f, err := os.Open(path)
		if err != nil {
			return "", err
		}
		content, err := io.ReadAll(io.LimitReader(f, info.Size()+1))
		closeErr := f.Close()
		if err != nil {
			return "", err
		}
		if closeErr != nil {
			return "", closeErr
		}
		if int64(len(content)) != info.Size() {
			return "", fmt.Errorf("v2fly data changed while hashing")
		}
		fmt.Fprintf(h, "domain-list-community/%s\x00%d\x00%s\n", name, info.Size(), fingerprintSHA(content))
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func verifyReviewedCheckout(tree, revision string) error {
	// Do not let git -C silently resolve a parent repository for an archive.
	prefix, err := attributionGit("-C", tree, "rev-parse", "--show-prefix")
	if err != nil {
		return err
	}
	if strings.TrimSpace(prefix) != "" {
		return fmt.Errorf("v2fly checkout is not a Git repository root")
	}
	head, err := attributionGit("-C", tree, "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	if strings.TrimSpace(head) != revision {
		return fmt.Errorf("v2fly checkout revision does not match input lock")
	}
	status, err := attributionGit("-C", tree, "status", "--porcelain", "--untracked-files=all", "--ignored", "--", "data")
	if err != nil {
		return err
	}
	if strings.TrimSpace(status) != "" {
		return fmt.Errorf("v2fly data contains modified or untracked files")
	}
	return nil
}

func reviewedTreeCommand(args []string) error {
	if len(args) > 0 && args[0] == "lock-proposal" {
		return lockProposalCommand(args[1:])
	}
	if len(args) > 0 && (args[0] == "archive-create" || args[0] == "release-pack-publish") {
		return reviewedZIPWriteCommand(args[0], args[1:])
	}
	if len(args) > 0 && (args[0] == "archive-pack-plan" || args[0] == "release-pack-plan") {
		return archivePackPlanCommand(args[0], args[1:])
	}
	if len(args) > 0 && args[0] == "release-verify" {
		return releaseVerifyCommand(args[1:])
	}
	if len(args) > 0 && args[0] == "release-publish" {
		return releasePublishCommand(args[1:])
	}
	if len(args) > 0 && args[0] == "release-ensure" {
		return releaseEnsureCommand(args[1:])
	}
	if len(args) > 0 && args[0] == "release-seed" {
		return releaseSeedCommand(args[1:])
	}
	if len(args) > 0 && args[0] == "release-seed-prepare" {
		return releaseSeedPrepareCommand(args[1:])
	}
	if len(args) > 0 && args[0] == "release-seed-lock" {
		return releaseSeedLockCommand(args[1:])
	}
	if len(args) > 0 && args[0] == "release-inventory" {
		return releaseInventoryCommand(args[1:])
	}
	if len(args) > 0 && (args[0] == "materialize-checkout" || args[0] == "materialize-archive") {
		return materializeReviewedCommand(args[0], args[1:])
	}
	if len(args) > 0 && (args[0] == "ref" || args[0] == "prepare-configured") {
		return configuredReviewedCommand(args[0], args[1:])
	}
	if len(args) > 0 && args[0] == "resolve" {
		return reviewedResolveCommand(args[1:])
	}
	if len(args) > 0 && args[0] == "release-upload" {
		return releaseUploadCommand(args[1:])
	}
	if len(args) > 0 && args[0] == "release-gc" {
		return releaseGCCommand(args[1:])
	}
	if len(args) > 0 && args[0] == "verify-release-tree" {
		return verifyReleaseTreeCommand(args[1:])
	}
	if len(args) > 0 && args[0] == "stage-release" {
		return releaseCASStageCommand(args[1:])
	}
	if len(args) > 0 && args[0] == "release-manifest" {
		return releaseCASManifestCommand(args[1:])
	}
	if len(args) > 0 && (args[0] == "verify-archive" || args[0] == "restore-archive" || args[0] == "ingest-archive") {
		return reviewedArchiveCommand(args[0], args[1:])
	}
	if len(args) > 0 && args[0] == "fetch" {
		return reviewedCheckoutCommand(args[1:])
	}
	if len(args) > 0 && args[0] == "restore-release" {
		return reviewedReleaseCommand(args[1:])
	}
	if len(args) > 0 && args[0] == "ingest-store" {
		return reviewedStoreIngestCommand(args[1:])
	}
	if len(args) > 0 && args[0] == "restore-store" {
		return reviewedStoreCommand(args[1:])
	}
	if len(args) > 0 && args[0] == "snapshot" {
		return reviewedSnapshotCommand(args[1:])
	}
	if len(args) == 3 && args[0] == "checkout" {
		return verifyReviewedCheckout(args[1], args[2])
	}
	if len(args) == 2 {
		switch args[0] {
		case "digest":
			digest, err := fingerprintDataTree(args[1])
			if err != nil {
				return err
			}
			fmt.Println(digest)
			return nil
		case "paths":
			names, err := reviewedTreePaths(args[1])
			if err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(names)
		}
	}
	return fmt.Errorf("usage: geosite-delta reviewed-tree digest|paths TREE, or checkout|fetch TREE REVISION")
}

func fingerprintObserve(config fingerprintConfig, filter, delta, mode string) (map[string]any, error) {
	if mode != "locked" && mode != "live" {
		return nil, fmt.Errorf("invalid input mode")
	}
	head, err := attributionGit("rev-parse", "HEAD")
	if err != nil {
		return nil, err
	}
	head = strings.TrimSpace(head)
	status, err := attributionGit("status", "--porcelain", "--untracked-files=no")
	if err != nil {
		return nil, err
	}
	if status != "" {
		return nil, fmt.Errorf("tracked build files changed")
	}
	inventory := map[string]any{}
	for _, source := range config.Sources {
		if _, exists := inventory[source.Name]; exists {
			return nil, fmt.Errorf("duplicate source name")
		}
		identity, err := fingerprintFile(source.Output)
		if err != nil {
			return nil, err
		}
		identity["tier"] = source.Tier
		identity["url_sha256"] = fingerprintSHA([]byte(source.URL))
		inventory[source.Name] = identity
	}
	rows, err := attributionTree(head)
	if err != nil {
		return nil, err
	}
	tree := "domain-list-community"
	revision := config.ArchivedRevision
	dataHash, err := fingerprintDataTree(tree)
	if err != nil {
		return nil, err
	}
	_, gitErr := os.Stat(filepath.Join(tree, ".git"))
	if mode == "locked" && os.IsNotExist(gitErr) {
		if !attributionOID.MatchString(revision) || config.ArchivedDigest != dataHash {
			return nil, fmt.Errorf("v2fly data archive fingerprint mismatch")
		}
	} else {
		if gitErr != nil {
			return nil, gitErr
		}
		if revision != "" || config.ArchivedDigest != "" {
			return nil, fmt.Errorf("archived revision supplied for Git checkout")
		}
		revision, err = attributionGit("-C", tree, "rev-parse", "HEAD")
		if err != nil {
			return nil, err
		}
		revision = strings.TrimSpace(revision)
	}
	policy := map[string]any{}
	for key, fallback := range map[string]string{"RU_APPROVED_MANIFEST": "data/v11-approved-effective-ru.txt", "LOCAL_RU_INPUT_FILE": "local/ru.txt", "LOCAL_BLOCK_INPUT_FILE": "local/block.txt"} {
		path, ok := os.LookupEnv(key)
		if !ok {
			path = fallback
		}
		identity, err := fingerprintFile(path)
		if err != nil {
			return nil, err
		}
		policy[key] = identity
	}
	filterIdentity, err := fingerprintFile(filter)
	if err != nil {
		return nil, err
	}
	deltaIdentity, err := fingerprintFile(delta)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	goEnv, err := exec.CommandContext(ctx, "go", "env", "-json", "GOVERSION", "GOOS", "GOARCH", "CGO_ENABLED", "GOFLAGS", "GOTOOLCHAIN", "GOWORK").Output()
	if err != nil {
		return nil, err
	}
	inputs := map[string]any{"schema": 1, "scope": "preprojection_dat_observation", "mode": mode, "tracked_projection": attributionProjection(rows), "v2fly_revision": revision, "v2fly_data_sha256": dataHash, "sources": inventory, "policy": policy, "minimum_ru": os.Getenv("MIN_RU_RULES"), "filter": filterIdentity, "comparator": deltaIdentity, "python": config.Python, "go": string(goEnv)}
	raw, err := fingerprintJSON(inputs)
	if err != nil {
		return nil, err
	}
	return map[string]any{"schema": 1, "commit": head, "fingerprint": fingerprintSHA(raw), "inputs": inputs, "authorization": false}, nil
}

// Build the observation config from the same inventory and reviewed lock as
// source preparation. Python's version remains an explicit observed input.
func configuredFingerprint(mode, python, lockPath, tree string, lookup func(string) (string, bool)) (fingerprintConfig, error) {
	if mode != "locked" && mode != "live" {
		return fingerprintConfig{}, fmt.Errorf("invalid input mode")
	}
	sources, err := configuredSources(lookup)
	if err != nil {
		return fingerprintConfig{}, err
	}
	for i := range sources {
		sources[i].Output = liveOutputPath(sources[i].Output)
	}
	config := fingerprintConfig{Sources: sources, Python: python}
	if mode == "locked" {
		_, err := os.Stat(filepath.Join(tree, ".git"))
		if os.IsNotExist(err) {
			raw, err := os.ReadFile(lockPath)
			if err != nil {
				return fingerprintConfig{}, err
			}
			if err := validateInputLock(bytes.NewReader(raw)); err != nil {
				return fingerprintConfig{}, err
			}
			lock, err := storeJSON(raw)
			if err != nil {
				return fingerprintConfig{}, err
			}
			row := lock["domain_list_community"].(map[string]any)
			config.ArchivedRevision = lockString(row, "revision")
			config.ArchivedDigest = lockString(row, "archive_tree_sha256")
		} else if err != nil {
			return fingerprintConfig{}, err
		}
	}
	return config, nil
}

func fingerprintCommand(args []string) error {
	var config fingerprintConfig
	if len(args) == 6 && args[0] == "configured" {
		var err error
		config, err = configuredFingerprint(args[3], args[5], "data/geosite-inputs.lock.json", "domain-list-community", os.LookupEnv)
		if err != nil {
			return err
		}
		args = args[1:5]
	} else {
		if len(args) != 4 {
			return fmt.Errorf("usage: geosite-delta fingerprint FILTER DELTA MODE OUTPUT < config.json, or fingerprint configured FILTER DELTA MODE OUTPUT PYTHON_VERSION")
		}
		if err := json.NewDecoder(os.Stdin).Decode(&config); err != nil {
			return err
		}
	}
	result, err := fingerprintObserve(config, args[0], args[1], args[2])
	if err != nil {
		return err
	}
	raw, err := fingerprintJSON(result)
	if err != nil {
		return err
	}
	var pretty bytes.Buffer
	if err = json.Indent(&pretty, raw, "", "  "); err != nil {
		return err
	}
	if err = os.WriteFile(args[3], append(pretty.Bytes(), '\n'), 0644); err != nil {
		return err
	}
	fmt.Println("Observed DAT-input fingerprint:", result["fingerprint"])
	return nil
}
