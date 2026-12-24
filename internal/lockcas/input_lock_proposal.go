package lockcas

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Proposal serialization preserves the reviewed schema's canonical field order.
// It does not authorize changes to the reviewed lock or to rolling publication.
type proposalAsset struct {
	ID     int64  `json:"id"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
	Tag    string `json:"tag"`
}
type proposalSource struct {
	Name       string         `json:"name"`
	Output     string         `json:"output"`
	Repository string         `json:"repository"`
	Revision   string         `json:"revision"`
	Asset      *proposalAsset `json:"asset"`
	URL        string         `json:"url"`
	SHA        string         `json:"sha256"`
	Size       int64          `json:"size"`
}
type proposalTree struct {
	Repository string `json:"repository"`
	Revision   string `json:"revision"`
	SHA        string `json:"archive_tree_sha256,omitempty"`
}
type proposalLock struct {
	Schema  int              `json:"schema"`
	Tree    proposalTree     `json:"domain_list_community"`
	Sources []proposalSource `json:"sources"`
}

var proposalRawRefs = map[string]string{"runetfreedom": "release", "grimbird": "main", "mvrvntn": "release", "davoyan": "main", "w1zardz": "master", "kyoresuas": "release"}
var proposalReleases = map[string]bool{"hydra": true, "yularzhi": true, "kirill": true}

type proposalRequest func(string) (map[string]any, error)
type proposalDownload func(string, string, int64) error

func readProposalLock(raw []byte) (proposalLock, error) {
	var lock proposalLock
	if err := ValidateInputLock(bytes.NewReader(raw)); err != nil {
		return lock, err
	}
	// Do not silently drop metadata from a schema we do not understand.
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&lock); err != nil {
		return lock, err
	}
	if err := proposalRegistry(lock.Sources); err != nil {
		return lock, err
	}
	return lock, nil
}
func proposalRegistry(rows []proposalSource) error {
	if len(rows) != len(proposalRawRefs)+len(proposalReleases) {
		return fmt.Errorf("source registry differs from reviewed lock")
	}
	seen := map[string]bool{}
	for _, row := range rows {
		if seen[row.Name] || (proposalRawRefs[row.Name] == "" && !proposalReleases[row.Name]) {
			return fmt.Errorf("source registry differs from reviewed lock")
		}
		seen[row.Name] = true
		if (row.Asset == nil) != (proposalRawRefs[row.Name] != "") {
			return fmt.Errorf("source kind changed: %s", row.Name)
		}
	}
	return nil
}
func proposalAPI(endpoint string) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "gh", "api", "--method", "GET", endpoint)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(pipe, storeMaxManifest+1))
	if readErr != nil || len(raw) > storeMaxManifest {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("oversized or unreadable GitHub metadata")
	}
	if err := cmd.Wait(); err != nil {
		return nil, err
	}
	return StoreJSON(raw)
}
func proposalFetch(address, dest string, limit int64) error {
	ctx, cancel := context.WithTimeout(context.Background(), 70*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "curl", "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "10", "--max-time", "60", "--max-filesize", strconv.FormatInt(limit, 10), "-o", dest, "--", address).Run()
}
func proposalCommit(repo, ref string, request proposalRequest) (string, error) {
	obj, err := request("repos/" + repo + "/commits/" + url.PathEscape(ref))
	if err != nil {
		return "", err
	}
	sha := LockString(obj, "sha")
	if !lockedRevision.MatchString(sha) {
		return "", fmt.Errorf("invalid source commit")
	}
	return sha, nil
}
func proposalRelease(row proposalSource, request proposalRequest) (proposalSource, error) {
	obj, err := request("repos/" + row.Repository + "/releases/latest")
	if err != nil {
		return row, err
	}
	tag := LockString(obj, "tag_name")
	if !lockPathPart.MatchString(tag) || tag == "." || tag == ".." || tag == "latest" || obj["draft"] != false || obj["prerelease"] != false {
		return row, fmt.Errorf("invalid release tag")
	}
	filename := filepath.Base(row.URL)
	var asset map[string]any
	assets, _ := obj["assets"].([]any)
	for _, value := range assets {
		candidate, ok := value.(map[string]any)
		if !ok {
			return row, fmt.Errorf("invalid release asset")
		}
		if LockString(candidate, "name") == filename {
			if asset != nil {
				return row, fmt.Errorf("missing or duplicate release asset")
			}
			asset = candidate
		}
	}
	if asset == nil {
		return row, fmt.Errorf("missing or duplicate release asset")
	}
	address := "https://github.com/" + row.Repository + "/releases/download/" + tag + "/" + filename
	id, size, digest := lockInt(asset, "id"), lockInt(asset, "size"), LockString(asset, "digest")
	if id <= 0 || size <= 0 || size > liveMaxBytes || !strings.HasPrefix(digest, "sha256:") || !liveSHA.MatchString(strings.TrimPrefix(digest, "sha256:")) || asset["state"] != "uploaded" || !strings.EqualFold(LockString(asset, "browser_download_url"), address) {
		return row, fmt.Errorf("unverifiable release asset")
	}
	revision, err := proposalCommit(row.Repository, tag, request)
	if err != nil {
		return row, err
	}
	row.Revision, row.URL, row.SHA, row.Size = revision, address, strings.TrimPrefix(digest, "sha256:"), size
	row.Asset = &proposalAsset{id, digest, size, tag}
	return row, nil
}
func proposalPayload(path string, limit int64) (int64, string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, "", err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return 0, "", fmt.Errorf("invalid downloaded size")
	}
	sha, err := liveHash(path)
	return info.Size(), sha, err
}
func proposeSource(old proposalSource, work string, request proposalRequest, fetch proposalDownload) (proposalSource, error) {
	row := old
	dest := filepath.Join(work, row.Output)
	if ref := proposalRawRefs[row.Name]; ref != "" {
		prefix := "https://raw.githubusercontent.com/" + row.Repository + "/" + row.Revision + "/"
		if row.Asset != nil || !strings.HasPrefix(row.URL, prefix) {
			return row, fmt.Errorf("unexpected old raw source URL or kind")
		}
		revision, err := proposalCommit(row.Repository, ref, request)
		if err != nil {
			return row, err
		}
		row.URL, row.Revision = "https://raw.githubusercontent.com/"+row.Repository+"/"+revision+"/"+strings.TrimPrefix(row.URL, prefix), revision
		if err := fetch(row.URL, dest, liveMaxBytes); err != nil {
			return row, err
		}
		row.Size, row.SHA, err = proposalPayload(dest, liveMaxBytes)
		if err != nil {
			return row, err
		}
		if row.Name == "runetfreedom" {
			sidecar := filepath.Join(work, "runetfreedom.sha256")
			if err := fetch(row.URL+".sha256sum", sidecar, 4096); err != nil {
				return row, err
			}
			if _, _, err := proposalPayload(sidecar, 4096); err != nil {
				return row, err
			}
			raw, err := os.ReadFile(sidecar)
			if err != nil {
				return row, err
			}
			fields := strings.Fields(string(raw))
			if len(fields) == 0 || fields[0] != row.SHA {
				return row, fmt.Errorf("pinned runetfreedom checksum mismatch")
			}
		}
	} else {
		if !proposalReleases[row.Name] || row.Asset == nil {
			return row, fmt.Errorf("unknown source kind")
		}
		candidate, err := proposalRelease(row, request)
		if err != nil {
			return row, err
		}
		if err := fetch(candidate.URL, dest, candidate.Size); err != nil {
			return row, err
		}
		size, sha, err := proposalPayload(dest, candidate.Size)
		if err != nil || size != candidate.Size || sha != candidate.SHA {
			return row, fmt.Errorf("release bytes do not match asset metadata")
		}
		again, err := proposalRelease(row, request)
		if err != nil {
			return row, err
		}
		if !reflect.DeepEqual(candidate, again) {
			return row, fmt.Errorf("release metadata moved during observation")
		}
		row = candidate
	}
	return row, nil
}
func proposalCheckout(tree, revision string) (string, error) {
	if err := VerifyReviewedCheckout(tree, revision); err != nil {
		return "", err
	}
	status, err := attributionGit("-C", tree, "status", "--porcelain", "--untracked-files=all", "--ignored", "--", "LICENSE", "data")
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(status) != "" {
		return "", fmt.Errorf("dirty v2fly source")
	}
	return FingerprintDataTree(tree)
}
func proposeLock(old proposalLock, work, tree, revision string, checkout func(string, string) (string, error), request proposalRequest, fetch proposalDownload) (proposalLock, error) {
	if err := proposalRegistry(old.Sources); err != nil {
		return old, err
	}
	if !lockedRevision.MatchString(revision) {
		return old, fmt.Errorf("invalid v2fly revision")
	}
	newLock := old
	newLock.Tree.Revision = revision
	sha, err := checkout(tree, revision)
	if err != nil {
		return old, err
	}
	newLock.Tree.SHA = sha
	newLock.Sources = make([]proposalSource, len(old.Sources))
	failures := make([]error, len(old.Sources))
	var wg sync.WaitGroup
	slots := make(chan struct{}, 3)
	for i, row := range old.Sources {
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			newLock.Sources[i], failures[i] = proposeSource(row, work, request, fetch)
		}()
	}
	wg.Wait()
	var total int64
	for i, row := range newLock.Sources {
		if failures[i] != nil {
			return old, fmt.Errorf("%s: %w", old.Sources[i].Name, failures[i])
		}
		total += row.Size
	}
	if total > 256*1024*1024 {
		return old, fmt.Errorf("proposal payload limit exceeded")
	}
	again, err := checkout(tree, revision)
	if err != nil {
		return old, err
	}
	if again != sha {
		return old, fmt.Errorf("v2fly data changed during observation")
	}
	return newLock, nil
}
func proposalTreeReport(tree proposalTree) map[string]any {
	result := map[string]any{"repository": tree.Repository, "revision": tree.Revision}
	if tree.SHA != "" {
		result["archive_tree_sha256"] = tree.SHA
	}
	return result
}

func proposalReport(old, newLock proposalLock, oldSHA, newSHA string, now time.Time, durable bool) (map[string]any, error) {
	if len(old.Sources) != len(newLock.Sources) {
		return nil, fmt.Errorf("unexpected source identity change")
	}
	changes := make([]map[string]any, 0, len(old.Sources))
	for i, a := range old.Sources {
		b := newLock.Sources[i]
		if a.Name != b.Name || a.Repository != b.Repository || a.Output != b.Output {
			return nil, fmt.Errorf("unexpected source identity change")
		}
		changes = append(changes, map[string]any{"name": a.Name, "changed": !reflect.DeepEqual(a, b), "bytes_changed": a.SHA != b.SHA, "old_revision": a.Revision, "new_revision": b.Revision, "old_sha256": a.SHA, "new_sha256": b.SHA, "old_size": a.Size, "new_size": b.Size})
	}
	layout := "2006-01-02T15:04:05.000000+00:00"
	if now.Nanosecond()/1000 == 0 {
		layout = "2006-01-02T15:04:05+00:00"
	}
	return map[string]any{"schema_version": 1, "observed_at": now.UTC().Format(layout), "reviewed_lock_sha256": oldSHA, "proposed_lock_sha256": newSHA, "v2fly_before": proposalTreeReport(old.Tree), "v2fly_after": proposalTreeReport(newLock.Tree), "sources": changes, "authorization": false, "semantic_gate_verified": false, "offline_recovery_verified": false, "durable_snapshot_verified": durable, "baseline_change_requires_review": true, "rolling_publication_gate_effect": "none"}, nil
}
func proposalJSON(value any) ([]byte, error) {
	raw, err := json.MarshalIndent(value, "", "  ")
	return append(raw, '\n'), err
}

// Only an exact-lock miss permits an unverified proposal. Corruption or
// unavailable transport is not evidence that a durable snapshot is absent.
func proposalDurableReadback(store string, release bool, output string, candidate []byte) (bool, error) {
	var err error
	if store != "" {
		err = RestoreReviewedStore(store, output, candidate)
	} else if release {
		err = restoreReviewedRelease(output, candidate, liveCurlLimit)
	} else {
		return false, nil
	}
	if err != nil {
		var missing storeMissing
		if errors.As(err, &missing) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func proposalSummary(out io.Writer, report map[string]any) error {
	var b strings.Builder
	b.WriteString("### Source lock proposal — review only\n| Source | Pin changed | Bytes changed |\n|---|---|---|\n")
	pyBool := func(v any) string {
		if v == true {
			return "True"
		}
		return "False"
	}
	for _, row := range report["sources"].([]map[string]any) {
		fmt.Fprintf(&b, "| %s | %s | %s |\n", row["name"], pyBool(row["changed"]), pyBool(row["bytes_changed"]))
	}
	b.WriteString("\nThis is a proposal for the reproducibility baseline, not a rolling release gate. Normal scheduled publication remains automatic under existing checks.\n")
	_, err := io.WriteString(out, b.String())
	return err
}

func lockProposalCommand(args []string) error {
	flags := flag.NewFlagSet("lock-proposal", flag.ContinueOnError)
	lockPath := flags.String("lock", "data/geosite-inputs.lock.json", "reviewed lock")
	tree := flags.String("tree", "", "isolated v2fly checkout")
	output := flags.String("output", "", "new proposal directory")
	summary := flags.String("summary", "", "append existing workflow summary")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *tree == "" || *output == "" || flags.NArg() != 0 {
		return fmt.Errorf("lock-proposal requires --tree and --output")
	}
	if err := StoreDestinationAbsent(*output); err != nil {
		return err
	}
	raw, err := os.ReadFile(*lockPath)
	if err != nil {
		return err
	}
	old, err := readProposalLock(raw)
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "geosite-lock-proposal-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	head, err := attributionGit("-C", *tree, "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	proposed, err := proposeLock(old, work, *tree, strings.TrimSpace(head), proposalCheckout, proposalAPI, proposalFetch)
	if err != nil {
		return err
	}
	candidate, err := proposalJSON(proposed)
	if err != nil {
		return err
	}
	checked, err := readProposalLock(candidate)
	if err != nil || !reflect.DeepEqual(proposed, checked) {
		return fmt.Errorf("proposed lock did not validate")
	}
	current, err := os.ReadFile(*lockPath)
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, current) {
		return fmt.Errorf("reviewed lock changed during observation")
	}
	durable, err := proposalDurableReadback(os.Getenv("GEOSITE_DURABLE_INPUT_DIR"), os.Getenv("GEOSITE_RELEASE_CAS") == "true", filepath.Join(work, "durable-readback"), candidate)
	if err != nil {
		return err
	}
	report, err := proposalReport(old, proposed, fingerprintSHA(raw), fingerprintSHA(candidate), time.Now(), durable)
	if err != nil {
		return err
	}
	reportRaw, err := proposalJSON(report)
	if err != nil {
		return err
	}
	// Stage both files before publication; never leave a candidate without its observation.
	stage, err := os.MkdirTemp(filepath.Dir(*output), ".lock-proposal-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err := os.WriteFile(filepath.Join(stage, "proposed-lock.json"), candidate, 0644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(stage, "proposal-report.json"), reportRaw, 0644); err != nil {
		return err
	}
	if err := StoreDestinationAbsent(*output); err != nil {
		return err
	}
	if err := os.Rename(stage, *output); err != nil {
		return err
	}
	if *summary != "" {
		f, err := os.OpenFile(*summary, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0644)
		if err != nil {
			return err
		}
		err = proposalSummary(f, report)
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	fmt.Println("SOURCE_LOCK_PROPOSAL baseline_only=true rolling_gate_effect=none authorization=false")
	return nil
}
