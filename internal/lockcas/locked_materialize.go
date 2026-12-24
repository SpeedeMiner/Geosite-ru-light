package lockcas

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

type lockedPayload struct {
	Name, Output, URL, Repository, Revision, SHA256 string
	Size                                            int64
}

type lockedMaterializeConfig struct {
	Sources                                       []lockedPayload
	WorkDir, Snapshot, Method, Report, ReportJSON string
}

var lockedOutput = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]+\.(dat|txt)$`)
var lockedRevision = regexp.MustCompile(`^[0-9a-f]{40}$`)

func lockedMaterialize(c lockedMaterializeConfig, download func(string, string, int64) error, probe func(string) int) error {
	names, outputs := map[string]bool{}, map[string]bool{}
	if len(c.Sources) == 0 || c.Report == "" {
		return fmt.Errorf("empty locked input configuration")
	}
	for _, s := range c.Sources {
		if !liveName.MatchString(s.Name) || !lockedOutput.MatchString(s.Output) || names[s.Name] || outputs[s.Output] || !liveRepo.MatchString(s.Repository) || !lockedRevision.MatchString(s.Revision) || !liveSHA.MatchString(s.SHA256) || s.Size <= 0 || s.Size > liveMaxBytes {
			return fmt.Errorf("invalid or duplicate locked input")
		}
		names[s.Name], outputs[s.Output] = true, true
	}
	if c.Method == "" {
		c.Method = "pinned_upstream"
		if c.Snapshot != "" {
			c.Method = "local_snapshot"
		}
	}
	if c.Method != "pinned_upstream" && c.Method != "local_snapshot" && c.Method != "durable_storage" {
		return fmt.Errorf("invalid locked fetch method")
	}
	workDir := c.WorkDir
	if workDir == "" {
		workDir = "."
	}
	stage, err := os.MkdirTemp(workDir, ".geosite-locked-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	var mu sync.Mutex
	diagnostic := func(s lockedPayload, reason string) error {
		raw, err := json.Marshal(map[string]any{"schema": 1, "mode": "locked", "source": s.Name, "revision": s.Revision, "expected_digest": s.SHA256, "fetch_method": c.Method, "failure_reason": reason})
		if err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		fmt.Println("GEOSITE_INPUT_DIAGNOSTIC " + string(raw))
		if path := os.Getenv("GEOSITE_INPUT_DIAGNOSTICS"); path != "" {
			return liveAppend(path, string(raw)+"\n")
		}
		return nil
	}
	retrieve := func(s lockedPayload) error {
		dest := filepath.Join(stage, s.Output)
		if c.Snapshot != "" {
			source := filepath.Join(c.Snapshot, s.Output)
			info, err := os.Lstat(source)
			if err != nil || !info.Mode().IsRegular() {
				return fmt.Errorf("%s: missing snapshot payload", s.Name)
			}
			if info.Size() != s.Size {
				return fmt.Errorf("%s: snapshot size mismatch", s.Name)
			}
			if err := liveCopy(source, dest); err != nil {
				return err
			}
		} else if err := download(s.URL, dest, s.Size); err != nil {
			return err
		}
		info, err := os.Lstat(dest)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() != s.Size {
			return fmt.Errorf("%s: locked bytes mismatch", s.Name)
		}
		sha, err := liveHash(dest)
		if err != nil {
			return err
		}
		if sha != s.SHA256 {
			return fmt.Errorf("%s: locked bytes mismatch", s.Name)
		}
		return nil
	}
	errs := make([]error, len(c.Sources))
	sem := make(chan struct{}, 5)
	var wg sync.WaitGroup
	for i, s := range c.Sources {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			err := retrieve(s)
			reason := "verified"
			if err != nil {
				reason = liveFailureReason(err, s.Repository, probe)
			}
			if diagErr := diagnostic(s, reason); diagErr != nil {
				err = diagErr
			}
			errs[i] = err
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	for _, s := range c.Sources {
		if err := os.Rename(filepath.Join(stage, s.Output), filepath.Join(workDir, s.Output)); err != nil {
			return err
		}
	}
	reportPath := c.Report
	if !filepath.IsAbs(reportPath) {
		reportPath = filepath.Join(workDir, reportPath)
	}
	return os.WriteFile(reportPath, []byte(c.ReportJSON), 0644)
}

func LockedMaterializeCommand(args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("usage: geosite-delta locked-materialize < validated-config.json")
	}
	var c lockedMaterializeConfig
	if err := json.NewDecoder(os.Stdin).Decode(&c); err != nil {
		return err
	}
	return lockedMaterialize(c, liveCurlLimit, livePublicStatus)
}

// Use the validated lock inventory, not live environment overrides, for
// parking audit and offline replay. Both share the resolver's payload path.
func reviewedMaterializeConfig(lock map[string]any, report string) lockedMaterializeConfig {
	c := lockedMaterializeConfig{Report: "geosite_RU_inputs.json", ReportJSON: report}
	for _, v := range lock["sources"].([]any) {
		row := v.(map[string]any)
		c.Sources = append(c.Sources, lockedPayload{Name: LockString(row, "name"), Output: LockString(row, "output"), URL: LockString(row, "url"), Repository: LockString(row, "repository"), Revision: LockString(row, "revision"), SHA256: LockString(row, "sha256"), Size: lockInt(row, "size")})
	}
	return c
}

// Materialize into a workspace whose compiler tree is already present.
// Checkout admission and archive replay intentionally do not fall back to
// another backend, even when a snapshot is missing or corrupt.
func materializeReviewedExisting(raw []byte, snapshot string) error {
	return MaterializeReviewedExistingInDir(".", raw, snapshot)
}

func MaterializeReviewedExistingInDir(dir string, raw []byte, snapshot string) error {
	if err := ValidateInputLock(bytes.NewReader(raw)); err != nil {
		return err
	}
	lock, err := StoreJSON(raw)
	if err != nil {
		return err
	}
	tree := lock["domain_list_community"].(map[string]any)
	localTree := filepath.Join(dir, "domain-list-community")
	if snapshot == "" {
		if err := VerifyReviewedCheckout(localTree, LockString(tree, "revision")); err != nil {
			return err
		}
	} else if err := VerifyReviewedSnapshot(snapshot, raw); err != nil {
		return err
	}
	digest, err := FingerprintDataTree(localTree)
	if err != nil {
		return snapshotError("", "archive_invalid", "invalid v2fly archive tree")
	}
	if digest != LockString(tree, "archive_tree_sha256") {
		return snapshotError("", "checksum_mismatch", "v2fly data archive fingerprint mismatch")
	}
	var report bytes.Buffer
	if err := json.Indent(&report, bytes.TrimSpace(raw), "", "  "); err != nil {
		return err
	}
	report.WriteByte('\n')
	c := reviewedMaterializeConfig(lock, report.String())
	c.WorkDir = dir
	if snapshot != "" {
		c.Snapshot = filepath.Join(snapshot, "inputs")
	}
	return lockedMaterialize(c, liveCurlLimit, livePublicStatus)
}

func materializeReviewedCommand(mode string, args []string) error {
	if (mode == "materialize-checkout" && len(args) != 0) ||
		(mode == "materialize-archive" && (len(args) != 1 || args[0] == "")) {
		return fmt.Errorf("usage: geosite-delta reviewed-tree materialize-checkout | materialize-archive SNAPSHOT")
	}
	raw, err := os.ReadFile("data/geosite-inputs.lock.json")
	if err != nil {
		return err
	}
	var snapshot string
	if len(args) == 1 {
		snapshot = args[0]
	}
	return materializeReviewedExisting(raw, snapshot)
}
