package release

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var deliveryRepo = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
var releaseOffsets = []int{0, 15, 45, 90}
var cdnOffsets = []int{0, 15, 45, 105, 195}

type deliveryEntry struct {
	Name string `json:"name"`
	SHA  string `json:"sha256"`
}

type deliveryJob struct {
	URL string
	SHA string
}

// Use the published DAT category contract, not the permissive asset-name pattern.
func deliveryInventory() map[string]bool {
	out := map[string]bool{
		"geosite_RU.dat": true, "geosite_RU.dat.sha256sum": false,
		"geosite_RU_categories.txt": false, "geosite_RU_hydra_appended_categories.txt": false,
		"geosite_RU_new_sources.txt": false, "geosite_srs.sha256sum": false,
		"geosite_mrs.sha256sum": false,
	}
	for _, category := range publishedCategoryNames {
		for _, format := range []string{"srs", "mrs"} {
			out["geosite_"+category+"."+format] = true
		}
	}
	return out
}

func deliveryManifest(path, expected string) ([]deliveryEntry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return deliveryManifestBytes(raw, expected)
}

func deliveryManifestBytes(raw []byte, expected string) ([]deliveryEntry, error) {
	if !liveSHA.MatchString(expected) || fingerprintSHA(raw) != expected {
		return nil, fmt.Errorf("sealed manifest hash mismatch")
	}
	inventory := deliveryInventory()
	seen := map[string]bool{}
	var entries []deliveryEntry
	// Match the legacy text-mode manifest reader for CRLF/CR.
	lines := strings.Split(strings.ReplaceAll(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\r", "\n"), "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	for _, line := range lines {
		sha, name, ok := strings.Cut(line, "  ")
		_, known := inventory[name]
		if !ok || !liveSHA.MatchString(sha) || !known || seen[name] {
			return nil, fmt.Errorf("invalid manifest entry")
		}
		seen[name] = true
		entries = append(entries, deliveryEntry{name, sha})
	}
	if len(entries) != 43 || len(entries) != len(inventory) {
		return nil, fmt.Errorf("unexpected release file count: %d", len(entries))
	}
	return entries, nil
}

func deliveryJobs(entries []deliveryEntry, repo string) (release, cdn []deliveryJob, err error) {
	if !deliveryRepo.MatchString(repo) {
		return nil, nil, fmt.Errorf("invalid repository")
	}
	inventory := deliveryInventory()
	for _, entry := range entries {
		release = append(release, deliveryJob{"https://github.com/" + repo + "/releases/download/latest-optimized/" + entry.Name, entry.SHA})
		if inventory[entry.Name] {
			cdn = append(cdn, deliveryJob{"https://cdn.jsdelivr.net/gh/" + repo + "@release/" + entry.Name, entry.SHA})
		}
	}
	if len(release) != 43 || len(cdn) != 37 {
		return nil, nil, fmt.Errorf("delivery contract changed")
	}
	return release, cdn, nil
}

func deliveryRawJobs(entries []deliveryEntry, repo string) ([]deliveryJob, error) {
	if !deliveryRepo.MatchString(repo) {
		return nil, fmt.Errorf("invalid repository")
	}
	inventory := deliveryInventory()
	var raw []deliveryJob
	for _, entry := range entries {
		if inventory[entry.Name] {
			raw = append(raw, deliveryJob{"https://raw.githubusercontent.com/" + repo + "/release/" + entry.Name, entry.SHA})
		}
	}
	if len(raw) != 37 {
		return nil, fmt.Errorf("delivery contract changed")
	}
	return raw, nil
}

// Keep the existing public curl transport and bounded deadlines. No credentials,
// local curl configuration, non-HTTPS redirect, or oversized response is needed.
func deliveryDownload(job deliveryJob) bool {
	dir, err := os.MkdirTemp("", "geosite-delivery-")
	if err != nil {
		fmt.Printf("Delivery unavailable: %s expected_sha256=%s error=%v\n", job.URL, job.SHA, err)
		return false
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "asset")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "curl", "--disable", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
		"--connect-timeout", "8", "--max-time", "15", "--max-filesize", "2097152", "-o", path, "--", job.URL)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		code := -1
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		}
		fmt.Printf("Delivery unavailable: %s expected_sha256=%s error=%v curl_exit=%d\n", job.URL, job.SHA, err, code)
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		fmt.Printf("Delivery unavailable: %s expected_sha256=%s error=%v\n", job.URL, job.SHA, err)
		return false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 2097153))
	if err != nil || len(data) > 2097152 {
		fmt.Printf("Delivery unavailable: %s expected_sha256=%s error=read or size limit\n", job.URL, job.SHA)
		return false
	}
	actual := fingerprintSHA(data)
	if actual != job.SHA {
		fmt.Printf("Delivery mismatch: %s expected_sha256=%s actual_sha256=%s\n", job.URL, job.SHA, actual)
		return false
	}
	return true
}

func deliveryParallel(jobs []deliveryJob, workers int, check func(deliveryJob) bool) []deliveryJob {
	results := make([]bool, len(jobs))
	queue := make(chan int)
	var wg sync.WaitGroup
	for range min(workers, len(jobs)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range queue {
				results[i] = check(jobs[i])
			}
		}()
	}
	for i := range jobs {
		queue <- i
	}
	close(queue)
	wg.Wait()
	var pending []deliveryJob
	for i, job := range jobs {
		if !results[i] {
			pending = append(pending, job)
		}
	}
	return pending
}

// Absolute offsets per channel, only failed assets retried, original order
// preserved for diagnostics. CDN repair is repeated on attempts 1, 3, and 4
// for assets that remain pending, with at most three targeted purge rounds.
func deliveryChannel(jobs []deliveryJob, offsets []int, check func(deliveryJob) bool,
	now func() time.Time, sleep func(time.Duration), channel string, repair func([]deliveryJob)) []deliveryJob {
	started := now()
	pending := jobs
	for i, offset := range offsets {
		if len(pending) == 0 {
			break
		}
		if delay := started.Add(time.Duration(offset) * time.Second).Sub(now()); delay > 0 {
			sleep(delay)
		}
		pending = deliveryParallel(pending, 16, check)
		fmt.Printf("Delivery %s attempt=%d offset=%ds: %d pending\n", channel, i+1, offset, len(pending))
		if (i == 0 || i == 2 || i == 3) && len(pending) > 0 && repair != nil {
			repair(pending)
		}
	}
	return pending
}

func deliveryPurge(job deliveryJob) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "curl", "--disable", "-fsS", "--proto", "=https",
		"--connect-timeout", "6", "--max-time", "12", "-o", os.DevNull, "--", job.URL).Run() == nil
}

func deliveryRepair(repo string, eligible, pending []deliveryJob, purge func(deliveryJob) bool) error {
	if !deliveryRepo.MatchString(repo) {
		return fmt.Errorf("invalid CDN repository")
	}
	prefix := "https://cdn.jsdelivr.net/gh/" + repo + "@release/"
	allowed := map[string]string{}
	inventory := deliveryInventory()
	for _, job := range eligible {
		name := strings.TrimPrefix(job.URL, prefix)
		if !strings.HasPrefix(job.URL, prefix) || !inventory[name] || !liveSHA.MatchString(job.SHA) {
			return fmt.Errorf("purge request outside sealed CDN inventory")
		}
		allowed[job.URL] = job.SHA
	}
	seen := map[string]bool{}
	var targets []deliveryJob
	for _, job := range pending {
		sha, ok := allowed[job.URL]
		if !ok || sha != job.SHA || seen[job.URL] {
			return fmt.Errorf("purge request outside sealed CDN inventory")
		}
		seen[job.URL] = true
		targets = append(targets, deliveryJob{"https://purge.jsdelivr.net/gh/" + repo + "@release/" + strings.TrimPrefix(job.URL, prefix), job.SHA})
	}
	failed := deliveryParallel(targets, 8, purge)
	fmt.Printf("CDN targeted purge requests: %d/%d accepted; verify bytes again\n", len(targets)-len(failed), len(targets))
	return nil
}

func deliveryVerify(entries []deliveryEntry, repo, summary string, repair bool, baseline map[string]string,
	check, purge func(deliveryJob) bool, now func() time.Time, sleep func(time.Duration)) error {
	release, cdn, err := deliveryJobs(entries, repo)
	if err != nil {
		return err
	}
	raw, err := deliveryRawJobs(entries, repo)
	if err != nil {
		return err
	}
	var repairPending func([]deliveryJob)
	var repairErr error
	if repair {
		eligible := map[deliveryJob]bool{}
		prefix := "https://cdn.jsdelivr.net/gh/" + repo + "@release/"
		for _, job := range cdn {
			if baseline == nil || baseline[strings.TrimPrefix(job.URL, prefix)] != job.SHA {
				eligible[job] = true
			}
		}
		repairPending = func(pending []deliveryJob) {
			var selected []deliveryJob
			for _, job := range pending {
				if eligible[job] {
					selected = append(selected, job)
				}
			}
			if len(selected) > 0 {
				repairErr = deliveryRepair(repo, cdn, selected, purge)
			}
		}
	}
	var releaseFailed, rawFailed []deliveryJob
	done := make(chan struct{})
	go func() {
		defer close(done)
		releaseFailed = deliveryChannel(release, releaseOffsets, check, now, sleep, "GitHub Releases", nil)
	}()
	rawDone := make(chan struct{})
	go func() {
		defer close(rawDone)
		rawFailed = deliveryChannel(raw, cdnOffsets, check, now, sleep, "GitHub Raw Release", nil)
	}()
	cdnFailed := deliveryChannel(cdn, cdnOffsets, check, now, sleep, "jsDelivr CDN", repairPending)
	<-done
	<-rawDone
	var report strings.Builder
	if len(releaseFailed) == 0 {
		originMessage := "GitHub Releases delivery verified: 43/43 GitHub Releases matched sealed SHA-256."
		fmt.Println(originMessage)
		fmt.Fprintln(&report, originMessage)
	} else {
		for _, job := range releaseFailed {
			message := "Delivery final failure: " + job.URL
			fmt.Println(message)
			fmt.Fprintln(&report, message)
		}
	}
	if len(rawFailed) > 0 {
		message := fmt.Sprintf("GitHub Raw cache lag warning: %d/37 raw.githubusercontent.com URLs still serving stale Fastly cache:", len(rawFailed))
		fmt.Println(message)
		fmt.Fprintln(&report, message)
		for _, job := range rawFailed {
			fmt.Println(" -", job.URL)
			fmt.Fprintln(&report, "-", job.URL)
		}
	} else if len(releaseFailed) == 0 {
		message := "GitHub Raw delivery verified: 37/37 raw.githubusercontent.com URLs matched sealed SHA-256."
		fmt.Println(message)
		fmt.Fprintln(&report, message)
	}
	if len(cdnFailed) > 0 {
		message := fmt.Sprintf("CDN cache lag warning: %d/37 jsDelivr URLs still serving stale cache after targeted purge:", len(cdnFailed))
		fmt.Println(message)
		fmt.Fprintln(&report, message)
	} else if len(releaseFailed) == 0 {
		message := "CDN delivery verified: 37/37 jsDelivr URLs matched sealed SHA-256."
		fmt.Println(message)
		fmt.Fprintln(&report, message)
	}
	for _, job := range cdnFailed {
		fmt.Println(" -", job.URL)
		fmt.Fprintln(&report, "-", job.URL)
	}
	if err := deliveryAppend(summary, report.String()); err != nil {
		return err
	}
	if len(releaseFailed) > 0 || repairErr != nil {
		if repairErr != nil {
			message := "Delivery final failure: " + repairErr.Error()
			fmt.Println(message)
			if err := deliveryAppend(summary, message+"\n"); err != nil {
				return err
			}
		}
		return fmt.Errorf("incomplete origin delivery verification")
	}
	return nil
}

func deliveryAppend(path, value string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0644)
	if err != nil {
		return err
	}
	_, err = f.WriteString(value)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

type deliveryRelease struct {
	Tag        string `json:"tag_name"`
	Draft      *bool  `json:"draft"`
	Prerelease *bool  `json:"prerelease"`
	Assets     []struct {
		Name   string `json:"name"`
		Digest string `json:"digest"`
	} `json:"assets"`
}

func deliveryDigests(release deliveryRelease, tag string) map[string]string {
	if release.Tag != tag || release.Draft == nil || *release.Draft || release.Prerelease == nil || *release.Prerelease {
		return nil
	}
	digests := map[string]string{}
	for _, asset := range release.Assets {
		if _, exists := digests[asset.Name]; exists || asset.Name == "" {
			return nil
		}
		digests[asset.Name] = asset.Digest
	}
	return digests
}

func deliveryAssetsMatch(entries []deliveryEntry, release deliveryRelease) bool {
	digests := deliveryDigests(release, "latest-optimized")
	if len(digests) != len(entries) {
		return false
	}
	for _, entry := range entries {
		if digests[entry.Name] != "sha256:"+entry.SHA {
			return false
		}
	}
	return true
}

func deliveryDAT(entries []deliveryEntry) string {
	for _, entry := range entries {
		if entry.Name == "geosite_RU.dat" {
			return entry.SHA
		}
	}
	return ""
}

func deliveryNumberedReady(entries []deliveryEntry, release deliveryRelease, tag, pinned string) bool {
	if !numberedTag.MatchString(tag) || !liveSHA.MatchString(pinned) {
		return false
	}
	digests := deliveryDigests(release, tag)
	if digests["geosite_RU.dat"] != "sha256:"+pinned {
		return false
	}
	if deliveryDAT(entries) == pinned {
		for _, entry := range entries {
			if digests[entry.Name] != "sha256:"+entry.SHA {
				return false
			}
		}
	}
	return true
}

func deliveryGH(path string, value any) error {
	raw, err := runGHAPI(context.Background(), path)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, value)
}

// No-op must prove all bytes, any numbered obligation, and the exact main anchor.
func deliveryIdentical(entries []deliveryEntry, repo, rolling, tag, pinned, head string, rollingOnly bool,
	api func(string, any) error, check func(deliveryJob) bool) (bool, error) {
	releaseJobs, cdnJobs, err := deliveryJobs(entries, repo)
	if err != nil {
		return false, err
	}
	var release deliveryRelease
	if err := api("repos/"+repo+"/releases/tags/latest-optimized", &release); err != nil {
		return false, err
	}
	if deliveryDAT(entries) != rolling || !deliveryAssetsMatch(entries, release) {
		return false, nil
	}
	failed := deliveryChannel(releaseJobs, []int{0}, check, time.Now, time.Sleep, "GitHub Releases", nil)
	failed = append(failed, deliveryChannel(cdnJobs, []int{0}, check, time.Now, time.Sleep, "jsDelivr CDN", nil)...)
	fmt.Printf("No-op delivery check: %d/80\n", 80-len(failed))
	if len(failed) > 0 {
		return false, nil
	}
	if !rollingOnly && tag != "" {
		if !numberedTag.MatchString(tag) {
			return false, nil
		}
		var numbered deliveryRelease
		if err := api("repos/"+repo+"/releases/tags/"+tag, &numbered); err != nil {
			return false, err
		}
		if !deliveryNumberedReady(entries, numbered, tag, pinned) {
			return false, nil
		}
	}
	var main struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := api("repos/"+repo+"/git/ref/heads/main", &main); err != nil {
		return false, err
	}
	return head != "" && main.Object.SHA == head, nil
}

func deliveryTrustedRepair() bool {
	event := os.Getenv("GITHUB_EVENT_NAME")
	return os.Getenv("GITHUB_REF") == "refs/heads/main" && (event == "push" || event == "schedule" || event == "workflow_dispatch")
}

func deliveryCommand(args []string) error {
	if len(args) > 0 && args[0] == "seal" {
		if len(args) != 2 {
			return fmt.Errorf("delivery seal DIR")
		}
		dat, seal, err := releaseLocalSeal(args[1])
		if err != nil {
			return err
		}
		fmt.Printf("candidate_sha=%s\nmanifest_sha=%s\n", dat, seal)
		return nil
	}
	if len(args) > 0 && args[0] == "stage" {
		if len(args) != 4 {
			return fmt.Errorf("delivery stage ROOT OUTPUT EXPECTED_DAT_SHA")
		}
		sha, err := releaseStageSeal(args[1], args[2], args[3])
		if err != nil {
			return err
		}
		fmt.Println(sha)
		return nil
	}
	if len(args) > 0 && args[0] == "publish" {
		return deliveryPublishCommand(args[1:])
	}
	if len(args) < 3 {
		return fmt.Errorf("delivery requires manifest/verify/identity SEAL SHA")
	}
	entries, err := deliveryManifest(args[1], args[2])
	if err != nil {
		return err
	}
	switch args[0] {
	case "manifest":
		if len(args) != 3 {
			return fmt.Errorf("unexpected manifest arguments")
		}
		return json.NewEncoder(os.Stdout).Encode(entries)
	case "identity":
		if len(args) != 3 {
			return fmt.Errorf("unexpected identity arguments")
		}
		same, err := deliveryIdentical(entries, os.Getenv("GITHUB_REPOSITORY"), os.Getenv("ROLLING_SHA"),
			os.Getenv("NUMBERED_RELEASE"), os.Getenv("NUMBERED_DAT_SHA"), os.Getenv("GITHUB_SHA"),
			os.Getenv("GEOSITE_ROLLING_ONLY") == "true", deliveryGH, deliveryDownload)
		if err != nil {
			fmt.Println("No-op not established; use normal publication lane:", err)
			same = false
		}
		if err := deliveryAppend(os.Getenv("GITHUB_OUTPUT"), fmt.Sprintf("identical=%t\n", same)); err != nil {
			return err
		}
		if same {
			return deliveryAppend(os.Getenv("GITHUB_STEP_SUMMARY"), "### No-op: all 43 release assets and 37 CDN downloads match; publication skipped.\n")
		}
		return nil
	case "verify":
		if len(args) != 5 && len(args) != 6 && len(args) != 7 {
			return fmt.Errorf("delivery verify SEAL SHA REPO SUMMARY [--repair-cdn [--repair-baseline]]")
		}
		repair := len(args) >= 6
		if repair && (args[5] != "--repair-cdn" || !deliveryTrustedRepair()) {
			return fmt.Errorf("CDN repair requires a trusted main production run")
		}
		var baseline map[string]string
		if len(args) == 7 {
			if args[6] != "--repair-baseline" {
				return fmt.Errorf("invalid repair baseline argument")
			}
			raw, err := io.ReadAll(io.LimitReader(os.Stdin, 65537))
			if err != nil || len(raw) > 65536 || json.Unmarshal(raw, &baseline) != nil || baseline == nil {
				return fmt.Errorf("invalid repair baseline")
			}
		}
		return deliveryVerify(entries, args[3], args[4], repair, baseline, deliveryDownload, deliveryPurge, time.Now, time.Sleep)
	default:
		return fmt.Errorf("unknown delivery command")
	}
}
