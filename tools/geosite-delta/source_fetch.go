package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const liveTTL = 21 * 86400
const liveMaxBytes = 128 * 1024 * 1024

type liveSource struct {
	Name, URL, Output, Repository, Revision, SHA256 string
	Tier                                            int
}
type liveConfig struct {
	Sources     []liveSource
	RunetSHAURL string
}
type liveSnapshot struct {
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	FetchedAt *int64 `json:"fetched_at"`
}
type liveResult struct {
	status, sha, warning string
	fetched              int64
}
type liveDownload func(string, string) error
type liveTransferError struct{ exit, status int }

func (e liveTransferError) Error() string {
	return fmt.Sprintf("curl exit=%d HTTP=%d", e.exit, e.status)
}

var liveSHA = regexp.MustCompile(`^[a-f0-9]{64}$`)
var liveRepo = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
var liveName = regexp.MustCompile(`^[a-z0-9-]+$`)

// Preserve the existing HTTPS-only curl transport, retries and timeouts.
func liveCurl(url, dest string) error {
	return liveCurlLimit(url, dest, liveMaxBytes)
}
func liveCurlLimit(url, dest string, maxBytes int64) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "curl", "-q", "-fsSL", "--connect-timeout", "15", "--max-time", "120", "--retry", "2", "--retry-delay", "2", "--retry-max-time", "160", "--retry-all-errors", "--max-filesize", strconv.FormatInt(maxBytes, 10), "-o", dest, "--proto", "=https", "--proto-redir", "=https", "-w", "%{http_code}", "--", url).Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			status := 0
			if len(out) >= 3 {
				status, _ = strconv.Atoi(string(out[len(out)-3:]))
			}
			return liveTransferError{exit.ExitCode(), status}
		}
		return err
	}
	info, err := os.Stat(dest)
	if err != nil {
		return err
	}
	if info.Size() == 0 {
		return fmt.Errorf("empty response")
	}
	return nil
}
func livePublicStatus(repo string) int {
	return livePublicAPIStatus("repos/" + repo)
}

func livePublicAPIStatus(path string) int {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "curl", "-q", "-sS", "--proto", "=https", "--connect-timeout", "5", "--max-time", "10", "-o", os.DevNull, "-w", "%{http_code}", "--", "https://api.github.com/"+path).Output()
	if err != nil || len(out) != 3 {
		return 0
	}
	n, _ := strconv.Atoi(string(out))
	return n
}
func liveFailureReason(err error, repo string, probe func(string) int) string {
	var transfer liveTransferError
	if errors.As(err, &transfer) {
		if transfer.status == 404 {
			if liveRepo.MatchString(repo) && probe(repo) == 404 {
				return "upstream_unavailable"
			}
			return "http_404"
		}
		if transfer.status == 0 {
			return "network_failure"
		}
		return "http_failure"
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "mismatch") && (strings.Contains(msg, "sha") || strings.Contains(msg, "bytes") || strings.Contains(msg, "size") || strings.Contains(msg, "fingerprint")) {
		return "checksum_mismatch"
	}
	if errors.Is(err, os.ErrNotExist) || strings.Contains(msg, "missing") {
		return "snapshot_missing"
	}
	var pathErr *os.PathError
	var execErr *exec.Error
	if errors.As(err, &pathErr) || errors.As(err, &execErr) {
		return "network_failure"
	}
	return "archive_invalid"
}
func liveHash(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > liveMaxBytes {
		return "", fmt.Errorf("empty or oversized response")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > liveMaxBytes {
		return "", fmt.Errorf("empty or oversized response")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, liveMaxBytes+1))
	if err != nil {
		return "", err
	}
	if n != info.Size() {
		return "", fmt.Errorf("input size mismatch")
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}
func liveCopy(source, dest string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dest)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, io.LimitReader(in, liveMaxBytes+1))
	closeErr := out.Close()
	if err != nil {
		return err
	}
	return closeErr
}
func liveRestore(s liveSource, cache string, now int64, dest string) (string, int64, error) {
	dir := filepath.Join(cache, s.Name)
	raw, err := os.ReadFile(filepath.Join(dir, "metadata.json"))
	if err != nil {
		return "", 0, err
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(raw, &fields); err != nil {
		return "", 0, err
	}
	var info liveSnapshot
	if json.Unmarshal(fields["url"], &info.URL) != nil || json.Unmarshal(fields["sha256"], &info.SHA256) != nil || json.Unmarshal(fields["fetched_at"], &info.FetchedAt) != nil {
		return "", 0, fmt.Errorf("invalid cache metadata")
	}
	if info.FetchedAt == nil || *info.FetchedAt < now-liveTTL || *info.FetchedAt > now || info.URL != s.URL {
		return "", 0, fmt.Errorf("cached URL, age or SHA-256 mismatch")
	}
	blob := filepath.Join(dir, "payload")
	sha, err := liveHash(blob)
	if err != nil {
		return "", 0, err
	}
	if sha != info.SHA256 {
		return "", 0, fmt.Errorf("cached URL, age or SHA-256 mismatch")
	}
	if err = liveCopy(blob, dest); err != nil {
		return "", 0, err
	}
	copied, err := liveHash(dest)
	if err != nil {
		return "", 0, err
	}
	if copied != sha {
		return "", 0, fmt.Errorf("cached SHA-256 mismatch")
	}
	return sha, *info.FetchedAt, nil
}
func liveSave(s liveSource, cache string, now int64, sha string) error {
	dir := filepath.Join(cache, s.Name)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	if err := liveCopy(s.Output, filepath.Join(dir, "payload.new")); err != nil {
		return err
	}
	raw, err := json.Marshal(liveSnapshot{s.URL, sha, &now})
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(dir, "metadata.new"), append(raw, '\n'), 0644); err != nil {
		return err
	}
	if err = os.Rename(filepath.Join(dir, "payload.new"), filepath.Join(dir, "payload")); err != nil {
		return err
	}
	return os.Rename(filepath.Join(dir, "metadata.new"), filepath.Join(dir, "metadata.json"))
}
func liveRetrieve(s liveSource, cache string, now int64, shaURL string, download liveDownload, pause func(), failed func(error) error) (liveResult, error) {
	if info, err := os.Lstat(s.Output); err == nil && info.IsDir() {
		return liveResult{}, fmt.Errorf("source output is a directory")
	}
	if err := os.Remove(s.Output); err != nil && !errors.Is(err, os.ErrNotExist) {
		return liveResult{}, err
	}
	stage, err := os.MkdirTemp(filepath.Dir(s.Output), ".geosite-live-")
	if err != nil {
		return liveResult{}, err
	}
	defer os.RemoveAll(stage)
	dest := filepath.Join(stage, "payload")
	retrieve := func() (string, error) {
		for attempt := 0; attempt < 3; attempt++ {
			if err := download(s.URL, dest); err != nil {
				return "", err
			}
			sha, err := liveHash(dest)
			if err != nil {
				return "", err
			}
			if s.Name != "runetfreedom" {
				return sha, nil
			}
			check := filepath.Join(stage, "upstream.sha")
			if err = download(shaURL, check); err != nil {
				return "", err
			}
			// The published checksum is bounded by the same transport limit.
			if _, err = liveHash(check); err != nil {
				return "", err
			}
			raw, err := os.ReadFile(check)
			if err != nil {
				return "", err
			}
			if !utf8.Valid(raw) {
				return "", fmt.Errorf("invalid upstream checksum text")
			}
			fields := strings.Fields(string(raw))
			if len(fields) > 0 && liveSHA.MatchString(strings.ToLower(fields[0])) && strings.ToLower(fields[0]) == sha {
				return sha, nil
			}
			if attempt < 2 {
				pause()
			}
		}
		return "", fmt.Errorf("upstream DAT/SHA-256 mismatch")
	}
	sha, err := retrieve()
	if err != nil {
		if failure := failed(err); failure != nil {
			return liveResult{}, failure
		}
		result := liveResult{status: "failed", sha: "-", warning: err.Error()}
		if s.Tier == 1 {
			return result, nil
		}
		sha, fetched, cacheErr := liveRestore(s, cache, now, dest)
		if cacheErr != nil {
			result.warning += "; no usable snapshot: " + cacheErr.Error()
			return result, nil
		}
		if err = os.Rename(dest, s.Output); err != nil {
			return liveResult{}, err
		}
		return liveResult{"fallback", sha, result.warning, fetched}, nil
	}
	if err = os.Rename(dest, s.Output); err != nil {
		return liveResult{}, err
	}
	result := liveResult{status: "fresh", sha: sha, fetched: now}
	if s.Tier == 2 {
		if err = liveSave(s, cache, now, sha); err != nil {
			result.warning = "could not stage snapshot: " + err.Error()
		}
	}
	return result, nil
}

func liveFetch(config liveConfig, now int64, download liveDownload, pause func(), probe func(string) int) error {
	names, outputs := map[string]bool{}, map[string]bool{}
	for _, s := range config.Sources {
		if !liveName.MatchString(s.Name) || names[s.Name] || outputs[s.Output] || s.Output == "" || (s.Tier != 1 && s.Tier != 2) {
			return fmt.Errorf("invalid or duplicate source configuration")
		}
		names[s.Name] = true
		outputs[s.Output] = true
	}
	if len(names) == 0 {
		return fmt.Errorf("empty source configuration")
	}
	var mu sync.Mutex
	diagnostic := func(s liveSource, method, reason string) error {
		var revision, digest any
		if s.Revision != "" {
			revision = s.Revision
		}
		if s.SHA256 != "" {
			digest = s.SHA256
		}
		raw, err := json.Marshal(map[string]any{"schema": 1, "mode": "live", "source": s.Name, "revision": revision, "expected_digest": digest, "fetch_method": method, "failure_reason": reason})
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
	results := make([]liveResult, len(config.Sources))
	errs := make([]error, len(results))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, s := range config.Sources {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			results[i], errs[i] = liveRetrieve(s, ".geosite-source-cache", now, config.RunetSHAURL, download, pause, func(err error) error {
				return diagnostic(s, "live_upstream", liveFailureReason(err, s.Repository, probe))
			})
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	var report strings.Builder
	report.WriteString("source\ttier\tstatus\tsha256\tfetched_at_unix\n")
	allFresh, failed := true, false
	for i, s := range config.Sources {
		r := results[i]
		fetched := "-"
		if r.fetched != 0 {
			fetched = strconv.FormatInt(r.fetched, 10)
		}
		fmt.Fprintf(&report, "%s\t%d\t%s\t%s\t%s\n", s.Name, s.Tier, r.status, r.sha, fetched)
		fmt.Printf("%s: tier=%d status=%s sha256=%s\n", s.Name, s.Tier, r.status, r.sha)
		if r.warning != "" {
			fmt.Printf("%s: %s\n", s.Name, r.warning)
		}
		method, reason := "live_upstream", "live_source_failure"
		if r.status == "fallback" {
			method, reason = "live_lkg", "lkg_allowed"
		} else if r.status == "fresh" && r.warning == "" {
			reason = "verified"
		}
		if err := diagnostic(s, method, reason); err != nil {
			return err
		}
		allFresh = allFresh && reason == "verified"
		failed = failed || r.status == "failed"
	}
	if err := os.WriteFile("geosite_RU_source_fetch.tsv", []byte(report.String()), 0644); err != nil {
		return err
	}
	if !allFresh {
		if err := diagnostic(liveSource{Name: "live-set"}, "live_upstream", "live_freshness_blocked"); err != nil {
			return err
		}
	}
	if path := os.Getenv("GITHUB_OUTPUT"); path != "" {
		if err := liveAppend(path, fmt.Sprintf("all_tier2_fresh=%t\n", allFresh)); err != nil {
			return err
		}
	}
	if failed {
		return fmt.Errorf("required source unavailable; refusing to build reduced coverage")
	}
	return nil
}
func liveAppend(path, value string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0666)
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
func liveFetchCommand(args []string) error {
	if len(args) == 2 && args[0] == "discovery-report" {
		return liveDiscoveryReportCommand(args[1])
	}
	if len(args) == 2 && args[0] == "require-fresh" {
		return requireFreshSourcesCommand(args[1])
	}
	if len(args) == 1 && args[0] == "inventory" {
		return sourceInventoryCommand()
	}
	var config liveConfig
	if len(args) == 1 && args[0] == "configured" {
		var err error
		config, err = configuredLiveFetch(os.LookupEnv, "data/geosite-inputs.lock.json")
		if err != nil {
			return err
		}
	} else if len(args) == 0 {
		if err := json.NewDecoder(os.Stdin).Decode(&config); err != nil {
			return err
		}
	} else {
		return fmt.Errorf("usage: geosite-delta source-fetch [inventory|configured|require-fresh TSV|discovery-report V2FLY_SHA] (or JSON on stdin)")
	}
	return liveFetch(config, time.Now().Unix(), liveCurl, func() { time.Sleep(3 * time.Second) }, livePublicStatus)
}
