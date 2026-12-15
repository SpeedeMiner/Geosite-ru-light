package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLiveFetchSnapshots(t *testing.T) {
	root := t.TempDir()
	cache := filepath.Join(root, "cache")
	now := int64(10 * liveTTL)
	s := liveSource{Name: "community", URL: "https://example.test/source", Output: filepath.Join(root, "source.dat"), Tier: 2}
	good := []byte("known good\n")
	sha := fmt.Sprintf("%x", sha256.Sum256(good))
	fresh := func(_, p string) error { return os.WriteFile(p, good, 0600) }
	failed := func(_, p string) error {
		if err := os.WriteFile(p, []byte("partial"), 0600); err != nil {
			return err
		}
		return liveTransferError{22, 503}
	}
	run := func(s liveSource, when int64, dl liveDownload) liveResult {
		t.Helper()
		r, err := liveRetrieve(s, cache, when, "", dl, func() {}, func(error) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	seed := func() {
		t.Helper()
		r := run(s, now, fresh)
		if r.status != "fresh" || r.sha != sha || r.fetched != now || r.warning != "" {
			t.Fatalf("fresh: %+v", r)
		}
	}
	assertFailed := func(s liveSource, when int64) {
		t.Helper()
		r := run(s, when, failed)
		if r.status != "failed" || r.sha != "-" {
			t.Fatalf("failed: %+v", r)
		}
		if _, err := os.Stat(s.Output); !os.IsNotExist(err) {
			t.Fatalf("partial input remains: %v", err)
		}
	}
	assertFailed(s, now)
	seed()
	for _, dl := range []liveDownload{failed, func(_, p string) error { return os.WriteFile(p, nil, 0600) }} {
		r := run(s, now+liveTTL, dl)
		if r.status != "fallback" || r.sha != sha || r.fetched != now {
			t.Fatalf("fallback: %+v", r)
		}
		raw, _ := os.ReadFile(s.Output)
		if string(raw) != string(good) {
			t.Fatal("wrong fallback bytes")
		}
	}
	changed := s
	changed.URL += "-changed"
	assertFailed(changed, now)
	assertFailed(s, now+liveTTL+1)
	assertFailed(s, now-1)
	critical := s
	critical.Tier = 1
	assertFailed(critical, now)
	if err := os.WriteFile(filepath.Join(cache, s.Name, "payload"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	assertFailed(s, now)
	seed()
	// Old Python JSON is accepted; malformed timestamps and missing exact keys are not.
	metadata := filepath.Join(cache, s.Name, "metadata.json")
	for _, raw := range []string{fmt.Sprintf(`{"url": %q, "sha256": %q, "fetched_at": true}`, s.URL, sha), fmt.Sprintf(`{"url": %q, "sha256": %q, "Fetched_At": %d}`, s.URL, sha, now)} {
		if err := os.WriteFile(metadata, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		assertFailed(s, now)
	}
	if err := os.RemoveAll(cache); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cache, nil, 0600); err != nil {
		t.Fatal(err)
	}
	r := run(s, now, fresh)
	if r.status != "fresh" || r.sha != sha || !strings.Contains(r.warning, "could not stage snapshot") {
		t.Fatalf("cache write: %+v", r)
	}
}

func TestLiveRunetChecksum(t *testing.T) {
	root := t.TempDir()
	s := liveSource{Name: "runetfreedom", URL: "https://example.test/dat", Output: filepath.Join(root, "dat"), Tier: 1}
	sumURL := s.URL + ".sha256sum"
	good := []byte("known good\n")
	sha := fmt.Sprintf("%x", sha256.Sum256(good))
	published := strings.Repeat("0", 64)
	pauses, attempts := 0, 0
	dl := func(url, p string) error {
		if url == sumURL {
			return os.WriteFile(p, []byte(published+"  geosite.dat\n"), 0600)
		}
		attempts++
		return os.WriteFile(p, good, 0600)
	}
	run := func() liveResult {
		t.Helper()
		r, err := liveRetrieve(s, root, 1000, sumURL, dl, func() { pauses++ }, func(error) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := run(); r.status != "failed" || attempts != 3 || pauses != 2 {
		t.Fatalf("mismatch: %+v attempts=%d pauses=%d", r, attempts, pauses)
	}
	if _, err := os.Stat(s.Output); !os.IsNotExist(err) {
		t.Fatal("mismatched DAT escaped staging")
	}
	published = strings.ToUpper(sha)
	if r := run(); r.status != "fresh" || r.sha != sha {
		t.Fatalf("verified: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(root, s.Name)); !os.IsNotExist(err) {
		t.Fatal("Tier-1 cached")
	}
}

func TestLiveFetchReports(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("GITHUB_OUTPUT", "outputs")
	t.Setenv("GEOSITE_INPUT_DIAGNOSTICS", "diagnostics")
	cfg := liveConfig{Sources: []liveSource{{Name: "hydra", URL: "https://example.test/critical", Output: "critical.dat", Tier: 1}, {Name: "community", URL: "https://example.test/optional", Output: "optional.dat", Tier: 2, Repository: "org/repo", Revision: strings.Repeat("a", 40), SHA256: strings.Repeat("b", 64)}}}
	now := int64(10 * liveTTL)
	good := []byte("good\n")
	sha := fmt.Sprintf("%x", sha256.Sum256(good))
	offline := false
	criticalFailure := false
	dl := func(url, p string) error {
		if (offline && strings.HasSuffix(url, "optional")) || (criticalFailure && strings.HasSuffix(url, "critical")) {
			return liveTransferError{22, 404}
		}
		return os.WriteFile(p, good, 0600)
	}
	run := func(when int64) error {
		return liveFetch(cfg, when, dl, func() {}, func(repo string) int { return 200 })
	}
	if err := run(now); err != nil {
		t.Fatal(err)
	}
	offline = true
	if err := run(now + 1); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("geosite_RU_source_fetch.tsv")
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("source\ttier\tstatus\tsha256\tfetched_at_unix\nhydra\t1\tfresh\t%s\t%d\ncommunity\t2\tfallback\t%s\t%d\n", sha, now+1, sha, now)
	if string(raw) != want {
		t.Fatalf("report: %s", raw)
	}
	raw, _ = os.ReadFile("outputs")
	if string(raw) != "all_tier2_fresh=true\nall_tier2_fresh=false\n" {
		t.Fatalf("outputs: %s", raw)
	}
	raw, _ = os.ReadFile("diagnostics")
	found := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var row map[string]any
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatal(err)
		}
		found[row["failure_reason"].(string)] = true
		if row["source"] == "community" && (row["revision"] != cfg.Sources[1].Revision || row["expected_digest"] != cfg.Sources[1].SHA256) {
			t.Fatal("provenance lost")
		}
	}
	for _, reason := range []string{"verified", "http_404", "lkg_allowed", "live_freshness_blocked"} {
		if !found[reason] {
			t.Fatalf("missing %s", reason)
		}
	}
	criticalFailure = true
	if err := run(now + 2); err == nil {
		t.Fatal("Tier-1 failure did not stop build")
	}
	for status, reason := range map[int]string{0: "network_failure", 404: "upstream_unavailable", 503: "http_failure"} {
		if got := liveFailureReason(liveTransferError{22, status}, "org/repo", func(string) int { return 404 }); got != reason {
			t.Fatalf("%d: %s", status, got)
		}
	}
}
