package release

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func deliveryFixture(t *testing.T) ([]deliveryEntry, string, string) {
	t.Helper()
	names := make([]string, 0, 43)
	for name := range deliveryInventory() {
		names = append(names, name)
	}
	sort.Strings(names)
	var raw strings.Builder
	for _, name := range names {
		fmt.Fprintf(&raw, "%s  %s\n", strings.Repeat("a", 64), name)
	}
	path := filepath.Join(t.TempDir(), "seal")
	if err := os.WriteFile(path, []byte(raw.String()), 0600); err != nil {
		t.Fatal(err)
	}
	sha := fingerprintSHA([]byte(raw.String()))
	entries, err := deliveryManifest(path, sha)
	if err != nil {
		t.Fatal(err)
	}
	return entries, path, sha
}

func TestDeliveryManifest(t *testing.T) {
	entries, path, sha := deliveryFixture(t)
	if len(entries) != 43 {
		t.Fatal(len(entries))
	}
	release, cdn, err := deliveryJobs(entries, "fixture/repo")
	if err != nil || len(release) != 43 || len(cdn) != 37 {
		t.Fatal(err, len(release), len(cdn))
	}
	rawJobs, err := deliveryRawJobs(entries, "fixture/repo")
	if err != nil || len(rawJobs) != 37 || !strings.HasPrefix(rawJobs[0].URL, "https://raw.githubusercontent.com/fixture/repo/release/") {
		t.Fatal("raw release jobs", err, len(rawJobs))
	}
	if _, err := deliveryManifest(path, strings.Repeat("b", 64)); err == nil {
		t.Fatal("wrong seal accepted")
	}
	raw, _ := os.ReadFile(path)
	for _, bad := range []string{
		strings.Replace(string(raw), "geosite_RU.dat\n", "../outside\n", 1),
		strings.Replace(string(raw), "geosite_APPLE.srs", "geosite_UNKNOWN.srs", 1),
		strings.Replace(string(raw), "geosite_APPLE.srs", "geosite_APPLE.mrs", 1),
		string(raw) + "\n", strings.SplitN(string(raw), "\n", 2)[1],
	} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := deliveryManifest(path, fingerprintSHA([]byte(bad))); err == nil {
			t.Fatal("invalid inventory accepted")
		}
	}
	crlf := strings.ReplaceAll(string(raw), "\n", "\r\n")
	if err := os.WriteFile(path, []byte(crlf), 0600); err != nil {
		t.Fatal(err)
	}
	actual, err := deliveryManifest(path, fingerprintSHA([]byte(crlf)))
	if err != nil || !reflect.DeepEqual(actual, entries) {
		t.Fatal("CRLF parity", err)
	}
	if _, _, err := deliveryJobs(entries, "fixture/../repo"); err == nil {
		t.Fatal("bad repository accepted")
	}
	_ = sha
}

func TestDeliveryOriginFailuresAreHardGate(t *testing.T) {
	entries, _, _ := deliveryFixture(t)
	release, _, err := deliveryJobs(entries, "fixture/repo")
	if err != nil {
		t.Fatal(err)
	}
	for _, failed := range release {
		t.Run(failed.URL, func(t *testing.T) {
			summary := filepath.Join(t.TempDir(), "summary")
			check := func(job deliveryJob) bool { return job.URL != failed.URL }
			err := deliveryVerify(entries, "fixture/repo", summary, false, nil, check, nil, time.Now, func(time.Duration) {})
			if err == nil || !strings.Contains(err.Error(), "incomplete origin delivery verification") {
				t.Fatalf("origin failure was not rejected: %v", err)
			}
			contents, readErr := os.ReadFile(summary)
			if readErr != nil || !strings.Contains(string(contents), failed.URL) {
				t.Fatalf("failed origin missing from summary: %v %s", readErr, contents)
			}
		})
	}
}

func TestDeliveryRawAndCDNLagAreWarnings(t *testing.T) {
	entries, _, _ := deliveryFixture(t)
	_, cdn, err := deliveryJobs(entries, "fixture/repo")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := deliveryRawJobs(entries, "fixture/repo")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		staleCDN bool
	}{
		{name: "raw lag"},
		{name: "raw and jsDelivr lag", staleCDN: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			summary := filepath.Join(t.TempDir(), "summary")
			purges := 0
			check := func(job deliveryJob) bool {
				if strings.HasPrefix(job.URL, "https://raw.githubusercontent.com/") {
					return false
				}
				if tc.staleCDN && job == cdn[0] {
					return false
				}
				return true
			}
			purge := func(job deliveryJob) bool {
				if job.URL != strings.Replace(cdn[0].URL, "cdn.jsdelivr.net", "purge.jsdelivr.net", 1) {
					t.Errorf("unexpected purge target: %s", job.URL)
				}
				purges++
				return true
			}
			err := deliveryVerify(entries, "fixture/repo", summary, tc.staleCDN, nil, check, purge, time.Now, func(time.Duration) {})
			if err != nil {
				t.Fatalf("cache lag should not fail verified release origin: %v", err)
			}
			contents, readErr := os.ReadFile(summary)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if !strings.Contains(string(contents), "43/43 GitHub Releases") ||
				!strings.Contains(string(contents), "GitHub Raw cache lag warning: 37/37 raw.githubusercontent.com URLs still serving stale Fastly cache:") ||
				!strings.Contains(string(contents), raw[0].URL) {
				t.Fatalf("missing origin/raw report: %s", contents)
			}
			if tc.staleCDN {
				if !strings.Contains(string(contents), "CDN cache lag warning: 1/37 jsDelivr URLs still serving stale cache after targeted purge:") || purges != 3 {
					t.Fatalf("missing CDN lag warning or targeted purge rounds: purges=%d summary=%s", purges, contents)
				}
			} else if strings.Contains(string(contents), "CDN cache lag warning") {
				t.Fatalf("unexpected CDN warning: %s", contents)
			}
		})
	}
}

func TestDeliveryRetry(t *testing.T) {
	var mu sync.Mutex
	current := time.Unix(0, 0)
	attempts := map[string][]int{}
	now := func() time.Time { return current }
	sleep := func(d time.Duration) { current = current.Add(d) }
	check := func(job deliveryJob) bool {
		mu.Lock()
		defer mu.Unlock()
		offset := int(current.Unix())
		attempts[job.URL] = append(attempts[job.URL], offset)
		return job.URL == "fresh" || job.URL == "stale" && offset >= 195
	}
	jobs := []deliveryJob{{"fresh", "digest"}, {"stale", "digest"}, {"bad", "digest"}}
	var first []deliveryJob
	pending := deliveryChannel(jobs, cdnOffsets, check, now, sleep, "fixture", func(j []deliveryJob) { first = append([]deliveryJob(nil), j...) })
	if !reflect.DeepEqual(pending, jobs[2:]) || !reflect.DeepEqual(first, jobs[1:]) ||
		!reflect.DeepEqual(attempts["fresh"], []int{0}) || !reflect.DeepEqual(attempts["stale"], []int{0, 15, 45, 105, 195}) ||
		!reflect.DeepEqual(attempts["bad"], cdnOffsets) {
		t.Fatal(pending, first, attempts)
	}
	deliveryChannel(jobs, releaseOffsets, func(deliveryJob) bool { return true }, now, func(time.Duration) { t.Fatal("unnecessary sleep") }, "fixture", nil)
}

func TestDeliveryRepair(t *testing.T) {
	prefix := "https://cdn.jsdelivr.net/gh/fixture/repo@release/"
	good := deliveryJob{prefix + "geosite_RU.dat", strings.Repeat("a", 64)}
	for _, bad := range [][]deliveryJob{{good, good}, {{good.URL, strings.Repeat("b", 64)}}, {{"https://example.com/x", good.SHA}}} {
		if err := deliveryRepair("fixture/repo", []deliveryJob{good}, bad, func(deliveryJob) bool { t.Error("invalid purge executed"); return true }); err == nil {
			t.Fatal("invalid purge accepted")
		}
	}
	if err := deliveryRepair("fixture/repo", []deliveryJob{good}, []deliveryJob{good}, func(job deliveryJob) bool {
		if job.URL != "https://purge.jsdelivr.net/gh/fixture/repo@release/geosite_RU.dat" {
			t.Error(job)
		}
		return true
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDeliveryFullVerification(t *testing.T) {
	entries, _, _ := deliveryFixture(t)
	_, cdn, _ := deliveryJobs(entries, "fixture/repo")
	changed := cdn[0]
	unchanged := cdn[1]
	for _, failUnchanged := range []bool{false, true} {
		t.Run(fmt.Sprint(failUnchanged), func(t *testing.T) {
			var mu sync.Mutex
			attempts := map[string]int{}
			var purged []string
			check := func(job deliveryJob) bool {
				mu.Lock()
				defer mu.Unlock()
				attempts[job.URL]++
				if job == changed {
					return attempts[job.URL] > 1
				}
				return !(job == unchanged && failUnchanged)
			}
			purge := func(job deliveryJob) bool {
				mu.Lock()
				defer mu.Unlock()
				purged = append(purged, job.URL)
				return true
			}
			baseline := map[string]string{}
			for _, entry := range entries {
				baseline[entry.Name] = entry.SHA
			}
			delete(baseline, strings.TrimPrefix(changed.URL, "https://cdn.jsdelivr.net/gh/fixture/repo@release/"))
			summary := filepath.Join(t.TempDir(), "summary")
			err := deliveryVerify(entries, "fixture/repo", summary, true, baseline, check, purge, time.Now, func(time.Duration) {})
			if err != nil {
				t.Fatal(err)
			}
			if len(purged) != 1 || purged[0] != strings.Replace(changed.URL, "cdn.jsdelivr.net", "purge.jsdelivr.net", 1) || attempts[changed.URL] != 2 || len(attempts) != 117 {
				t.Fatal(purged, attempts)
			}
			want := "43/43 GitHub Releases"
			if failUnchanged {
				want = "CDN cache lag warning: 1/37"
				if attempts[unchanged.URL] != len(cdnOffsets) {
					t.Fatal(attempts)
				}
			}
			raw, _ := os.ReadFile(summary)
			if !strings.Contains(string(raw), want) {
				t.Fatal(string(raw))
			}
			if !strings.Contains(string(raw), "37/37 raw.githubusercontent.com") {
				t.Fatal(string(raw))
			}
		})
	}
	// An accepted purge is never evidence of delivery.
	summary := filepath.Join(t.TempDir(), "summary")
	err := deliveryVerify(entries, "fixture/repo", summary, true, nil, func(job deliveryJob) bool { return job != changed }, func(deliveryJob) bool { return true }, time.Now, func(time.Duration) {})
	if err != nil {
		t.Fatal("persistent CDN lag should be a warning", err)
	}
}

func TestDeliveryBoundedRepeatPurge(t *testing.T) {
	entries, _, _ := deliveryFixture(t)
	_, cdn, err := deliveryJobs(entries, "fixture/repo")
	if err != nil {
		t.Fatal(err)
	}
	target := cdn[0]
	prefix := "https://cdn.jsdelivr.net/gh/fixture/repo@release/"
	targetName := strings.TrimPrefix(target.URL, prefix)
	baselineFor := func(changed bool) map[string]string {
		baseline := map[string]string{}
		for _, entry := range entries {
			baseline[entry.Name] = entry.SHA
		}
		if changed {
			delete(baseline, targetName)
		}
		return baseline
	}

	for _, tc := range []struct {
		name       string
		matchAt    int
		changed    bool
		wantPurges []int
		wantError  bool
	}{
		{name: "matches on attempt five", matchAt: 5, changed: true, wantPurges: []int{1, 3, 4}},
		{name: "stays stale", changed: true, wantPurges: []int{1, 3, 4}},
		{name: "unchanged stale asset is not purged", changed: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			targetAttempts := 0
			var purgeAtAttempts []int
			check := func(job deliveryJob) bool {
				if job != target {
					return true
				}
				mu.Lock()
				defer mu.Unlock()
				targetAttempts++
				return tc.matchAt > 0 && targetAttempts >= tc.matchAt
			}
			purge := func(job deliveryJob) bool {
				if job.URL != strings.Replace(target.URL, "cdn.jsdelivr.net", "purge.jsdelivr.net", 1) {
					t.Errorf("unexpected purge target: %s", job.URL)
				}
				purgeAtAttempts = append(purgeAtAttempts, targetAttempts)
				return true
			}
			summary := filepath.Join(t.TempDir(), "summary")
			err := deliveryVerify(entries, "fixture/repo", summary, true, baselineFor(tc.changed), check, purge, time.Now, func(time.Duration) {})
			if (err != nil) != tc.wantError || !reflect.DeepEqual(purgeAtAttempts, tc.wantPurges) {
				t.Fatalf("deliveryVerify error=%v purge attempts=%v, want error=%v purge attempts=%v", err, purgeAtAttempts, tc.wantError, tc.wantPurges)
			}
			if tc.matchAt == 5 && targetAttempts != 5 {
				t.Fatalf("target checked %d times, want 5", targetAttempts)
			}
		})
	}
}

func TestDeliveryIdentity(t *testing.T) {
	entries, _, _ := deliveryFixture(t)
	assetRows := []map[string]string{}
	for _, entry := range entries {
		assetRows = append(assetRows, map[string]string{"name": entry.Name, "digest": "sha256:" + entry.SHA})
	}
	rolling := deliveryDAT(entries)
	head := strings.Repeat("c", 40)
	for _, kind := range []string{"ok", "missing", "extra", "duplicate", "missing_digest", "different_dat", "different_srs", "different_mrs", "different_report", "draft", "missing_flags", "cdn", "release", "numbered_missing", "numbered_wrong_dat", "numbered_draft", "main_changed", "main_error", "rolling_only", "numbered_historical"} {
		t.Run(kind, func(t *testing.T) {
			var mu sync.Mutex
			calls := 0
			apiCalls := []string{}
			check := func(job deliveryJob) bool {
				mu.Lock()
				defer mu.Unlock()
				calls++
				return !(kind == "cdn" && strings.Contains(job.URL, "cdn.jsdelivr.net") || kind == "release" && strings.Contains(job.URL, "github.com"))
			}
			api := func(path string, dst any) error {
				apiCalls = append(apiCalls, path)
				var data any
				switch {
				case strings.HasSuffix(path, "/latest-optimized"):
					rows := append([]map[string]string(nil), assetRows...)
					row := map[string]any{"tag_name": "latest-optimized", "draft": false, "prerelease": false}
					switch kind {
					case "missing":
						rows = rows[1:]
					case "extra":
						rows = append(rows, map[string]string{"name": "unexpected", "digest": "sha256:" + rolling})
					case "duplicate":
						rows = append(rows, rows[0])
					case "missing_digest", "different_dat", "different_srs", "different_mrs", "different_report":
						name := map[string]string{"missing_digest": rows[0]["name"], "different_dat": "geosite_RU.dat", "different_srs": "geosite_RU.srs", "different_mrs": "geosite_RU.mrs", "different_report": "geosite_RU_new_sources.txt"}[kind]
						for i, a := range rows {
							if a["name"] == name {
								rows[i] = map[string]string{"name": name}
								if kind != "missing_digest" {
									rows[i]["digest"] = "sha256:" + strings.Repeat("b", 64)
								}
							}
						}
					case "draft":
						row["draft"] = true
					case "missing_flags":
						delete(row, "prerelease")
					}
					row["assets"] = rows
					data = row
				case strings.HasSuffix(path, "/v11.21"):
					rows := assetRows
					pin := rolling
					if kind == "numbered_missing" {
						rows = rows[1:]
					}
					if kind == "numbered_wrong_dat" {
						pin = strings.Repeat("d", 64)
					}
					if kind == "numbered_historical" {
						pin = strings.Repeat("b", 64)
						rows = []map[string]string{{"name": "geosite_RU.dat", "digest": "sha256:" + pin}}
					}
					if kind == "numbered_wrong_dat" {
						rows = []map[string]string{{"name": "geosite_RU.dat", "digest": "sha256:" + pin}}
					}
					data = map[string]any{"tag_name": "v11.21", "draft": kind == "numbered_draft", "prerelease": false, "assets": rows}
				default:
					if kind == "main_error" {
						return fmt.Errorf("unavailable")
					}
					actual := head
					if kind == "main_changed" {
						actual = "wrong"
					}
					data = map[string]any{"object": map[string]string{"sha": actual}}
				}
				raw, _ := json.Marshal(data)
				return json.Unmarshal(raw, dst)
			}
			pinned := rolling
			if kind == "numbered_historical" {
				pinned = strings.Repeat("b", 64)
			}
			same, err := deliveryIdentical(entries, "fixture/repo", rolling, "v11.21", pinned, head, kind == "rolling_only", api, check)
			want := kind == "ok" || kind == "rolling_only" || kind == "numbered_historical"
			if same != want || (err != nil) != (kind == "main_error") {
				t.Fatal(same, err, apiCalls)
			}
			if want && calls != 80 {
				t.Fatal(calls)
			}
			if kind == "rolling_only" && len(apiCalls) != 2 {
				t.Fatal(apiCalls)
			}
			if kind == "missing" && calls != 0 {
				t.Fatal("downloaded after inventory mismatch")
			}
		})
	}
}

func TestDeliveryDownloadDiagnosticsAndLimit(t *testing.T) {
	// Local fake curl, no network. Exercise actual subprocess/byte check.
	dir := t.TempDir()
	script := `#!/bin/sh
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-o" ]; then out="$2"; shift; fi
  shift
done
case "$DELIVERY_FIXTURE" in
  bad) exit 22;;
  large) head -c 2097153 /dev/zero > "$out";;
  *) printf fixture > "$out";;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	job := deliveryJob{"https://example.com/asset", fingerprintSHA([]byte("fixture"))}
	if !deliveryDownload(job) {
		t.Fatal("matching bytes rejected")
	}
	job.SHA = strings.Repeat("a", 64)
	if deliveryDownload(job) {
		t.Fatal("stale bytes accepted")
	}
	for _, mode := range []string{"bad", "large"} {
		t.Setenv("DELIVERY_FIXTURE", mode)
		if deliveryDownload(job) {
			t.Fatal(mode, "accepted")
		}
	}
}

func TestDeliveryTrustedRepair(t *testing.T) {
	for _, row := range [][2]string{{"refs/heads/main", "push"}, {"refs/heads/main", "schedule"}, {"refs/heads/main", "workflow_dispatch"}, {"refs/heads/main", "pull_request"}, {"refs/heads/other", "push"}} {
		t.Setenv("GITHUB_REF", row[0])
		t.Setenv("GITHUB_EVENT_NAME", row[1])
		if deliveryTrustedRepair() != (row[0] == "refs/heads/main" && row[1] != "pull_request") {
			t.Fatal(row)
		}
	}
}
