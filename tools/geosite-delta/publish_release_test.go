package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
)

var (
	publishTestDeltaOnce sync.Once
	publishTestDeltaPath string
	publishTestDeltaErr  error
)

func publishTestBuiltDelta(t *testing.T, repoRoot string) string {
	t.Helper()
	publishTestDeltaOnce.Do(func() {
		dir, err := os.MkdirTemp("", "geosite-publish-delta-")
		if err != nil {
			publishTestDeltaErr = err
			return
		}
		bin := filepath.Join(dir, "geosite-delta")
		cmd := exec.Command("go", "build", "-buildvcs=false", "-o", bin, "./tools/geosite-delta")
		cmd.Dir = repoRoot
		if out, err := cmd.CombinedOutput(); err != nil {
			publishTestDeltaErr = fmt.Errorf("go build geosite-delta: %w: %s", err, out)
			return
		}
		publishTestDeltaPath = bin
	})
	if publishTestDeltaErr != nil {
		t.Fatal(publishTestDeltaErr)
	}
	return publishTestDeltaPath
}

type publishBoundaryFixture struct {
	t            *testing.T
	repoRoot     string
	dir          string
	bundle       string
	called       string
	candidateSHA string
	srsNames     []string
	mrsNames     []string
	files        []string
	env          map[string]string
}

func newPublishBoundaryFixture(t *testing.T, usePrebuiltGoStub bool) *publishBoundaryFixture {
	t.Helper()
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bundle := filepath.Join(dir, "dist")
	if err := os.MkdirAll(bundle, 0700); err != nil {
		t.Fatal(err)
	}

	categories := append([]string(nil), publishedCategoryNames...)
	sort.Strings(categories)
	var dat []byte
	srsNames := make([]string, 0, len(categories))
	mrsNames := make([]string, 0, len(categories))
	for _, cat := range categories {
		dat = append(dat, candidateSite(cat, typedRule(3, "api.example.org"))...)
		srsNames = append(srsNames, "geosite_"+cat+".srs")
		mrsNames = append(mrsNames, "geosite_"+cat+".mrs")
	}

	coreFiles := []string{
		"geosite_RU.dat",
		"geosite_RU.dat.sha256sum",
		"geosite_RU_categories.txt",
		"geosite_RU_hydra_appended_categories.txt",
		"geosite_RU_new_sources.txt",
	}
	files := append([]string{}, coreFiles...)
	files = append(files, srsNames...)
	files = append(files, "geosite_srs.sha256sum")
	files = append(files, mrsNames...)
	files = append(files, "geosite_mrs.sha256sum")

	writeFile := func(path string, data []byte, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
	}
	shaFile := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		return hex.EncodeToString(sum[:])
	}

	for _, name := range files {
		writeFile(filepath.Join(bundle, name), []byte("fixture for "+name+"\n"), 0600)
	}
	writeFile(filepath.Join(bundle, "geosite_RU.dat"), dat, 0600)

	var srsMan, mrsMan strings.Builder
	for _, name := range srsNames {
		fmt.Fprintf(&srsMan, "%s  %s\n", shaFile(filepath.Join(bundle, name)), name)
	}
	writeFile(filepath.Join(bundle, "geosite_srs.sha256sum"), []byte(srsMan.String()), 0600)
	for _, name := range mrsNames {
		fmt.Fprintf(&mrsMan, "%s  %s\n", shaFile(filepath.Join(bundle, name)), name)
	}
	writeFile(filepath.Join(bundle, "geosite_mrs.sha256sum"), []byte(mrsMan.String()), 0600)

	candidateSHA := shaFile(filepath.Join(bundle, "geosite_RU.dat"))
	writeFile(filepath.Join(bundle, "geosite_RU.dat.sha256sum"), []byte(candidateSHA+"  geosite_RU.dat\n"), 0600)

	var bundleMan strings.Builder
	for _, name := range files {
		fmt.Fprintf(&bundleMan, "%s  %s\n", shaFile(filepath.Join(bundle, name)), name)
	}
	manifestPath := filepath.Join(bundle, "release-bundle.sha256sum")
	writeFile(manifestPath, []byte(bundleMan.String()), 0600)
	bundleSHA := shaFile(manifestPath)

	called := filepath.Join(dir, "called")
	writeFile(filepath.Join(dir, "gh"), []byte(fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$*\" >> '%s'\nprintf '%%040d\\n' 0\n", called)), 0700)
	writeFile(filepath.Join(dir, "git"), []byte("#!/bin/sh\ncase \"$*\" in\n  *ls-remote*automation/promotion-active*) exit 2 ;;\n  *) exit 99 ;;\nesac\n"), 0700)

	if usePrebuiltGoStub {
		prebuilt := publishTestBuiltDelta(t, repoRoot)
		// Avoid recompiling geosite-delta 11 times in parallel tests while preserving exact script invocation.
		stubGo := fmt.Sprintf(`#!/bin/sh
out=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "-o" ]; then out="$arg"; fi
  prev="$arg"
done
if [ -n "$out" ]; then
  ln -sf %q "$out"
  exit 0
fi
exit 99
`, prebuilt)
		writeFile(filepath.Join(dir, "go"), []byte(stubGo), 0700)
	}

	env := map[string]string{}
	for _, kv := range os.Environ() {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			env[k] = v
		}
	}
	for _, drop := range []string{
		"NUMBERED_RELEASE", "NUMBERED_DAT_SHA", "NUMBERED_RECOVERY_BASELINE",
		"RECOVERY_SHA", "GEOSITE_ROLLING_ONLY", "GEOSITE_PROMOTION_TRANSACTION",
		"GEOSITE_RECOVERY_MODE",
	} {
		delete(env, drop)
	}
	env["CANDIDATE_SHA"] = candidateSHA
	env["BUNDLE_SHA"] = bundleSHA
	env["ROLLING_SHA"] = candidateSHA
	env["GITHUB_REF"] = "refs/heads/main"
	env["GITHUB_EVENT_NAME"] = "push"
	env["GITHUB_SHA"] = strings.Repeat("a", 40)
	env["GITHUB_REPOSITORY"] = "Owner/Repo"
	env["GITHUB_STEP_SUMMARY"] = filepath.Join(dir, "summary")
	env["PATH"] = dir + string(os.PathListSeparator) + env["PATH"]

	return &publishBoundaryFixture{
		t:            t,
		repoRoot:     repoRoot,
		dir:          dir,
		bundle:       bundle,
		called:       called,
		candidateSHA: candidateSHA,
		srsNames:     srsNames,
		mrsNames:     mrsNames,
		files:        files,
		env:          env,
	}
}

func (f *publishBoundaryFixture) run() (int, string, string) {
	f.t.Helper()
	cmd := exec.Command("bash", "tools/publish_geosite_release.sh", f.bundle)
	cmd.Dir = f.repoRoot
	envList := make([]string, 0, len(f.env))
	for k, v := range f.env {
		envList = append(envList, k+"="+v)
	}
	cmd.Env = envList
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	rc := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			rc = ee.ExitCode()
		} else {
			f.t.Fatalf("exec publish_geosite_release.sh: %v", err)
		}
	}
	return rc, stdout.String(), stderr.String()
}

func (f *publishBoundaryFixture) calledLines() []string {
	f.t.Helper()
	b, err := os.ReadFile(f.called)
	if err != nil {
		f.t.Fatalf("read called log: %v", err)
	}
	trimmed := strings.TrimRight(string(b), "\n")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

func (f *publishBoundaryFixture) assertNoRemoteCall() {
	f.t.Helper()
	if _, err := os.Stat(f.called); !os.IsNotExist(err) {
		f.t.Fatalf("expected no remote call, but %s exists", f.called)
	}
}

func TestPublishBoundaryOriginDoesNotPurgeOrPollCDN(t *testing.T) {
	t.Parallel()
	shBytes, err := os.ReadFile(filepath.Join("..", "publish_geosite_release.sh"))
	if err != nil {
		t.Fatal(err)
	}
	shSource := string(shBytes)
	for _, forbidden := range []string{"purge.jsdelivr.net", "cdn.jsdelivr.net", "promotion_transaction_journal.py"} {
		if strings.Contains(shSource, forbidden) {
			t.Fatalf("unexpected %q in publish_geosite_release.sh", forbidden)
		}
	}
	if !strings.Contains(shSource, "delivery publish") {
		t.Fatalf("publish_geosite_release.sh must delegate to delivery publish")
	}
	goBytes, err := os.ReadFile(filepath.Join("..", "..", "internal", "release", "release_publish.go"))
	if err != nil {
		t.Fatal(err)
	}
	goSource := string(goBytes)
	for _, forbidden := range []string{"purge.jsdelivr.net", "cdn.jsdelivr.net", "promotion_transaction_journal.py"} {
		if strings.Contains(goSource, forbidden) {
			t.Fatalf("unexpected %q in release_publish.go", forbidden)
		}
	}
	for _, required := range []string{
		"raw.githubusercontent.com",
		`"release", "upload", rolling`,
		"CDN delivery: pending independent sealed verification",
		"authorizePublication",
		"recoveryCheck",
	} {
		if !strings.Contains(goSource, required) {
			t.Fatalf("missing %q in release_publish.go", required)
		}
	}
}

func TestPublishBoundaryCompilerFailureStopsBeforeRemoteCall(t *testing.T) {
	t.Parallel()
	f := newPublishBoundaryFixture(t, false)
	if err := os.WriteFile(filepath.Join(f.dir, "go"), []byte("#!/bin/sh\nexit 42\n"), 0700); err != nil {
		t.Fatal(err)
	}
	rc, _, stderr := f.run()
	if rc != 42 {
		t.Fatalf("expected rc=42, got %d: %s", rc, stderr)
	}
	f.assertNoRemoteCall()
}

func TestPublishBoundaryVerifiedBundleReachesMainRevisionCheck(t *testing.T) {
	t.Parallel()
	f := newPublishBoundaryFixture(t, true)
	rc, _, stderr := f.run()
	if rc == 0 || !strings.Contains(stderr, "main changed") {
		t.Fatalf("expected main changed error, got rc=%d stderr=%s", rc, stderr)
	}
	want := []string{"api repos/Owner/Repo/git/ref/heads/main --jq .object.sha"}
	if got := f.calledLines(); !reflect.DeepEqual(got, want) {
		t.Fatalf("called=%v want=%v", got, want)
	}
}

func TestPublishBoundaryMissingNumberedRecoveryReceiptBlocks(t *testing.T) {
	t.Parallel()
	f := newPublishBoundaryFixture(t, true)
	f.env["NUMBERED_RELEASE"] = "v11.6"
	f.env["NUMBERED_DAT_SHA"] = f.candidateSHA
	f.env["NUMBERED_RECOVERY_BASELINE"] = "v11.5"
	rc, _, stderr := f.run()
	if rc == 0 || !strings.Contains(stderr, "numbered recovery receipt") {
		t.Fatalf("expected numbered recovery receipt error, got rc=%d stderr=%s", rc, stderr)
	}
	f.assertNoRemoteCall()
}

func TestPublishBoundaryScheduleKeepsNumberedReleaseOutOfRolling(t *testing.T) {
	t.Parallel()
	f := newPublishBoundaryFixture(t, true)
	f.env["GITHUB_EVENT_NAME"] = "schedule"
	f.env["NUMBERED_RELEASE"] = "v11.21"
	f.env["NUMBERED_DAT_SHA"] = f.candidateSHA
	f.env["NUMBERED_RECOVERY_BASELINE"] = "v11.20"
	ghScript := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" >> '%s'
case "$1 $2" in
  'api repos/Owner/Repo/git/ref/heads/main') echo '%s' ;;
  'api repos/Owner/Repo/releases/tags/latest-optimized') echo '{"assets":[{"name":"geosite_RU.dat","digest":"sha256:%s"}]}' ;;
  'api repos/Owner/Repo/git/matching-refs/tags/latest-optimized') printf '%%040d\n' 1 ;;
  *) exit 42 ;;
esac
`, f.called, f.env["GITHUB_SHA"], f.candidateSHA)
	if err := os.WriteFile(filepath.Join(f.dir, "gh"), []byte(ghScript), 0700); err != nil {
		t.Fatal(err)
	}
	rc, _, stderr := f.run()
	if rc != 42 {
		t.Fatalf("expected rc=42, got %d: %s", rc, stderr)
	}
	want := []string{
		"api repos/Owner/Repo/git/ref/heads/main --jq .object.sha",
		"api repos/Owner/Repo/releases/tags/latest-optimized",
		`api repos/Owner/Repo/git/matching-refs/tags/latest-optimized --jq .[] | select(.ref == "refs/tags/latest-optimized") | .object.sha`,
		"auth setup-git --hostname github.com",
	}
	if got := f.calledLines(); !reflect.DeepEqual(got, want) {
		t.Fatalf("called=%v want=%v", got, want)
	}
}

func TestPublishBoundaryManualRollingOnlySkipsNumberedRecovery(t *testing.T) {
	t.Parallel()
	f := newPublishBoundaryFixture(t, true)
	f.env["GITHUB_EVENT_NAME"] = "workflow_dispatch"
	f.env["GEOSITE_ROLLING_ONLY"] = "true"
	f.env["NUMBERED_RELEASE"] = "v11.6"
	f.env["NUMBERED_DAT_SHA"] = f.candidateSHA
	f.env["NUMBERED_RECOVERY_BASELINE"] = "v11.5"
	rc, _, stderr := f.run()
	if rc == 0 || !strings.Contains(stderr, "main changed") {
		t.Fatalf("expected main changed error, got rc=%d stderr=%s", rc, stderr)
	}
	want := []string{"api repos/Owner/Repo/git/ref/heads/main --jq .object.sha"}
	if got := f.calledLines(); !reflect.DeepEqual(got, want) {
		t.Fatalf("called=%v want=%v", got, want)
	}
}

func TestPublishBoundaryMissingDatOrdinaryDeniedRecoveryReachesRawClone(t *testing.T) {
	t.Parallel()
	f := newPublishBoundaryFixture(t, false)
	prebuilt := publishTestBuiltDelta(t, f.repoRoot)
	// Stub only journal-release authorize-publication / recovery-check to avoid remote git/network calls.
	wrapper := fmt.Sprintf(`#!/bin/sh
if [ "${1:-}" = "journal-release" ]; then
  case "${2:-}" in
    authorize-publication) exit 0 ;;
    recovery-check) printf '%%040d\n' 1; exit 0 ;;
  esac
fi
exec %q "$@"
`, prebuilt)
	wrapperPath := filepath.Join(f.dir, "delta-wrapper")
	if err := os.WriteFile(wrapperPath, []byte(wrapper), 0700); err != nil {
		t.Fatal(err)
	}
	stubGo := fmt.Sprintf(`#!/bin/sh
out=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "-o" ]; then out="$arg"; fi
  prev="$arg"
done
if [ -n "$out" ]; then
  cp %q "$out"
  chmod 0700 "$out"
  exit 0
fi
exit 99
`, wrapperPath)
	if err := os.WriteFile(filepath.Join(f.dir, "go"), []byte(stubGo), 0700); err != nil {
		t.Fatal(err)
	}
	ghScript := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" >> '%s'
case "$1 $2" in
  'api repos/Owner/Repo/git/ref/heads/main') echo '%s' ;;
  'api repos/Owner/Repo/releases/tags/latest-optimized') echo '{"assets":[]}' ;;
  'api repos/Owner/Repo/git/matching-refs/tags/latest-optimized') printf '%%040d\n' 1 ;;
  *) exit 42 ;;
esac
`, f.called, f.env["GITHUB_SHA"])
	if err := os.WriteFile(filepath.Join(f.dir, "gh"), []byte(ghScript), 0700); err != nil {
		t.Fatal(err)
	}

	hooks := publishHooks{
		authorizePublication: func(string) error { return nil },
		recoveryCheck:        func(string, string) (string, error) { return strings.Repeat("0", 39) + "1", nil },
	}

	if err := deliveryPublishWithHooks(f.bundle, f.repoRoot, f.env, hooks); err == nil {
		t.Fatal("ordinary missing DAT must fail")
	}
	if strings.Contains(strings.Join(f.calledLines(), "\n"), "auth setup-git") {
		t.Fatal("ordinary missing DAT must not reach auth setup-git")
	}
	_ = os.Remove(f.called)

	f.env["GEOSITE_RECOVERY_MODE"] = "true"
	f.env["GEOSITE_ROLLING_ONLY"] = "true"
	err := deliveryPublishWithHooks(f.bundle, f.repoRoot, f.env, hooks)
	var ee *exec.ExitError
	if err == nil || !errors.As(err, &ee) || ee.ExitCode() != 42 {
		t.Fatalf("expected recovery to reach auth setup-git (rc=42), got err=%v", err)
	}
	if !strings.Contains(strings.Join(f.calledLines(), "\n"), "auth setup-git") {
		t.Fatalf("expected auth setup-git in %v", f.calledLines())
	}
}

func TestPublishBoundaryTamperedAssetStopsLocally(t *testing.T) {
	t.Parallel()
	f := newPublishBoundaryFixture(t, true)
	if err := os.WriteFile(filepath.Join(f.bundle, "geosite_RU_categories.txt"), []byte("changed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if rc, _, _ := f.run(); rc == 0 {
		t.Fatal("expected tampered asset failure")
	}
	f.assertNoRemoteCall()
}

func TestPublishBoundaryTamperedSRSStopsLocally(t *testing.T) {
	t.Parallel()
	f := newPublishBoundaryFixture(t, true)
	if err := os.WriteFile(filepath.Join(f.bundle, f.srsNames[0]), []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	rc, _, stderr := f.run()
	if rc == 0 || !strings.Contains(stderr, "SRS checksum manifest") {
		t.Fatalf("expected SRS checksum error, got rc=%d stderr=%s", rc, stderr)
	}
	f.assertNoRemoteCall()
}

func TestPublishBoundaryMissingMRSStopsLocally(t *testing.T) {
	t.Parallel()
	f := newPublishBoundaryFixture(t, true)
	if err := os.Remove(filepath.Join(f.bundle, f.mrsNames[0])); err != nil {
		t.Fatal(err)
	}
	rc, _, stderr := f.run()
	if rc == 0 || !strings.Contains(stderr, "MRS files do not match") {
		t.Fatalf("expected MRS error, got rc=%d stderr=%s", rc, stderr)
	}
	f.assertNoRemoteCall()
}

func TestPublishBoundaryResealedMRSStillBoundToApprovedBundle(t *testing.T) {
	t.Parallel()
	f := newPublishBoundaryFixture(t, true)
	if err := os.WriteFile(filepath.Join(f.bundle, f.mrsNames[0]), []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	shaFile := func(name string) string {
		b, err := os.ReadFile(filepath.Join(f.bundle, name))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		return hex.EncodeToString(sum[:])
	}
	var mrsMan, bundleMan strings.Builder
	for _, name := range f.mrsNames {
		fmt.Fprintf(&mrsMan, "%s  %s\n", shaFile(name), name)
	}
	if err := os.WriteFile(filepath.Join(f.bundle, "geosite_mrs.sha256sum"), []byte(mrsMan.String()), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range f.files {
		fmt.Fprintf(&bundleMan, "%s  %s\n", shaFile(name), name)
	}
	if err := os.WriteFile(filepath.Join(f.bundle, "release-bundle.sha256sum"), []byte(bundleMan.String()), 0600); err != nil {
		t.Fatal(err)
	}
	rc, stdout, _ := f.run()
	if rc == 0 || !strings.Contains(stdout, "release-bundle.sha256sum: FAILED") {
		t.Fatalf("expected bundle checksum failure, got rc=%d stdout=%s", rc, stdout)
	}
	f.assertNoRemoteCall()
}

func TestPublishBoundaryTamperedManifestAndPullRequestStopLocally(t *testing.T) {
	t.Parallel()
	f := newPublishBoundaryFixture(t, true)
	manifestPath := filepath.Join(f.bundle, "release-bundle.sha256sum")
	orig, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, append(append([]byte{}, orig...), []byte("junk\n")...), 0600); err != nil {
		t.Fatal(err)
	}
	if rc, _, _ := f.run(); rc == 0 {
		t.Fatal("expected tampered manifest failure")
	}
	if err := os.WriteFile(manifestPath, orig, 0600); err != nil {
		t.Fatal(err)
	}
	f.env["GITHUB_EVENT_NAME"] = "pull_request"
	if rc, _, _ := f.run(); rc == 0 {
		t.Fatal("expected pull_request failure")
	}
	f.assertNoRemoteCall()
}
