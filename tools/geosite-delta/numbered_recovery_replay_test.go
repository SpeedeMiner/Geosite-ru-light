package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNumberedReplayCheck(t *testing.T) {
	root, source, row, contents := numberedFixture(t)
	lock := filepath.Join(source, numberedLock)
	if err := os.MkdirAll(filepath.Dir(lock), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lock, []byte("fixture lock\n"), 0644); err != nil {
		t.Fatal(err)
	}
	registry := filepath.Join(source, numberedRegistry)
	writeNumberedRegistry(t, registry, map[string]numberedRelease{"v1.2": row})
	report := filepath.Join(source, numberedReceipt)
	calls := 0
	archive := strings.Repeat("b", 64)
	replay := func(_, _ string) (map[string]numberedPin, string, error) { calls++; return row.Assets, archive, nil }
	download := func(string, string, int64) error { t.Fatal("unexpected network"); return nil }
	check := func(sha string, r numberedReplayFunc) error {
		return numberedCheckReplay(source, "v1.3", sha, "v1.2", report, source, r, download, io.Discard)
	}
	sha := row.Assets[numberedDAT].SHA
	if err := check(strings.Repeat("0", 64), replay); err != nil || calls != 0 {
		t.Fatalf("ordinary rolling: %v, calls=%d", err, calls)
	}
	absent := func() {
		t.Helper()
		if _, err := os.Lstat(report); !os.IsNotExist(err) {
			t.Fatalf("unexpected receipt: %v", err)
		}
	}
	absent()
	for _, name := range numberedNames {
		bad := map[string]numberedPin{}
		for k, v := range row.Assets {
			bad[k] = v
		}
		delete(bad, name)
		err := check(sha, func(_, _ string) (map[string]numberedPin, string, error) {
			return nil, "", numberedReplayEqual(row.Assets, bad)
		})
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Fatalf("missing replay asset admitted: %v", err)
		}
		absent()
	}
	asset := filepath.Join(source, numberedNames[4])
	if err := os.Remove(asset); err != nil {
		t.Fatal(err)
	}
	if err := check(sha, replay); err == nil {
		t.Fatal("missing baseline admitted")
	}
	absent()
	if err := os.WriteFile(asset, contents[numberedNames[4]], 0644); err != nil {
		t.Fatal(err)
	}
	if err := check(sha, replay); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	expected := fingerprintSHA(raw)
	if err := verifyNumberedReceipt("v1.3", sha, "v1.2", source, expected, report, registry, lock); err != nil {
		t.Fatal(err)
	}
	// The canonical receipt has recursively sorted pin keys, matching Python sort_keys.
	if !bytes.Contains(raw, []byte(fmt.Sprintf("\"sha256\": \"%s\",\n      \"size\": %d", sha, row.Assets[numberedDAT].Size))) {
		t.Fatal("receipt pin serialization changed")
	}
	if err := check(sha, replay); err == nil {
		t.Fatal("receipt overwrite admitted")
	}
	if err := os.WriteFile(lock, []byte("tampered"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := verifyNumberedReceipt("v1.3", sha, "v1.2", source, expected, report, registry, lock); err == nil {
		t.Fatal("changed lock admitted")
	}
	if err := os.Remove(report); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "absent"), report); err != nil {
		t.Fatal(err)
	}
	if err := check(sha, replay); err == nil {
		t.Fatal("dangling receipt admitted")
	}
}

func TestNumberedReplayEnvironment(t *testing.T) {
	env := numberedReplayEnv([]string{"PATH=/bin", "OUTPUT_FILE=/bad", "GEOSITE_INPUT_DELTA=/bad", "GEOSITE_CATEGORY_DELTA=/bad", "GOPROXY=https://bad", "GOWORK=/bad"})
	got := strings.Join(env, "\n")
	for _, key := range []string{"OUTPUT_FILE=", "GEOSITE_INPUT_DELTA=", "GEOSITE_CATEGORY_DELTA=", "/bad"} {
		if strings.Contains(got, key) {
			t.Fatalf("inherited %s", key)
		}
	}
	for _, value := range []string{"PATH=/bin", "GOPROXY=off", "GOSUMDB=off", "GOWORK=off", "GOTOOLCHAIN=local"} {
		if !strings.Contains(got, value) {
			t.Fatalf("missing %s", value)
		}
	}
}
