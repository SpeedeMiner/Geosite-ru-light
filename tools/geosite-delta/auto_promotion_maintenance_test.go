package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAutoPromoValidateWorktreeBuildsPromotionDeltaFirst(t *testing.T) {
	work := t.TempDir()
	rolling := filepath.Join(t.TempDir(), "rolling.dat")
	floor := filepath.Join(t.TempDir(), "floor.dat")
	receipt := filepath.Join(t.TempDir(), "receipt.json")
	if err := os.WriteFile(rolling, []byte("rolling"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(floor, []byte("floor"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(receipt, []byte(`{"schema_version":1}`), 0600); err != nil {
		t.Fatal(err)
	}

	type call struct {
		dir  string
		args []string
		env  []string
	}
	var mu sync.Mutex
	var calls []call
	built := false

	runner := func(_ context.Context, dir string, env []string, _ time.Duration, _ io.Writer, args ...string) error {
		mu.Lock()
		calls = append(calls, call{dir: dir, args: append([]string(nil), args...), env: append([]string(nil), env...)})
		isBuild := reflect.DeepEqual(args, []string{"go", "build", "-o", ".promotion-delta", "./tools/geosite-delta"})
		if isBuild {
			built = true
		}
		wasBuilt := built
		mu.Unlock()

		if len(args) > 0 && args[0] == "./.promotion-delta" && !wasBuilt {
			t.Errorf("invoked ./.promotion-delta before building it")
		}
		if len(args) >= 2 && args[0] == "bash" && args[1] == "tools/build_geosite_dat.sh" {
			if err := os.WriteFile(filepath.Join(dir, "geosite_RU.dat"), []byte("candidate-dat"), 0600); err != nil {
				return err
			}
		}
		return nil
	}

	sha, err := autoPromoValidateWorktree(work, rolling, floor, receipt, []string{"PATH=/usr/bin"}, runner)
	if err != nil {
		t.Fatalf("autoPromoValidateWorktree failed: %v", err)
	}
	if sha == "" {
		t.Fatalf("expected non-empty validated DAT sha256")
	}
	if len(calls) < 2 {
		t.Fatalf("expected build + promotionValidate steps, got %d calls", len(calls))
	}
	first := calls[0]
	wantBuild := []string{"go", "build", "-o", ".promotion-delta", "./tools/geosite-delta"}
	if first.dir != work || !reflect.DeepEqual(first.args, wantBuild) {
		t.Fatalf("first call = dir:%q args:%v, want dir:%q args:%v", first.dir, first.args, work, wantBuild)
	}
	hasGoworkOff := false
	for _, kv := range first.env {
		if kv == "GOWORK=off" {
			hasGoworkOff = true
			break
		}
	}
	if !hasGoworkOff {
		t.Fatalf("expected promotionBuildEnv (GOWORK=off) for .promotion-delta build")
	}
}

func TestLoadReviewedWeeklyHolds(t *testing.T) {
	root := wave1RepoRoot(t)
	holds, err := loadReviewedWeeklyHolds(root)
	if err != nil {
		t.Fatalf("loadReviewedWeeklyHolds(%q) failed: %v", root, err)
	}
	if len(holds) == 0 {
		t.Fatalf("expected non-empty reviewed weekly holds from weekly_review.go")
	}
	list, err := loadReviewedWeeklyHoldsList(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(holds) != len(list) {
		t.Fatalf("holds count %d != list count %d", len(holds), len(list))
	}
	for _, h := range list {
		if !holds[strings.ToLower(h)] {
			t.Fatalf("missing reviewed hold %q", h)
		}
	}

	if _, err := loadReviewedWeeklyHolds(t.TempDir()); err == nil {
		t.Fatalf("expected error when tools/ru-geosite-filter/weekly_review.go is missing")
	}
}

func TestLoadExcludedNames(t *testing.T) {
	root := wave1RepoRoot(t)
	got, err := loadExcludedNames(root)
	if err != nil {
		t.Fatalf("loadExcludedNames(%q) failed: %v", root, err)
	}
	for _, want := range []string{"4pda.to", "habr.com", "stream.kick.com", "ad.mail.ru"} {
		if !got[want] {
			t.Fatalf("loadExcludedNames missing %q", want)
		}
	}

	// Verify retired-domains.json entries are loaded and missing mandatory files fail.
	tmp := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(tmp, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	h := "retired-example.net"
	evidence := strings.Repeat("a", 64)
	identity := fmt.Sprintf(`{"evidence_sha256":"%s","excluded_on":"2026-12-01","host":"%s","rule":"full:%s"}`, evidence, h, h)
	opHash := sha256.Sum256([]byte(identity))
	retiredJSON := fmt.Sprintf(`{"schema_version":1,"domains":{"%s":{"rule":"full:%s","reason":"confirmed_parked","status":"retired","excluded_on":"2026-12-01","next_review_on":"2026-12-15","evidence_sha256":"%s","operation_id":"%s","original_sources":["test"],"history":[]}}}`, h, h, evidence, hex.EncodeToString(opHash[:]))
	write("data/retired-domains.json", retiredJSON)
	write("local/block.txt", "domain:blocked-example.com\n")
	write("internal/ruunregistered/domains.go", `package ruunregistered; var x = []string{"unreg-example.ru"}`)
	write("internal/ruretired/parked.go", `package ruretired; var y = []string{"parked-example.ru"}`)
	write("internal/ruretired/icq.go", `package ruretired; var z = []string{"icq-example.com"}`)

	gotTmp, err := loadExcludedNames(tmp)
	if err != nil {
		t.Fatalf("loadExcludedNames(tmp) failed: %v", err)
	}
	for _, want := range []string{
		"4pda.to", "habr.com", "stream.kick.com",
		h, "blocked-example.com",
		"unreg-example.ru", "parked-example.ru", "icq-example.com",
	} {
		if !gotTmp[want] {
			t.Fatalf("loadExcludedNames(tmp) missing %q", want)
		}
	}

	// Removing a mandatory policy file must return an error.
	if err := os.Remove(filepath.Join(tmp, "data", "retired-domains.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := loadExcludedNames(tmp); err == nil {
		t.Fatalf("expected error when data/retired-domains.json is missing")
	}
}
