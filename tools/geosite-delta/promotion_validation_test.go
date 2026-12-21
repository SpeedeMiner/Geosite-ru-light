package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPromotionValidationPipeline(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "geosite_RU.dat"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	counts := map[string]int{}
	phase1 := make(chan struct{})
	phase3 := make(chan struct{})
	n1, n3 := 0, 0
	run := func(ctx context.Context, dir string, env []string, timeout time.Duration, out io.Writer, args ...string) error {
		key := strings.Join(args, " ")
		mu.Lock()
		counts[key]++
		if strings.Contains(key, "prepare-configured") && timeout != 600*time.Second {
			t.Error("wrong prepare timeout")
		}
		if strings.Contains(key, "build_geosite_dat") {
			if n1 != 5 {
				t.Errorf("phase 2 before phase 1: %d", n1)
			}
			mu.Unlock()
			return nil
		}
		if strings.Contains(key, "release-check") || strings.Contains(key, "promotion-check") || strings.Contains(key, "dat-assertions") || strings.Contains(key, "build_geosite_srs") || strings.Contains(key, "build_geosite_mrs") {
			n3++
			if n3 == 5 {
				close(phase3)
			}
			mu.Unlock()
			select {
			case <-phase3:
				return nil
			case <-time.After(5 * time.Second):
				return errors.New("phase 3 not concurrent")
			}
		}
		n1++
		if n1 == 5 {
			close(phase1)
		}
		mu.Unlock()
		select {
		case <-phase1:
			return nil
		case <-time.After(5 * time.Second):
			return errors.New("phase 1 not concurrent")
		}
	}
	sha, err := promotionValidate(root, "rolling", "floor", "receipt", true, []string{"SENTINEL=yes"}, run)
	if err != nil || sha != fingerprintSHA([]byte("fixture")) || len(counts) != 11 {
		t.Fatalf("%s %v %v", sha, err, counts)
	}
}

func TestPromotionPhaseCancellationAndLogs(t *testing.T) {
	steps := []promotionStep{{args: []string{"failure"}}, {args: []string{"other"}}}
	started := make(chan struct{})
	var log bytes.Buffer
	run := func(ctx context.Context, _ string, _ []string, _ time.Duration, out io.Writer, args ...string) error {
		if args[0] == "failure" {
			<-started
			fmt.Fprint(out, "failure output")
			return errors.New("bad")
		}
		fmt.Fprint(out, "other output")
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}
	err := promotionPhase(steps, run, &log)
	if err == nil || !strings.Contains(err.Error(), "failure") || !strings.Contains(err.Error(), "bad") {
		t.Fatal(err)
	}
	text := log.String()
	for _, s := range []string{"failure output", "other output", "[timing] failure:", "[timing] other:"} {
		if !strings.Contains(text, s) {
			t.Fatal(text)
		}
	}
	if strings.Index(text, "failure output") > strings.Index(text, "=== other ===") {
		t.Fatal(text)
	}
}
func TestPromotionValidationStopsBeforeNextPhase(t *testing.T) {
	root := t.TempDir()
	var mu sync.Mutex
	var calls []string
	run := func(ctx context.Context, dir string, env []string, timeout time.Duration, out io.Writer, args ...string) error {
		key := strings.Join(args, " ")
		mu.Lock()
		calls = append(calls, key)
		mu.Unlock()
		if strings.Contains(key, "prepare-configured") {
			if len(args) != 3 {
				t.Errorf("unexpected prepare arguments: %v", args)
			}
			return errors.New("prepare failed")
		}
		return nil
	}
	_, err := promotionValidate(root, "r", "f", "m", false, nil, run)
	if err == nil || !strings.Contains(err.Error(), "prepare failed") {
		t.Fatal(err)
	}
	for _, call := range calls {
		if strings.Contains(call, "build_geosite_dat") || strings.Contains(call, "release-check") {
			t.Fatalf("later phase started: %s", call)
		}
	}
}

func BenchmarkPromotionPhase(b *testing.B) {
	steps := make([]promotionStep, 5)
	for i := range steps {
		steps[i].args = []string{fmt.Sprintf("step-%d", i)}
	}
	run := func(_ context.Context, _ string, _ []string, _ time.Duration, _ io.Writer, _ ...string) error {
		time.Sleep(30 * time.Millisecond)
		return nil
	}
	b.Run("parallel", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if err := promotionPhase(steps, run, io.Discard); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("sequential", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			for _, s := range steps {
				if err := run(context.Background(), s.dir, s.env, time.Second, io.Discard, s.args...); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
}
func TestPromotionValidationContract(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "geosite_RU.dat"), []byte("fixture"), 0600); err != nil {
		t.Error(err)
	}
	inherited := []string{"GEOSITE_INPUT_DELTA=/wrong", "GEOSITE_ROUTING_ASSERTIONS=/wrong", "GEOSITE_EXPECTED_RU_ADDITIONS=full:production.example", "INPUT_FILE=/wrong", "HYDRA_INPUT_FILE=/wrong", "RU_APPROVED_MANIFEST=/wrong", "MIN_RU_RULES=800", "FULL_WEEKLY_RUN=true", "AUTOPROMOTION_MODE=apply", "NUMBERED_RELEASE=v11.21", "RELEASE_FLOOR_TAG=v11.5", "OUTPUT_FILE=/wrong", "GOTOOLCHAIN=auto", "GOWORK=/wrong", "SENTINEL=preserved"}
	expected := [][]string{
		{"./.promotion-delta", "reviewed-tree", "prepare-configured", "--require-durable"},
		{"./.promotion-delta", "run-py-tests"},
		{"go", "test", "./..."},
		{"go", "test", "-mod=readonly", "./..."},
		{"go", "build", "-o", ".promotion-filter", "./tools/ru-geosite-filter"},
		{"bash", "tools/build_geosite_dat.sh", "./.promotion-filter"},
		{"./.promotion-delta", "release-check", "rolling", "floor", "geosite_RU.dat", "promotion-semantic.md", promotionApproved, "data/v11-external-domain-review.tsv"},
		{"./.promotion-delta", "promotion-check", "rolling", "geosite_RU.dat", "receipt"},
		{"./.promotion-delta", "dat-assertions", "--dat", "geosite_RU.dat"},
		{"bash", "tools/build_geosite_srs.sh", "--delta", "./.promotion-delta", "--dat", "geosite_RU.dat"},
		{"bash", "tools/build_geosite_mrs.sh", "--delta", "./.promotion-delta", "--dat", "geosite_RU.dat"},
	}
	for fail := -1; fail < len(expected); fail++ {
		var mu sync.Mutex
		seen := map[int]bool{}
		run := func(_ context.Context, dir string, env []string, timeout time.Duration, _ io.Writer, args ...string) error {
			n := slices.IndexFunc(expected, func(step []string) bool { return slices.Equal(step, args) })
			if n < 0 {
				return fmt.Errorf("unexpected step %v", args)
			}
			mu.Lock()
			if seen[n] {
				t.Errorf("duplicate step %v", args)
			}
			seen[n] = true
			mu.Unlock()
			wantedDir := root
			if n == 3 {
				wantedDir = filepath.Join(root, "tools/utls-probe")
			}
			if dir != wantedDir {
				t.Error(dir)
			}
			wantedTimeout := 300 * time.Second
			if n == 0 {
				wantedTimeout = 600 * time.Second
			}
			if timeout != wantedTimeout {
				t.Error(timeout)
			}
			values := map[string]string{}
			for _, v := range env {
				k, val, _ := strings.Cut(v, "=")
				if _, ok := values[k]; ok {
					t.Errorf("duplicate env %s", k)
				}
				values[k] = val
			}
			if values["GOTOOLCHAIN"] != "local" || values["GOWORK"] != "off" || values["SENTINEL"] != "preserved" {
				t.Error(values)
			}
			if n >= 1 && n <= 3 {
				if len(values) != 3 {
					t.Errorf("test env leaked: %v", values)
				}
			} else {
				if values["RU_APPROVED_MANIFEST"] != filepath.Join(root, promotionApproved) || values["GEOSITE_ROUTING_ASSERTIONS"] != filepath.Join(root, "tests/routing_assertions.yaml") || values["OUTPUT_FILE"] != "geosite_RU.dat" || values["AUTOPROMOTION_MODE"] != "apply" || values["FULL_WEEKLY_RUN"] != "true" || values["GEOSITE_EXPECTED_RU_ADDITIONS"] != "full:production.example" {
					t.Error(values)
				}
				if n == 5 && values["GEOSITE_CATEGORY_DELTA"] != filepath.Join(root, ".promotion-delta") {
					t.Error(values)
				}
			}
			if n == fail {
				return errors.New("injected failure")
			}
			return nil
		}
		sha, err := promotionValidate(root, "rolling", "floor", "receipt", true, inherited, run)
		i := len(seen)
		want := len(expected)
		if fail >= 0 && fail < 5 {
			want = 5
		} else if fail == 5 {
			want = 6
		}
		if fail == -1 {
			if err != nil || sha != fingerprintSHA([]byte("fixture")) || i != len(expected) {
				t.Errorf("%s %v %d", sha, err, i)
			}
		} else if err == nil || sha != "" || i != want || !strings.Contains(err.Error(), "injected failure") {
			t.Errorf("failure %d: %s %v %d", fail, sha, err, i)
		}
	}
}
