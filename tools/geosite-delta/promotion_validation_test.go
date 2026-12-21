package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
