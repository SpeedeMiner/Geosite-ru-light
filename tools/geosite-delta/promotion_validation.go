package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Test fixtures must not inherit production policy, paths or release selectors.
func promotionTestEnv(env []string) []string {
	blocked := strings.Fields("INPUT_FILE OUTPUT_FILE OUTPUT_SHA_FILE CATEGORY_FILE HYDRA_APPEND_FILE NEW_SOURCES_REPORT_FILE RU_APPROVED_MANIFEST RU_REVIEW_DECISIONS RU_SUPPRESSED_ROOTS_REPORT MIN_RU_RULES W1ZARDZ_RU_DIRECT_URL KYORESUAS_RU_STANDARD_URL DAVOYAN_LEGACY_URL FULL_WEEKLY_RUN WEEKLY_CYCLE_DATE PROMOTION_EVIDENCE_READY AUTOPROMOTION_MODE AUTOPARKING_MODE LIVE_SOURCES_FRESH CANDIDATE_SHA ROLLING_SHA BUNDLE_SHA RECOVERY_SHA")
	keys := map[string]bool{}
	for _, k := range blocked {
		keys[k] = true
	}
	var clean []string
	for _, v := range env {
		k, _, _ := strings.Cut(v, "=")
		if keys[k] || strings.HasPrefix(k, "GEOSITE_") || strings.HasPrefix(k, "NUMBERED_") || strings.HasPrefix(k, "RELEASE_FLOOR_") || strings.HasSuffix(k, "_INPUT_FILE") || strings.HasSuffix(k, "_GEOSITE_URL") || strings.HasSuffix(k, "_GEOSITE_SHA_URL") {
			continue
		}
		clean = append(clean, v)
	}
	return clean
}

func promotionEnv(env []string, overrides ...string) []string {
	keys := map[string]bool{}
	for _, v := range overrides {
		k, _, _ := strings.Cut(v, "=")
		keys[k] = true
	}
	result := make([]string, 0, len(env)+len(overrides))
	for _, v := range env {
		k, _, _ := strings.Cut(v, "=")
		if !keys[k] {
			result = append(result, v)
		}
	}
	return append(result, overrides...)
}

const promotionApproved = "data/v11-approved-effective-ru.txt"

func promotionBuildEnv(root string, env []string) []string {
	return promotionEnv(env, "GOWORK=off", "GOTOOLCHAIN=local", "RU_APPROVED_MANIFEST="+filepath.Join(root, promotionApproved), "RU_SUPPRESSED_ROOTS_REPORT=geosite_RU_suppressed_roots.tsv", "GEOSITE_ROUTING_ASSERTIONS="+filepath.Join(root, "tests/routing_assertions.yaml"), "OUTPUT_FILE=geosite_RU.dat", "CATEGORY_FILE=geosite_RU_categories.txt", "HYDRA_APPEND_FILE=geosite_RU_hydra_appended_categories.txt", "NEW_SOURCES_REPORT_FILE=geosite_RU_new_sources.txt")
}

type promotionRunner func(ctx context.Context, dir string, env []string, timeout time.Duration, out io.Writer, args ...string) error

func promotionRun(parent context.Context, dir string, env []string, timeout time.Duration, out io.Writer, args ...string) error {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, out, out
	promotionSetProcessGroup(cmd)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", strings.Join(args, " "), err)
	}
	return nil
}

type promotionStep struct {
	dir     string
	env     []string
	seconds int
	args    []string
}

func promotionPhase(steps []promotionStep, run promotionRunner, output io.Writer) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct {
		buffer  bytes.Buffer
		elapsed time.Duration
		err     error
	}
	results := make([]result, len(steps))
	var wg sync.WaitGroup
	var first error
	firstIndex := -1
	var mu sync.Mutex
	for i, s := range steps {
		wg.Add(1)
		go func(i int, s promotionStep) {
			defer wg.Done()
			start := time.Now()
			err := run(ctx, s.dir, s.env, time.Duration(s.seconds)*time.Second, &results[i].buffer, s.args...)
			results[i].elapsed = time.Since(start)
			results[i].err = err
			if err != nil {
				mu.Lock()
				if first == nil {
					first = fmt.Errorf("%s: %w", strings.Join(s.args, " "), err)
					firstIndex = i
					cancel()
				}
				mu.Unlock()
			}
		}(i, s)
	}
	wg.Wait()
	for i, s := range steps {
		fmt.Fprintf(output, "=== %s ===\n%s", strings.Join(s.args, " "), results[i].buffer.String())
		if results[i].buffer.Len() > 0 && !strings.HasSuffix(results[i].buffer.String(), "\n") {
			fmt.Fprintln(output)
		}
		fmt.Fprintf(output, "[timing] %s: %s\n", strings.Join(s.args, " "), results[i].elapsed)
	}
	if first != nil {
		return fmt.Errorf("%w\n%s", first, results[firstIndex].buffer.String())
	}
	return nil
}

// The caller builds the driver from the isolated candidate checkout. Keep all
// existing gates in order, with independent fixture and production environments.
func promotionValidate(root, rolling, floor, manifest string, durable bool, inherited []string, run promotionRunner) (string, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	env := promotionBuildEnv(root, inherited)
	testEnv := promotionTestEnv(env)
	const delta = "./.promotion-delta"
	prepare := []string{delta, "reviewed-tree", "prepare-configured"}
	if durable {
		prepare = append(prepare, "--require-durable")
	}
	// Each fixture suite uses its own temporary directory; preparation writes
	// the reviewed inputs and the filter build writes only .promotion-filter.
	phases := [][]promotionStep{
		{
			{root, env, 600, prepare},
			{root, env, 300, []string{"go", "build", "-o", ".promotion-filter", "./tools/ru-geosite-filter"}},
			{root, testEnv, 300, []string{delta, "run-py-tests"}},
			{root, testEnv, 300, []string{"go", "test", "./..."}},
			{filepath.Join(root, "tools/utls-probe"), testEnv, 300, []string{"go", "test", "-mod=readonly", "./..."}},
		},
		{{root, promotionEnv(env, "GEOSITE_CATEGORY_DELTA="+filepath.Join(root, ".promotion-delta")), 300, []string{"bash", "tools/build_geosite_dat.sh", "./.promotion-filter"}}},
		{
			{root, env, 300, []string{delta, "release-check", rolling, floor, "geosite_RU.dat", "promotion-semantic.md", promotionApproved, "data/v11-external-domain-review.tsv"}},
			{root, env, 300, []string{delta, "promotion-check", rolling, "geosite_RU.dat", manifest}},
			{root, env, 300, []string{delta, "dat-assertions", "--dat", "geosite_RU.dat"}},
			{root, env, 300, []string{"bash", "tools/build_geosite_srs.sh", "--delta", delta, "--dat", "geosite_RU.dat"}},
			{root, env, 300, []string{"bash", "tools/build_geosite_mrs.sh", "--delta", delta, "--dat", "geosite_RU.dat"}},
		},
	}
	for _, phase := range phases {
		if err := promotionPhase(phase, run, os.Stderr); err != nil {
			return "", err
		}
	}
	return liveHash(filepath.Join(root, "geosite_RU.dat"))
}

func promotionValidationCommand(args []string) error {
	if len(args) != 3 && (len(args) != 4 || args[3] != "--require-durable") {
		return fmt.Errorf("usage: geosite-delta promotion-validation ROLLING FLOOR MANIFEST [--require-durable]")
	}
	sha, err := promotionValidate(".", args[0], args[1], args[2], len(args) == 4, os.Environ(), promotionRun)
	if err != nil {
		return err
	}
	fmt.Println(sha)
	return nil
}
