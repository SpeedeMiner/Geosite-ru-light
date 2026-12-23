package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var pyUnittestRanRe = regexp.MustCompile(`(?m)^Ran (\d+) tests? in `)

type pyTestFileResult struct {
	file    string
	tests   int
	elapsed time.Duration
	output  string
	err     error
}

type pyTestExecFunc func(ctx context.Context, pythonBin, dir, pattern string, env []string) ([]byte, error)

func defaultPyTestExec(ctx context.Context, pythonBin, dir, pattern string, env []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, pythonBin, "-m", "unittest", "discover", "-s", dir, "-p", pattern)
	cmd.Env = env
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.Bytes(), err
}

func runPythonTestsParallel(dir, pattern, pythonBin string, workers int, baseEnv []string, execFn pyTestExecFunc, out, errOut io.Writer) error {
	if workers <= 0 {
		workers = runtime.NumCPU()
		if workers < 1 {
			workers = 1
		}
		if workers > 8 {
			workers = 8
		}
	}
	matches, err := filepath.Glob(filepath.Join(dir, pattern))
	if err != nil {
		return err
	}
	if len(matches) == 0 {
		fmt.Fprintf(out, "PY_TESTS_OK files=0 tests=0 workers=0 elapsed=0.00s\n")
		return nil
	}
	type fileEntry struct {
		base string
		size int64
	}
	entries := make([]fileEntry, 0, len(matches))
	for _, m := range matches {
		info, statErr := os.Stat(m)
		if statErr != nil || info.IsDir() {
			continue
		}
		entries = append(entries, fileEntry{base: filepath.Base(m), size: info.Size()})
	}
	if len(entries) == 0 {
		return fmt.Errorf("no regular python test files matched %s", filepath.Join(dir, pattern))
	}
	// Schedule largest files first (LPT heuristic) to minimize straggler tail.
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].size != entries[j].size {
			return entries[i].size > entries[j].size
		}
		return entries[i].base < entries[j].base
	})

	env := make([]string, len(baseEnv))
	copy(env, baseEnv)
	hasDelta := false
	for _, v := range env {
		if strings.HasPrefix(v, "GEOSITE_INPUT_DELTA=") {
			hasDelta = true
			break
		}
	}
	if !hasDelta {
		if exe, exeErr := os.Executable(); exeErr == nil && exe != "" {
			env = append(env, "GEOSITE_INPUT_DELTA="+exe)
		}
	}

	if workers > len(entries) {
		workers = len(entries)
	}
	started := time.Now()
	jobs := make(chan string, len(entries))
	for _, e := range entries {
		jobs <- e.base
	}
	close(jobs)

	results := make([]pyTestFileResult, 0, len(entries))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for base := range jobs {
				t0 := time.Now()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
				raw, runErr := execFn(ctx, pythonBin, dir, base, env)
				cancel()
				dt := time.Since(t0)
				text := string(raw)
				count := 0
				if m := pyUnittestRanRe.FindStringSubmatch(text); len(m) == 2 {
					count, _ = strconv.Atoi(m[1])
				}
				if runErr == nil && count == 0 {
					runErr = fmt.Errorf("ran 0 tests in %s", base)
				}
				mu.Lock()
				results = append(results, pyTestFileResult{
					file:    base,
					tests:   count,
					elapsed: dt,
					output:  text,
					err:     runErr,
				})
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool { return results[i].file < results[j].file })
	totalTests := 0
	var failed []string
	for _, r := range results {
		totalTests += r.tests
		if r.err != nil {
			failed = append(failed, r.file)
			fmt.Fprintf(errOut, "=== FAIL %s (%.2fs): %v ===\n%s\n", r.file, r.elapsed.Seconds(), r.err, strings.TrimSpace(r.output))
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("python tests failed in %d/%d files: %s", len(failed), len(results), strings.Join(failed, ", "))
	}
	fmt.Fprintf(out, "PY_TESTS_OK files=%d tests=%d workers=%d elapsed=%.2fs\n", len(results), totalTests, workers, time.Since(started).Seconds())
	return nil
}

func runPyTestsCommand(args []string) error {
	fs := flag.NewFlagSet("run-py-tests", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dir := fs.String("dir", "tools", "directory containing Python unittest files")
	pattern := fs.String("pattern", "test_*.py", "glob pattern for Python test files")
	pythonBin := fs.String("python", "python3", "python interpreter")
	workers := fs.Int("workers", 0, "number of parallel workers (0 = auto)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("usage: geosite-delta run-py-tests [--dir tools] [--pattern test_*.py] [--workers N] [--python python3]")
	}
	return runPythonTestsParallel(*dir, *pattern, *pythonBin, *workers, os.Environ(), defaultPyTestExec, os.Stdout, os.Stderr)
}
