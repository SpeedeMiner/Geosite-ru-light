package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRunPythonTestsParallelSuccessAndFailure(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, name := range []string{"test_a.py", "test_b.py", "test_c.py"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("# "+name+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	var calls int32
	var out, errOut bytes.Buffer
	err := runPythonTestsParallel(dir, "test_*.py", "python3", 2, []string{"GEOSITE_INPUT_DELTA=/tmp/fake"}, func(ctx context.Context, py, d, pat string, env []string) ([]byte, error) {
		atomic.AddInt32(&calls, 1)
		return []byte("..\n----------------------------------------------------------------------\nRan 2 tests in 0.010s\n\nOK\n"), nil
	}, &out, &errOut)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if calls != 3 {
		t.Fatalf("expected 3 calls, got %d", calls)
	}
	if !strings.Contains(out.String(), "PY_TESTS_OK files=3 tests=6 workers=2") {
		t.Fatalf("unexpected output: %s", out.String())
	}

	// Fail closed when one file fails.
	out.Reset()
	errOut.Reset()
	err = runPythonTestsParallel(dir, "test_*.py", "python3", 2, nil, func(ctx context.Context, py, d, pat string, env []string) ([]byte, error) {
		if pat == "test_b.py" {
			return []byte("FAIL: boom\nRan 1 test in 0.001s\nFAILED (failures=1)\n"), errors.New("exit status 1")
		}
		return []byte(".\nRan 1 test in 0.001s\nOK\n"), nil
	}, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "test_b.py") {
		t.Fatalf("expected failure for test_b.py, got %v", err)
	}
	if !strings.Contains(errOut.String(), "FAIL test_b.py") {
		t.Fatalf("expected failure output on stderr, got %s", errOut.String())
	}

	// Fail closed when a file runs 0 tests.
	out.Reset()
	errOut.Reset()
	err = runPythonTestsParallel(dir, "test_*.py", "python3", 2, nil, func(ctx context.Context, py, d, pat string, env []string) ([]byte, error) {
		return []byte("Ran 0 tests in 0.000s\nOK\n"), nil
	}, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "python tests failed") {
		t.Fatalf("expected 0-test failure, got %v", err)
	}
}
