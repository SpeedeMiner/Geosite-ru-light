package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestReviewedAdditionsExitContract(t *testing.T) {
	if mode := os.Getenv("TEST_REVIEWED_ADDITIONS_EXIT"); mode != "" {
		if mode == "pending" {
			handleReviewedAdditionsError(fmt.Errorf("wrapped: %w", &pendingRUReview{rules: []string{"full:example.ru"}}))
		}
		handleReviewedAdditionsError(fmt.Errorf("ordinary error"))
		return
	}
	for _, tc := range []struct {
		mode, prefix string
		code         int
	}{{"pending", "PENDING_RU_REVIEW:", 3}, {"other", "ERROR:", 1}} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestReviewedAdditionsExitContract$")
		cmd.Env = append(os.Environ(), "TEST_REVIEWED_ADDITIONS_EXIT="+tc.mode)
		out, err := cmd.CombinedOutput()
		exit, ok := err.(*exec.ExitError)
		if !ok || exit.ExitCode() != tc.code || !strings.Contains(string(out), tc.prefix) {
			t.Fatalf("%s: %v %s", tc.mode, err, out)
		}
	}
}
