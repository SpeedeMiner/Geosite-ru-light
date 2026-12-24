package lockcas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"
)

// Preserve the three independent Git deadlines and the exact-revision probe.
// Only fetch failures have HTTP evidence; init/checkout failures are transport
// failures, while verification failures retain their original error text.
func checkoutReviewedTree(tree, revision string, run func(time.Duration, ...string) error, probe func(string) int) error {
	if !lockedRevision.MatchString(revision) {
		return fmt.Errorf("invalid v2fly revision")
	}
	if err := run(30*time.Second, "init", "--quiet", tree); err != nil {
		return liveTransferError{1, 0}
	}
	if err := run(180*time.Second, "-C", tree, "fetch", "--depth=1", "--no-tags", "https://github.com/v2fly/domain-list-community.git", revision); err != nil {
		status := probe("v2fly/domain-list-community/commits/" + revision)
		if status < 400 {
			status = 0
		}
		exit := 1
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() >= 0 {
			exit = exitErr.ExitCode()
		}
		return liveTransferError{exit, status}
	}
	if err := run(90*time.Second, "-C", tree, "checkout", "--detach", "FETCH_HEAD"); err != nil {
		return liveTransferError{1, 0}
	}
	return VerifyReviewedCheckout(tree, revision)
}

func runReviewedGit(timeout time.Duration, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, "git", args...).Run()
}

func reviewedCheckoutCommand(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: geosite-delta reviewed-tree fetch TREE REVISION")
	}
	err := checkoutReviewedTree(args[0], args[1], runReviewedGit, livePublicStatus)
	var transfer liveTransferError
	if errors.As(err, &transfer) {
		if encodeErr := json.NewEncoder(os.Stdout).Encode(map[string]int{"exit": transfer.exit, "status": transfer.status}); encodeErr != nil {
			return encodeErr
		}
	}
	return err
}
