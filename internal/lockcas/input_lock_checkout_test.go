package lockcas

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCheckoutReviewedTree(t *testing.T) {
	tree := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-C", tree}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git: %v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "--quiet")
	if err := os.Mkdir(filepath.Join(tree, "data"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, "data", "example"), []byte("example.test"), 0644); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "-qm", "fixture")
	revision := git("rev-parse", "HEAD")
	commands := [][]string{
		{"init", "--quiet", tree},
		{"-C", tree, "fetch", "--depth=1", "--no-tags", "https://github.com/v2fly/domain-list-community.git", revision},
		{"-C", tree, "checkout", "--detach", "FETCH_HEAD"},
	}
	deadlines := []time.Duration{30 * time.Second, 180 * time.Second, 90 * time.Second}
	for _, tc := range []struct {
		name                                    string
		failStep, status, wantCalls, wantProbes int
	}{
		{"success", -1, 0, 3, 0},
		{"init failure", 0, 0, 1, 0},
		{"fetch network failure", 1, 0, 2, 1},
		{"fetch missing revision", 1, 404, 2, 1},
		{"fetch server failure", 1, 503, 2, 1},
		{"fetch failed but revision exists", 1, 200, 2, 1},
		{"checkout failure", 2, 0, 3, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, probes := 0, 0
			run := func(deadline time.Duration, args ...string) error {
				i := calls
				calls++
				if i >= len(commands) || !reflect.DeepEqual(args, commands[i]) || deadline != deadlines[i] {
					t.Fatalf("unexpected git invocation: %v %s", args, deadline)
				}
				if i == tc.failStep {
					return errors.New("fixture transport failure")
				}
				return nil
			}
			probe := func(path string) int {
				probes++
				if path != "v2fly/domain-list-community/commits/"+revision {
					t.Fatalf("unexpected revision probe: %s", path)
				}
				return tc.status
			}
			err := checkoutReviewedTree(tree, revision, run, probe)
			if calls != tc.wantCalls || probes != tc.wantProbes {
				t.Fatalf("calls=%d probes=%d", calls, probes)
			}
			if tc.failStep < 0 {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			wantStatus := tc.status
			if wantStatus < 400 {
				wantStatus = 0
			}
			var transfer liveTransferError
			if !errors.As(err, &transfer) || transfer.status != wantStatus {
				t.Fatalf("unexpected failure: %v", err)
			}
		})
	}
	if err := checkoutReviewedTree(tree, "invalid", func(time.Duration, ...string) error {
		t.Fatal("invalid revision invoked Git")
		return nil
	}, nil); err == nil {
		t.Fatal("accepted invalid revision")
	}
	if err := checkoutReviewedTree(tree, strings.Repeat("a", 40), func(time.Duration, ...string) error { return nil }, nil); err == nil || !strings.Contains(err.Error(), "revision does not match") {
		t.Fatalf("wrong checkout accepted: %v", err)
	}
}
