package main

import (
	"fmt"
	"testing"
)

func TestGateOutcomeKeepsExitContract(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status string
		code   int
	}{
		{nil, "passed", 0},
		{fmt.Errorf("broken"), "rejected", 1},
		{&upstreamDrift{"strict drift"}, "rejected", 1},
		{fmt.Errorf("wrapped: %w", &pendingRUReview{[]string{"full:a.example"}}), "ru_review_required", 3},
		{&liveReviewPending{"live drift"}, "upstream_review_required", 4},
	} {
		out := gateOutcome("release-check-live", tc.err)
		if out.ExitCode != tc.code || out.Status != tc.status || out.Authorization || out.Schema != 1 {
			t.Fatalf("incorrect outcome: %+v", out)
		}
		if tc.code == 3 && (len(out.PendingRules) != 1 || out.PendingRules[0] != "full:a.example") {
			t.Fatal("missing pending rule")
		}
	}
}
