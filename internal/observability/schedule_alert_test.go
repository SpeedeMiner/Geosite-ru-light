package observability

import (
	"testing"
)

func TestEvaluatePipelineAlertSuppressesRoutineAndSelfHealed(t *testing.T) {
	// Self-healed publication recovery closes alert.
	d := EvaluatePipelineAlert(PipelineAlertInput{
		Event:               "schedule",
		Toolchain:           "success",
		Recovery:            "success",
		RecoveryDisposition: "delivery_verified",
		Build:               "skipped",
	})
	if d.Action != "close" || d.Reason != "self_healed_publication" {
		t.Fatalf("unexpected self-heal decision: %+v", d)
	}

	// Partial VPN shard failure recovered by collector+quarantine+promotion is suppressed.
	d = EvaluatePipelineAlert(PipelineAlertInput{
		Event:              "schedule",
		Toolchain:          "success",
		Recovery:           "success",
		Build:              "success",
		Publish:            "skipped",
		Delivery:           "skipped",
		PublicationCheck:   "success",
		PublicationAllowed: "true",
		Corporate:          "success",
		Plan:               "success",
		Reservation:        "success",
		Kit:                "success",
		VPN:                "failure",
		Collect:            "success",
		PartialVerified:    "true",
		Quarantine:         "success",
		Promotion:          "success",
		Official:           "failure",
		OfficialOutcome:    "failure",
	})
	if d.Action != "close" || len(d.Failed) != 0 || len(d.Suppressed) != 2 {
		t.Fatalf("expected suppressed partial/official failures: %+v", d)
	}

	// Routine freshness/review gate wait is noop.
	d = EvaluatePipelineAlert(PipelineAlertInput{
		Event:              "schedule",
		Toolchain:          "success",
		Recovery:           "success",
		Build:              "success",
		PublicationAllowed: "false",
	})
	if d.Action != "noop" || d.Reason != "routine_publication_gate" {
		t.Fatalf("expected routine noop: %+v", d)
	}

	// Unrecovered VPN failure escalates.
	d = EvaluatePipelineAlert(PipelineAlertInput{
		Event:           "schedule",
		Toolchain:       "success",
		Build:           "success",
		VPN:             "failure",
		Collect:         "failure",
		PartialVerified: "false",
	})
	if d.Action != "alert" || len(d.Failed) != 2 {
		t.Fatalf("expected alert on unrecovered VPN failure: %+v", d)
	}

	// Upstream drift escalates.
	d = EvaluatePipelineAlert(PipelineAlertInput{
		Event:         "schedule",
		Toolchain:     "success",
		Build:         "success",
		UpstreamDrift: "true",
	})
	if d.Action != "alert" || d.Failed[0] != "upstream_drift" {
		t.Fatalf("expected alert on upstream drift: %+v", d)
	}
}

func TestFilterWatchdogIncidentsSuppressesSelfHealedAndHistorical(t *testing.T) {
	doc := map[string]any{
		"cycles": []any{"2026-12-18", "2026-12-19", "2026-12-20"},
		"job_observations": []any{
			map[string]any{
				"run_id":      int64(101),
				"run_kind":    "build_not_confirmed",
				"build":       "success",
				"collector":   "success",
				"quarantine":  "success",
				"promotion":   "success",
				"failed_jobs": []any{map[string]any{"name": "weekly-vpn-measure (1)"}},
			},
			map[string]any{
				"run_id":      int64(102),
				"run_kind":    "build_completed_observed",
				"build":       "success",
				"failed_jobs": []any{},
			},
		},
		"incidents": []any{
			map[string]any{"key": "k-late", "cycle": "2026-12-20", "kind": "late"},
			map[string]any{"key": "k-partial", "cycle": "2026-12-20", "kind": "execution", "details": map[string]any{"run_id": int64(101)}},
			map[string]any{"key": "k-old-missing", "cycle": "2026-12-18", "kind": "missing"},
		},
	}
	res, err := FilterWatchdogIncidents(doc)
	if err != nil {
		t.Fatal(err)
	}
	if res.Action != "close" || len(res.Actionable) != 0 || len(res.Suppressed) != 3 {
		t.Fatalf("expected all 3 suppressed, got %+v", res)
	}

	// Current-cycle unrecovered execution failure stays actionable.
	doc["incidents"] = append(doc["incidents"].([]any),
		map[string]any{"key": "k-real-fail", "cycle": "2026-12-20", "kind": "execution", "details": map[string]any{"run_id": int64(999)}},
	)
	res, err = FilterWatchdogIncidents(doc)
	if err != nil {
		t.Fatal(err)
	}
	if res.Action != "alert" || len(res.Actionable) != 1 || res.Actionable[0].Key != "k-real-fail" {
		t.Fatalf("expected single actionable alert, got %+v", res)
	}
}
