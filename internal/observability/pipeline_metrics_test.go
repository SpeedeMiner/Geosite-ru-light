package observability

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestPipelineMetricsRatioWilsonAndCohorts(t *testing.T) {
	r0 := metricsRatio(0, 0, nil)
	if r0["status"] != MetricsNotInstrumented || r0["value"] != nil {
		t.Fatalf("expected NOT_INSTRUMENTED for 0/0, got %v", r0)
	}
	r1 := metricsRatio(0, 3, nil)
	if r1["value"].(float64) != 0 {
		t.Fatalf("expected 0 for 0/3, got %v", r1)
	}
	if metricsWilson(0, 0) != nil {
		t.Fatalf("expected nil wilson for 0/0")
	}
	ci := metricsWilson(5, 10)
	if math.Abs(ci[0]-0.236593) > 1e-5 || math.Abs(ci[1]-0.763407) > 1e-5 {
		t.Fatalf("unexpected wilson CI: %v", ci)
	}

	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	cohort := []any{
		map[string]any{"host": "old.example", "first_seen_at": "2026-11-01T00:00:00Z", "first_seen_quality": "observed"},
		map[string]any{"host": "recent.example", "first_seen_at": "2026-12-09T00:00:00Z", "first_seen_quality": "observed"},
		map[string]any{"host": "unknown.example", "first_seen_at": "2026-11-01T00:00:00Z", "first_seen_quality": "retained_only"},
	}
	state := map[string]any{
		"domains": map[string]any{
			"old.example":    map[string]any{"quarantine_status": "promoted", "applied_commit": strings.Repeat("a", 40), "applied_at": "2026-11-02T00:00:00Z"},
			"recent.example": map[string]any{"quarantine_status": "promoted", "applied_commit": strings.Repeat("b", 40), "applied_at": "2026-12-09T12:00:00Z"},
		},
	}
	res, err := evaluatePipelineMetrics(pipelineMetricsInput{State: state, Cohort: cohort, AsOf: now, HorizonDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	m := res["metrics"].(map[string]any)
	if len(m) != len(pipelineMetricNames) {
		t.Fatalf("expected %d metrics, got %d", len(pipelineMetricNames), len(m))
	}
	conv := m["Discovery-to-promotion conversion"].(map[string]any)
	if conv["numerator"].(int64) != 1 || conv["denominator"].(int64) != 1 || conv["right_censored"].(int64) != 1 || conv["unknown_first_seen"].(int64) != 1 {
		t.Fatalf("unexpected conversion: %v", conv)
	}
	if m["Time-to-promotion"].(map[string]any)["n"].(int) != 2 || m["Time-to-discovery"].(map[string]any)["status"] != MetricsNotInstrumented {
		t.Fatalf("unexpected latency metrics")
	}
}
