package observability

import (
	"fmt"
	"strings"
)

const MetricsNotInstrumented = "NOT_INSTRUMENTED"

var TelemetryAllFields = []string{"dns", "tcp", "tls", "http", "ct", "shodan", "rdap", "whois", "canary", "cache_hits", "cache_lookups"}

var telemetryAllFields = TelemetryAllFields

func metricsNonNegInt(v any) (int64, bool) {
	n, ok := ScheduleJSONInt64(v)
	return n, ok && n >= 0
}

func TelemetryCombine(reports []any) map[string]any {
	vals := make(map[string]int64, len(telemetryAllFields))
	missing := make(map[string]bool)
	for _, r := range reports {
		rm, ok := r.(map[string]any)
		for _, k := range telemetryAllFields {
			if !ok {
				missing[k] = true
				continue
			}
			if n, valid := metricsNonNegInt(rm[k]); valid {
				vals[k] += n
			} else {
				missing[k] = true
			}
		}
	}
	out := make(map[string]any, len(telemetryAllFields))
	for _, k := range telemetryAllFields {
		if missing[k] {
			out[k] = MetricsNotInstrumented
		} else {
			out[k] = vals[k]
		}
	}
	return out
}
func MetricsHostMatchesRules(host string, rulesMap map[string]any) bool {
	if exact, ok := rulesMap["domain"].([]any); ok {
		for _, e := range exact {
			if s, ok := e.(string); ok && s == host {
				return true
			}
		}
	}
	if suffix, ok := rulesMap["domain_suffix"].([]any); ok {
		for _, s := range suffix {
			if root, ok := s.(string); ok && (host == root || strings.HasSuffix(host, "."+root)) {
				return true
			}
		}
	}
	return false
}
func ReadLogicalStateBytes(raw []byte, deps ...Deps) (map[string]any, error) {
	d := firstDeps(deps)
	if d.ReadLogicalState == nil {
		return nil, fmt.Errorf("logical state reader dependency is required")
	}
	return d.ReadLogicalState(raw)
}
