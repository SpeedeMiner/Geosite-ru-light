package main

import (
	"time"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/observability"
)

var telemetryAllFields = observability.TelemetryAllFields

func observabilityDeps() observability.Deps {
	return observability.Deps{
		ReadLogicalState: stateReadLogical,
		CanonicalState:   stateCodecCanonical,
		DiscoveryDeny:    discoveryDeny,
		DiscoveryShared:  discoveryShared,
		Covered: func(ruleset observability.RuleSet, domain string, isRoot bool) bool {
			return covered(rules{roots: ruleset.Roots, full: ruleset.Full, opaque: ruleset.Opaque}, domain, isRoot)
		},
		CompactTarget: compactDiscoveryTarget,
		ParkingPredict: func(evidence any, context map[string]any, registryPath string) (bool, error) {
			registry, err := readParkingRegistry(registryPath)
			if err != nil {
				return false, err
			}
			in := vpnClassificationInput{Evidence: evidence}
			if context != nil {
				if registration, ok := context["registration"].(map[string]any); ok {
					in.Registration = registration
				}
				if reviewed, ok := context["reviewed_state"].(string); ok {
					in.Reviewed = reviewed
				}
			}
			return vpnClassify(registry.annotate(in)).Code == "confirmed_parked", nil
		},
	}
}

func scheduleWatchdogCommand(args []string) error { return observability.ScheduleWatchdogCommand(args) }
func scheduleIncidentsCommand(args []string) error {
	return observability.ScheduleIncidentsCommand(args)
}
func pipelineMetricsCommand(args []string) error {
	return observability.PipelineMetricsCommand(args, observabilityDeps())
}
func cycleMetricsCommand(args []string) error {
	return observability.CycleMetricsCommand(args, observabilityDeps())
}
func auditCollapseCommand(args []string) error {
	return observability.AuditCollapseCommand(args, observabilityDeps())
}
func auditDeadCommand(args []string) error          { return observability.AuditDeadCommand(args) }
func telemetryCombine(reports []any) map[string]any { return observability.TelemetryCombine(reports) }

const metricsNotInstrumented = observability.MetricsNotInstrumented

func metricsHostMatchesRules(host string, rulesMap map[string]any) bool {
	return observability.MetricsHostMatchesRules(host, rulesMap)
}
func readLogicalStateBytes(raw []byte) (map[string]any, error) {
	return observability.ReadLogicalStateBytes(raw, observabilityDeps())
}
func scheduleJSONInt64(value any) (int64, bool)  { return observability.ScheduleJSONInt64(value) }
func scheduleDecodeJSON(raw []byte) (any, error) { return observability.ScheduleDecodeJSON(raw) }
func runCycleMetricsReport(root, output string, identity map[string]string, asOf time.Time, calibrationPath, registryPath string) (map[string]any, error) {
	return observability.RunCycleMetricsReport(root, output, identity, asOf, calibrationPath, registryPath, observabilityDeps())
}
func metricsParkingCalibration(fixture map[string]any, registryPath string) (map[string]any, error) {
	return observability.MetricsParkingCalibration(fixture, registryPath, observabilityDeps())
}
func loadOptionalJSONMap(path string) (map[string]any, error) {
	return observability.LoadOptionalJSONMap(path)
}
