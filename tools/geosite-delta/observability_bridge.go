package main

import (
	"github.com/SpeedeMiner/Geosite-ru-light/internal/observability"
)

var telemetryAllFields = observability.TelemetryAllFields

func observabilityDeps() observability.Deps {
	return observability.Deps{
		ReadLogicalState: stateReadLogical,
		DiscoveryDeny:    discoveryDeny,
		DiscoveryShared:  discoveryShared,
		Covered: func(ruleset observability.RuleSet, domain string, isRoot bool) bool {
			return covered(rules{roots: ruleset.Roots, full: ruleset.Full, opaque: ruleset.Opaque}, domain, isRoot)
		},
		CompactTarget: compactDiscoveryTarget,
	}
}

func scheduleWatchdogCommand(args []string) error { return observability.ScheduleWatchdogCommand(args) }
func scheduleIncidentsCommand(args []string) error {
	return observability.ScheduleIncidentsCommand(args)
}
func scheduleAlertEvalCommand(args []string) error {
	return observability.ScheduleAlertEvalCommand(args)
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
