package observability

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
)

type ScheduleAlertDecision struct {
	Action     string   `json:"action"` // "alert", "close", or "noop"
	Reason     string   `json:"reason"`
	Suppressed []string `json:"suppressed,omitempty"`
	Failed     []string `json:"failed,omitempty"`
}

type PipelineAlertInput struct {
	Event               string
	Toolchain           string
	Recovery            string
	RecoveryDisposition string
	Build               string
	Publish             string
	Delivery            string
	PublicationCheck    string
	PublicationAllowed  string
	RehearsalSkip       string
	UpstreamDrift       string
	Corporate           string
	Review              string
	Plan                string
	Reservation         string
	Kit                 string
	VPN                 string
	Collect             string
	PartialVerified     string
	Quarantine          string
	Promotion           string
	Official            string
	OfficialOutcome     string
}

func isFailedOrCancelled(result string) bool {
	return result == "failure" || result == "cancelled"
}

// EvaluatePipelineAlert decides whether a scheduled/manual pipeline run
// warrants an alert, closes an existing alert, or is a silent no-op.
// Self-healed recoveries, partial VPN shard failures recovered by collector+
// quarantine+promotion, optional official-endpoints errors, and routine
// review/freshness gate waits are suppressed without creating issue noise.
func EvaluatePipelineAlert(in PipelineAlertInput) ScheduleAlertDecision {
	var failed, suppressed []string
	check := func(name, result string) {
		if isFailedOrCancelled(result) {
			failed = append(failed, name)
		}
	}

	check("build-toolchain", in.Toolchain)
	check("recovery", in.Recovery)
	check("build", in.Build)
	check("publish", in.Publish)
	check("post-publish", in.Delivery)
	check("publication-check", in.PublicationCheck)
	check("corporate-audit", in.Corporate)
	check("weekly-review", in.Review)
	check("weekly-vpn-plan", in.Plan)
	check("weekly-vpn-reserve", in.Reservation)
	check("weekly-vpn-kit", in.Kit)
	check("weekly-vpn-collect", in.Collect)
	check("weekly-vpn-quarantine", in.Quarantine)
	check("auto-promotion", in.Promotion)

	if isFailedOrCancelled(in.VPN) {
		selfHealedPartial := in.Collect == "success" &&
			in.PartialVerified == "true" &&
			in.Quarantine == "success" &&
			in.Promotion == "success"
		if selfHealedPartial {
			suppressed = append(suppressed, "self_healed_partial_vpn_shard")
		} else {
			failed = append(failed, "weekly-vpn-measure")
		}
	}

	if isFailedOrCancelled(in.Official) || (in.Official == "success" && in.OfficialOutcome != "" && in.OfficialOutcome != "success") {
		suppressed = append(suppressed, "optional_official_endpoints")
	}

	if in.UpstreamDrift == "true" {
		failed = append(failed, "upstream_drift")
	}

	if len(failed) > 0 {
		return ScheduleAlertDecision{
			Action:     "alert",
			Reason:     "unrecovered_failure",
			Suppressed: suppressed,
			Failed:     failed,
		}
	}

	if in.Recovery == "success" && in.RecoveryDisposition == "delivery_verified" {
		suppressed = append(suppressed, "self_healed_publication")
		return ScheduleAlertDecision{
			Action:     "close",
			Reason:     "self_healed_publication",
			Suppressed: suppressed,
		}
	}

	if in.Build == "skipped" && in.RecoveryDisposition == "refs_committed" {
		suppressed = append(suppressed, "recovery_in_progress")
		return ScheduleAlertDecision{
			Action:     "noop",
			Reason:     "recovery_in_progress",
			Suppressed: suppressed,
		}
	}

	if in.Build == "skipped" || (in.Event == "schedule" && in.RecoveryDisposition != "" && in.RecoveryDisposition != "idle") {
		return ScheduleAlertDecision{
			Action:     "noop",
			Reason:     "recovery_only_run",
			Suppressed: suppressed,
		}
	}

	if in.RehearsalSkip == "true" {
		suppressed = append(suppressed, "rehearsal_skip")
		return ScheduleAlertDecision{
			Action:     "noop",
			Reason:     "rehearsal_skip",
			Suppressed: suppressed,
		}
	}

	if in.PublicationAllowed == "false" {
		suppressed = append(suppressed, "routine_publication_gate")
		return ScheduleAlertDecision{
			Action:     "noop",
			Reason:     "routine_publication_gate",
			Suppressed: suppressed,
		}
	}

	return ScheduleAlertDecision{
		Action:     "close",
		Reason:     "healthy",
		Suppressed: suppressed,
	}
}

type WatchdogAlertIncident struct {
	Key    string `json:"key"`
	Cycle  string `json:"cycle"`
	Kind   string `json:"kind"`
	Reason string `json:"reason,omitempty"`
}

type WatchdogAlertDecision struct {
	Action     string                  `json:"action"` // "alert" or "close"
	Actionable []WatchdogAlertIncident `json:"actionable"`
	Suppressed []WatchdogAlertIncident `json:"suppressed"`
}

// FilterWatchdogIncidents suppresses routine cron jitter ("late"),
// self-healed partial VPN shard/optional job failures, and historical
// execution/missing incidents superseded by a later green scheduled run.
func FilterWatchdogIncidents(doc map[string]any) (WatchdogAlertDecision, error) {
	if doc == nil {
		return WatchdogAlertDecision{}, fmt.Errorf("invalid watchdog incidents document")
	}
	obsByRun := map[int64]map[string]any{}
	latestGreenCycle := ""
	if obsList, ok := doc["job_observations"].([]any); ok {
		for _, raw := range obsList {
			obs, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if rid, ok := ScheduleJSONInt64(obs["run_id"]); ok {
				obsByRun[rid] = obs
			}
		}
	}

	// Determine the latest cycle with a clean green build_completed_observed run.
	if rawInc, ok := doc["incidents"].([]any); ok {
		// Track cycles that have any non-late incident (execution, missing, multiple, etc.).
		badCycles := map[string]bool{}
		for _, raw := range rawInc {
			inc, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			kind, _ := inc["kind"].(string)
			if kind != "late" {
				if c, ok := inc["cycle"].(string); ok && c != "" {
					badCycles[c] = true
				}
			}
		}
		// Only trust a cycle as green if an actual clean build_completed_observed
		// run exists for that exact cycle.
		confirmedGreenCycles := map[string]bool{}
		for _, obs := range obsByRun {
			failed, _ := obs["failed_jobs"].([]any)
			obsCycle, _ := obs["cycle"].(string)
			if obsCycle != "" && obs["run_kind"] == "build_completed_observed" && len(failed) == 0 {
				confirmedGreenCycles[obsCycle] = true
			}
		}
		if cycles, ok := doc["cycles"].([]any); ok {
			for _, cRaw := range cycles {
				c, ok := cRaw.(string)
				if !ok || badCycles[c] || !confirmedGreenCycles[c] {
					continue
				}
				if c > latestGreenCycle {
					latestGreenCycle = c
				}
			}
		}
	}

	decision := WatchdogAlertDecision{
		Action:     "close",
		Actionable: []WatchdogAlertIncident{},
		Suppressed: []WatchdogAlertIncident{},
	}
	rawIncidents, ok := doc["incidents"].([]any)
	if !ok {
		return decision, fmt.Errorf("watchdog incidents missing incidents array")
	}

	for _, raw := range rawIncidents {
		inc, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		entry := WatchdogAlertIncident{
			Key:   fmt.Sprint(inc["key"]),
			Cycle: fmt.Sprint(inc["cycle"]),
			Kind:  fmt.Sprint(inc["kind"]),
		}
		if entry.Kind == "late" {
			entry.Reason = "routine_cron_jitter"
			decision.Suppressed = append(decision.Suppressed, entry)
			continue
		}

		details, _ := inc["details"].(map[string]any)
		if entry.Kind == "execution" && details != nil {
			if rid, ok := ScheduleJSONInt64(details["run_id"]); ok {
				if obs := obsByRun[rid]; obs != nil && isSelfHealedRunObservation(obs) {
					entry.Reason = "self_healed_partial_or_optional_job"
					decision.Suppressed = append(decision.Suppressed, entry)
					continue
				}
			}
		}

		if (entry.Kind == "execution" || entry.Kind == "missing") && latestGreenCycle != "" && entry.Cycle < latestGreenCycle {
			entry.Reason = "superseded_by_later_green_cycle"
			decision.Suppressed = append(decision.Suppressed, entry)
			continue
		}

		decision.Actionable = append(decision.Actionable, entry)
	}

	if len(decision.Actionable) > 0 {
		decision.Action = "alert"
	}
	return decision, nil
}

func isSelfHealedRunObservation(obs map[string]any) bool {
	failedJobs, ok := obs["failed_jobs"].([]any)
	if !ok || len(failedJobs) == 0 {
		return false
	}
	sawVPN := false
	for _, raw := range failedJobs {
		job, ok := raw.(map[string]any)
		if !ok {
			return false
		}
		name, _ := job["name"].(string)
		switch {
		case strings.HasPrefix(name, "weekly-vpn-measure"):
			sawVPN = true
		case name == "official-endpoints":
			// Optional documentation research job.
		default:
			return false
		}
	}
	if sawVPN {
		return obs["collector"] == "success" && obs["quarantine"] == "success" && obs["promotion"] == "success"
	}
	return obs["build"] == "success"
}

func ScheduleAlertEvalCommand(args []string) error {
	fs := flag.NewFlagSet("schedule-alert-eval", flag.ContinueOnError)
	pipeline := fs.Bool("pipeline", false, "evaluate blank.yml pipeline job outcomes from environment")
	watchdogFile := fs.String("watchdog-incidents", "", "filter schedule-incidents.json for actionable alerts")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pipeline == (*watchdogFile != "") {
		return fmt.Errorf("usage: geosite-delta schedule-alert-eval (--pipeline | --watchdog-incidents FILE)")
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if *pipeline {
		in := PipelineAlertInput{
			Event:               os.Getenv("GITHUB_EVENT_NAME"),
			Toolchain:           os.Getenv("TOOLCHAIN_RESULT"),
			Recovery:            os.Getenv("RECOVERY_RESULT"),
			RecoveryDisposition: os.Getenv("RECOVERY_DISPOSITION"),
			Build:               os.Getenv("BUILD_RESULT"),
			Publish:             os.Getenv("PUBLISH_RESULT"),
			Delivery:            os.Getenv("DELIVERY_RESULT"),
			PublicationCheck:    os.Getenv("PUBLICATION_CHECK_RESULT"),
			PublicationAllowed:  os.Getenv("PUBLICATION_ALLOWED"),
			RehearsalSkip:       os.Getenv("REHEARSAL_SKIP"),
			UpstreamDrift:       os.Getenv("UPSTREAM_DRIFT"),
			Corporate:           os.Getenv("CORPORATE_RESULT"),
			Review:              os.Getenv("REVIEW_RESULT"),
			Plan:                os.Getenv("PLAN_RESULT"),
			Reservation:         os.Getenv("RESERVATION_RESULT"),
			Kit:                 os.Getenv("KIT_RESULT"),
			VPN:                 os.Getenv("VPN_RESULT"),
			Collect:             os.Getenv("COLLECT_RESULT"),
			PartialVerified:     os.Getenv("PARTIAL_VERIFIED"),
			Quarantine:          os.Getenv("QUARANTINE_RESULT"),
			Promotion:           os.Getenv("PROMOTION_RESULT"),
			Official:            os.Getenv("OFFICIAL_RESULT"),
			OfficialOutcome:     os.Getenv("OFFICIAL_OUTCOME"),
		}
		return enc.Encode(EvaluatePipelineAlert(in))
	}
	doc, err := scheduleReadJSONFile(*watchdogFile, 16*1024*1024)
	if err != nil {
		return err
	}
	decision, err := FilterWatchdogIncidents(doc)
	if err != nil {
		return err
	}
	return enc.Encode(decision)
}
