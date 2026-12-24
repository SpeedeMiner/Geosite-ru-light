package main

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"regexp"
)

var vpnPersistDayPattern = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)

func vpnPersistIdentity(report map[string]any, sha any, mode string, current bool) (map[string]any, error) {
	event := os.Getenv("GITHUB_EVENT_NAME")
	full := event == "workflow_dispatch" && os.Getenv("GITHUB_REF") == "refs/heads/main" && os.Getenv("FULL_WEEKLY_RUN") == "true"
	if os.Getenv("GITHUB_REF") != "refs/heads/main" || (event != "schedule" && !full) ||
		report["event"] != event || vpnPersistTruthy(report["full_weekly_run"]) != full {
		return nil, fmt.Errorf("state writes restricted to trusted main schedule")
	}
	for _, kv := range [][2]string{{"source_run", "GITHUB_RUN_ID"}, {"source_sha", "GITHUB_SHA"}, {"source_attempt", "GITHUB_RUN_ATTEMPT"}} {
		if report[kv[0]] == nil || fmt.Sprint(report[kv[0]]) != os.Getenv(kv[1]) {
			return nil, fmt.Errorf("state report provenance mismatch")
		}
	}
	base := os.Getenv("GITHUB_SHA")
	if !vpnCommitID.MatchString(base) {
		return nil, fmt.Errorf("invalid main SHA")
	}
	if mode == "research" || mode == "reservation" {
		if err := vpnEvidenceIdentityCheck(report, true); err != nil {
			return nil, err
		}
		targets, ok := report["targets"].([]any)
		batches, bOK := vpnEvidenceInt(report["batch_count"])
		_, hasTip := report["state_tip"]
		_, fullOK := report["full_weekly_run"].(bool)
		if (mode == "research" && (!ok || len(targets) != 0 || !bOK || batches != 0)) ||
			!ok || !bOK || !hasTip || !fullOK || report["week_key"] != nil {
			if mode == "reservation" {
				return nil, fmt.Errorf("reservation requires a daily effective plan")
			}
			return nil, fmt.Errorf("research-only persistence requires an empty daily effective plan")
		}
		if tip := report["state_tip"]; tip != nil && !vpnBindingMatches(tip, vpnCommitID) {
			return nil, fmt.Errorf("invalid plan state tip")
		}
		if sha != os.Getenv("VPN_PLAN_SHA256") || !vpnBindingMatches(sha, vpnStateSHA) {
			return nil, fmt.Errorf("effective research plan digest mismatch")
		}
		cycle, valid := vpnBindingDay(report["cycle_key"])
		if !valid || cycle.Format(vpnDayLayout) != os.Getenv("VPN_CYCLE_KEY") {
			return nil, fmt.Errorf("research plan cycle mismatch")
		}
		kind := "research_only"
		if mode == "reservation" {
			kind = "reservation"
		}
		return map[string]any{"receipt_version": json.Number("2"), "base": base, "run": report["source_run"], "attempt": report["source_attempt"],
			"event": event, "full_weekly_run": full, "cycle": report["cycle_key"], "cycle_kind": kind,
			"report_sha256": nil, "plan_sha256": sha, "evidence_contract": report["evidence_contract"]}, nil
	}
	if mode != "report" {
		return nil, fmt.Errorf("invalid persistence identity mode")
	}
	missing, err := vpnOmittedTargets(report)
	if err != nil {
		return nil, err
	}
	_, hasContract := report["evidence_contract"]
	if current || hasContract {
		version, versionOK := vpnEvidenceInt(report["evidence_contract"])
		total, tOK := vpnEvidenceInt(report["targets"])
		complete, cOK := vpnEvidenceInt(report["complete"])
		utls, uOK := vpnEvidenceInt(report["utls_complete"])
		errors, eOK := report["errors"].([]any)
		skipped, sOK := report["skipped"].([]any)
		_, fullOK := report["full_weekly_run"].(bool)
		_, hasTip := report["state_tip"]
		if !versionOK || version != vpnEvidenceVersion || !vpnBindingMatches(report["plan_sha256"], vpnStateSHA) ||
			!hasTip || !vpnBindingMatches(report["cycle_key"], vpnPersistDayPattern) || report["week_key"] != nil ||
			!fullOK || !eOK || len(errors) != 0 || !sOK || len(skipped) != 0 || !tOK || total <= 0 ||
			!cOK || !uOK || complete != total-int64(len(missing)) || utls != complete || complete <= 0 {
			return nil, fmt.Errorf("current complete daily evidence required")
		}
		if tip := report["state_tip"]; tip != nil && !vpnBindingMatches(tip, vpnCommitID) {
			return nil, fmt.Errorf("invalid plan state tip")
		}
	}
	if current && sha != os.Getenv("VPN_REPORT_SHA256") {
		return nil, fmt.Errorf("collector report digest mismatch")
	}
	cycle := report["cycle_key"]
	kind := "daily"
	if !vpnPersistTruthy(cycle) {
		cycle = report["week_key"]
		kind = "legacy_weekly"
	}
	day, ok := vpnBindingDay(cycle)
	if !ok {
		return nil, fmt.Errorf("invalid report cycle")
	}
	if current && day.Format(vpnDayLayout) != os.Getenv("VPN_CYCLE_KEY") {
		return nil, fmt.Errorf("report cycle differs from current CI plan")
	}
	return map[string]any{"receipt_version": json.Number("2"), "base": base, "run": report["source_run"], "attempt": report["source_attempt"],
		"event": event, "full_weekly_run": full, "cycle": cycle, "cycle_kind": kind, "report_sha256": sha,
		"plan_sha256": report["plan_sha256"], "evidence_contract": report["evidence_contract"]}, nil
}

func vpnPersistTruthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case json.Number:
		n, err := x.Float64()
		return err != nil || n != 0
	case []any:
		return len(x) != 0
	case map[string]any:
		return len(x) != 0
	default:
		return true
	}
}

// The prepared receipt binds the exact identity and stored bytes. Git ref
// checks and logical State validation are still required before any push.
func vpnPersistProof(proof, identity map[string]any, sha any) error {
	if proof == nil || identity == nil || len(proof) != len(identity)+3 {
		return fmt.Errorf("state receipt identity or content mismatch")
	}
	for _, k := range []string{"tip", "sha256", "changed"} {
		if _, ok := proof[k]; !ok {
			return fmt.Errorf("state receipt identity or content mismatch")
		}
	}
	for k, v := range identity {
		actual, ok := proof[k]
		if !ok || !reflect.DeepEqual(actual, v) {
			return fmt.Errorf("state receipt identity or content mismatch")
		}
	}
	n, ok := vpnEvidenceInt(proof["changed"])
	if !vpnBindingMatches(sha, vpnStateSHA) || journalString(proof["sha256"]) != journalString(sha) || !ok || n < 0 {
		return fmt.Errorf("state receipt identity or content mismatch")
	}
	return nil
}

