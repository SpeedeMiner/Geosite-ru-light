package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// State admission grants temporal credit only to complete scheduled reports.
// Registry-backed recovery and terminal archive transitions are checked by
// their existing handlers before any State is committed.
type vpnStateAdmitRequest struct {
	Report   vpnAdmissionRow            `json:"report"`
	Rows     []vpnAdmissionRow          `json:"rows"`
	Missing  []vpnAdmissionRow          `json:"missing"`
	Prior    map[string]vpnAdmissionRow `json:"prior"`
	HasDaily bool                       `json:"has_daily"`
}

type vpnStateAdmitted struct {
	Action             string       `json:"action"`
	Source             string       `json:"source"`
	Published          bool         `json:"published"`
	ASNs               []string     `json:"asns"`
	QuorumMode         string       `json:"quorum_mode,omitempty"`
	DirectCorroborated bool         `json:"direct_corroborated,omitempty"`
	Credit             creditResult `json:"credit"`
}

var vpnStateCohorts = map[string]string{
	"weekly_unknown": "unknown_rotation", "weekly_delta": "external_candidate",
	"weekly_hold": "external_candidate", "corporate_audit": "corporate_audit",
	"published_parking": "published_parking",
}

func vpnStateAdmit(r vpnStateAdmitRequest) ([]vpnStateAdmitted, error) {
	report := r.Report
	rotationDays := 0
	if raw, exists := report["rotation_days"]; exists {
		n, ok := vpnEvidenceInt(raw)
		if !ok || n < 1 || n > 25000 {
			return nil, fmt.Errorf("invalid rotation period")
		}
		rotationDays = int(n)
	}
	event := vpnAdmissionString(report["event"])
	daily := vpnAdmissionTruthy(report["cycle_key"])
	_, targetsAreInt := report["targets"].(json.Number)
	if daily != r.HasDaily || vpnAdmissionText(report["schema_version"]) != "2" ||
		(event != "schedule" && !(event == "workflow_dispatch" && vpnAdmissionTrue(report["full_weekly_run"]))) ||
		vpnAdmissionTruthy(report["errors"]) || vpnAdmissionTruthy(report["skipped"]) ||
		!targetsAreInt || vpnAdmissionText(report["targets"]) != fmt.Sprint(len(r.Rows)+len(r.Missing)) ||
		vpnAdmissionText(report["utls_complete"]) != fmt.Sprint(len(r.Rows)) ||
		!vpnNumeric.MatchString(vpnAdmissionText(report["source_run"])) {
		return nil, fmt.Errorf("incomplete or non-scheduled uTLS evidence")
	}
	day := vpnAdmissionString(report["week_key"])
	if daily {
		day = vpnAdmissionString(report["cycle_key"])
	}
	date, err := time.Parse(time.DateOnly, day)
	if err != nil || (!daily && date.Weekday() != time.Monday) {
		return nil, fmt.Errorf("invalid VPN report cycle")
	}
	seen := map[string]bool{}
	counts := map[string]int{}
	for _, group := range [][]vpnAdmissionRow{r.Rows, r.Missing} {
		for _, row := range group {
			host := vpnAdmissionString(row["host"])
			if host == "" || seen[host] {
				return nil, fmt.Errorf("report partition mismatch")
			}
			seen[host] = true
			counts[vpnAdmissionString(row["cohort"])]++
		}
	}
	if len(r.Missing) > 0 && !daily {
		return nil, fmt.Errorf("invalid omitted daily targets")
	}
	for _, row := range r.Missing {
		cohort := vpnAdmissionString(row["cohort"])
		if vpnStateCohorts[cohort] == "" && cohort != "retired_recovery" {
			return nil, fmt.Errorf("invalid omitted daily targets")
		}
	}
	if counts["retired_recovery"] > 10 || counts["published_parking"] > 10 {
		return nil, fmt.Errorf("recovery or published monitor target cap exceeded")
	}
	out := make([]vpnStateAdmitted, 0, len(r.Rows))
	for _, row := range r.Rows {
		host := vpnAdmissionString(row["host"])
		cohort := vpnAdmissionString(row["cohort"])
		a := vpnStateAdmitted{Action: "observe"}
		if cohort == "retired_recovery" {
			a.Action = "recover"
			out = append(out, a)
			continue
		}
		a.Source = vpnStateCohorts[cohort]
		rule := vpnAdmissionString(row["rule_type"])
		verdicts := vpnAdmissionMap(row["asn_verdicts"])
		quorumMode := vpnAdmissionString(row["quorum_mode"])
		minASNs := 2
		if quorumMode == "single_ru_asn" {
			minASNs = 1
		}
		if !vpnValidHost(host) || compactDiscoveryTarget(host) || a.Source == "" ||
			(rule != "full" && rule != "domain") || !vpnAdmissionTrue(row["utls_complete"]) || len(verdicts) < minASNs {
			return nil, fmt.Errorf("invalid quarantine evidence: %s", host)
		}
		if quorumMode == "single_ru_asn" && len(verdicts) == 1 {
			a.QuorumMode = "single_ru_asn"
		} else if len(verdicts) >= 2 {
			a.QuorumMode = "dual_ru_asn"
		}
		values := map[string]bool{}
		for asn, value := range verdicts {
			v := vpnAdmissionString(value)
			if !vpnNumeric.MatchString(asn) || strings.Trim(asn, "0") == "" || !vpnStateVerdicts[v] {
				return nil, fmt.Errorf("invalid quarantine evidence: %s", host)
			}
			a.ASNs = append(a.ASNs, asn)
			values[v] = true
		}
		sort.Strings(a.ASNs)
		if values["VPN_EXIT_DEGRADED"] {
			a.Action = "skip"
			out = append(out, a)
			continue
		}
		a.Published = a.Source == "unknown_rotation" || vpnAdmissionTrue(row["published_rule"])
		checked := vpnAdmissionString(row["last_checked_at"])
		prior := r.Prior[host]
		status := vpnAdmissionString(prior["quarantine_status"])
		if cohort == "published_parking" {
			t, e := time.Parse(time.RFC3339Nano, checked)
			if !daily || event != "schedule" || vpnAdmissionText(report["evidence_contract"]) != "2" ||
				!vpnStateSHA.MatchString(vpnAdmissionString(report["plan_sha256"])) ||
				!vpnAdmissionTrue(row["published_rule"]) || rule != "full" || e != nil ||
				t.UTC().Format(time.DateOnly) != day {
				return nil, fmt.Errorf("invalid published parking monitor evidence")
			}
			if status == "excluded" || status == "promoted" {
				a.Action = "archive_observe"
				prior = nil
			} else if prior != nil && vpnAdmissionString(prior["source"]) != cohort {
				if prior["source"] != "unknown_rotation" || !vpnAdmissionTruthy(prior["parking_receipts"]) || rule != "full" {
					return nil, fmt.Errorf("monitor cannot overwrite other evidence history")
				}
				a.Source = "unknown_rotation"
			}
		}
		if prior != nil && (status == "excluded" || status == "promoted" || (status == "evicted" && !a.Published)) {
			a.Action = "skip"
			out = append(out, a)
			continue
		}
		raw, err := json.Marshal(prior)
		var previous *creditCycle
		if err != nil || json.Unmarshal(raw, &previous) != nil {
			return nil, fmt.Errorf("invalid prior credit")
		}
		sorted := make([]string, 0, len(values))
		for v := range values {
			sorted = append(sorted, v)
		}
		sort.Strings(sorted)
		if len(a.ASNs) == 1 && len(sorted) == 1 {
			a.DirectCorroborated = vpnDirectParkingCorroborated(row, sorted[0])
		}
		period := rotationDays
		if cohort == vpnMonitorCohort {
			period = 0 // Parking monitoring has its own nine-day cadence.
		}
		a.Credit, err = decideCredit(creditRequest{Host: host, Source: a.Source, Rule: rule,
			Published: a.Published, Checked: checked, Day: day, Run: vpnAdmissionText(report["source_run"]),
			Daily: daily, Scheduled: event == "schedule",
			EarlyAllowed:        event == "workflow_dispatch" && vpnAdmissionTrue(report["full_weekly_run"]),
			SingleRUUnconfirmed: len(a.ASNs) == 1 && !a.DirectCorroborated,
			Prior:               previous, Values: sorted, Contradictory: vpnAdmissionTrue(row["contradictory"]), RotationDays: period})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", host, err)
		}
		if a.Credit.Skip {
			a.Action = "skip"
		}
		out = append(out, a)
	}
	return out, nil
}
