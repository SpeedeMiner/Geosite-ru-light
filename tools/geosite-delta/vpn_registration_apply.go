package main

import "fmt"

type vpnRegistrationApplyRequest struct {
	Day     string                     `json:"day"`
	Run     string                     `json:"run"`
	Daily   bool                       `json:"daily"`
	Scope   bool                       `json:"scope"`
	Rows    map[string]vpnAdmissionRow `json:"rows"`
	Results map[string]vpnAdmissionRow `json:"results"`
	Retry   map[string]vpnAdmissionRow `json:"retry"`
}

// Apply only registration-owned fields to the caller's existing rows.
func vpnRegistrationApply(r vpnRegistrationApplyRequest) (map[string]vpnAdmissionRow, error) {
	if _, err := vpnSchedulerDay(r.Day); err != nil || r.Run == "" {
		return nil, fmt.Errorf("invalid registration cycle")
	}
	if r.Scope && !r.Daily {
		return nil, fmt.Errorf("scope requires daily cycle")
	}
	patches := map[string]vpnAdmissionRow{}
	for host, result := range r.Results {
		row, ok := r.Rows[host]
		if !ok || !vpnValidHost(host) || compactDiscoveryTarget(host) || result == nil {
			return nil, fmt.Errorf("invalid registration target")
		}
		if r.Scope {
			scope := map[string]any{"cycle_key": r.Day, "run_id": r.Run, "registration": result}
			if journalParkingScopeEvidence(host, vpnAdmissionString(row["cycle_key"]), vpnAdmissionText(row["last_run_id"]), scope) {
				patches[host] = vpnAdmissionRow{"parking_scope": scope}
			}
			continue
		}
		if result["reason"] == "batch_budget_exhausted" {
			continue
		}
		published := row["source"] == "unknown_rotation" || row["published_rule"] == true
		key, cycle := "candidate_registration_pending", "last_week_key"
		checked := "registration_checked_week"
		if published {
			key = "registration_pending"
		}
		if r.Daily {
			cycle = "cycle_key"
			checked = "registration_checked_cycle"
		}
		patch := vpnAdmissionRow{"registration": result, checked: r.Day, key: false}
		if r.Daily {
			if retry := r.Retry[vpnAdmissionString(result["status"])]; retry != nil {
				patch["registration_retry"] = retry
			}
		}
		if result["status"] == "unregistered" {
			patch["last_status"] = "UNREGISTERED"
			if published {
				if result["registrable_domain"] != host {
					patch["eligibility_reason"] = "unregistered_parent_scope"
					patch["manual_removal_review"] = true
				} else if row[cycle] != r.Day {
					patch["eligibility_reason"] = "registration_requires_fresh_cycle"
				} else {
					patch["quarantine_status"] = "ready_for_unregistered_exclusion"
				}
			} else {
				patch["quarantine_status"] = "evicted"
				patch["eligibility_reason"] = "unregistered_candidate"
			}
		}
		patches[host] = patch
	}
	return patches, nil
}
