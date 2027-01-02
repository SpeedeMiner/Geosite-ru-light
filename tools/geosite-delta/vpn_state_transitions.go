package main

import (
	"fmt"
)

// Special transitions require independently validated registry bindings.
// Ordinary observations are assembled using the same admitted decision.
type vpnStateTransitionsRequest struct {
	Admission vpnStateAdmitRequest                `json:"admission"`
	Recovery  map[string]vpnRecoveryRecordRequest `json:"recovery"`
	Archive   map[string]vpnMonitorArchiveRequest `json:"archive"`
	Registry  string                              `json:"registry"`
	Observe   map[string]vpnObserveRequest        `json:"observe"`
	Seeds     any                                 `json:"seeds"`
	Traffic   any                                 `json:"traffic"`
}

type vpnStateTransition struct {
	Admission vpnStateAdmitted `json:"admission"`
	Recovery  map[string]any   `json:"recovery"`
	Archive   string           `json:"archive"`
	Row       vpnAdmissionRow  `json:"row,omitempty"`
}

func vpnStateTransitions(r vpnStateTransitionsRequest) ([]vpnStateTransition, error) {
	admitted, err := vpnStateAdmit(r.Admission)
	if err != nil {
		return nil, err
	}
	out := make([]vpnStateTransition, len(admitted))
	recoveryUsed, archiveUsed := 0, 0
	var registry *parkingRegistry
	if r.Registry != "" {
		registry, err = readParkingRegistry(r.Registry)
		if err != nil {
			return nil, err
		}
	}
	for i, a := range admitted {
		host := vpnAdmissionString(r.Admission.Rows[i]["host"])
		out[i].Admission = a
		switch a.Action {
		case "recover":
			q, ok := r.Recovery[host]
			if !ok || q.Host != host {
				return nil, fmt.Errorf("missing recovery binding: %s", host)
			}
			// Use the admitted report identity and row, never a second copy
			// supplied by the caller.
			q.Report = r.Admission.Report
			q.Row = r.Admission.Rows[i]
			patch, err := vpnRecoveryRecord(q)
			if err != nil {
				return nil, err
			}
			out[i].Recovery = patch
			recoveryUsed++
		case "archive_observe":
			q, ok := r.Archive[host]
			if !ok || q.Host != host {
				return nil, fmt.Errorf("missing monitor binding: %s", host)
			}
			action, err := vpnMonitorArchive(q)
			if err != nil {
				return nil, err
			}
			if action == "" {
				return nil, fmt.Errorf("monitor cannot reopen incomplete terminal generation")
			}
			out[i].Archive = action
			archiveUsed++
		}
		if r.Observe != nil && (a.Action == "observe" || a.Action == "archive_observe") {
			q, ok := r.Observe[host]
			if !ok || registry == nil || vpnAdmissionString(q.Row["host"]) != host {
				return nil, fmt.Errorf("missing observation context: %s", host)
			}
			// Admission is the sole source of the decision and report identity.
			q.Admission, q.Report = a, r.Admission.Report
			q.Seeds, q.Traffic = r.Seeds, r.Traffic
			// Bind observation authority fields to the admitted report row.
			for _, key := range []string{"host", "rule_type", "published_rule", "cohort", "asn_verdicts", "contradictory", "quorum_mode", "direct_corroboration"} {
				if value, ok := r.Admission.Rows[i][key]; ok {
					q.Row[key] = value
				} else {
					delete(q.Row, key)
				}
			}
			if a.Action == "archive_observe" {
				q.Prior = vpnAdmissionRow{}
			}
			row, err := vpnObserve(q, registry)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", host, err)
			}
			out[i].Row = row
		}
	}
	if recoveryUsed != len(r.Recovery) || archiveUsed != len(r.Archive) {
		return nil, fmt.Errorf("unexpected VPN transition binding")
	}
	return out, nil
}
