package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// Special transitions require independently validated registry bindings.
// Ordinary observations are assembled after this admission pass.
type vpnStateTransitionsRequest struct {
	Admission vpnStateAdmitRequest                `json:"admission"`
	Recovery  map[string]vpnRecoveryRecordRequest `json:"recovery"`
	Archive   map[string]vpnMonitorArchiveRequest `json:"archive"`
}

type vpnStateTransition struct {
	Admission vpnStateAdmitted `json:"admission"`
	Recovery  map[string]any   `json:"recovery"`
	Archive   string           `json:"archive"`
}

func vpnStateTransitions(r vpnStateTransitionsRequest) ([]vpnStateTransition, error) {
	admitted, err := vpnStateAdmit(r.Admission)
	if err != nil {
		return nil, err
	}
	out := make([]vpnStateTransition, len(admitted))
	recoveryUsed, archiveUsed := 0, 0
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
	}
	if recoveryUsed != len(r.Recovery) || archiveUsed != len(r.Archive) {
		return nil, fmt.Errorf("unexpected VPN transition binding")
	}
	return out, nil
}

func vpnStateTransitionsCommand(raw []byte) error {
	var request vpnStateTransitionsRequest
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	d.DisallowUnknownFields()
	if d.Decode(&request) != nil || d.Decode(new(any)) != io.EOF {
		return fmt.Errorf("invalid VPN State transitions request")
	}
	result, err := vpnStateTransitions(request)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
