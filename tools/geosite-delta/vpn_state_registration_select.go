package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

type vpnStateRegistrationPlan struct {
	Day       string                     `json:"day"`
	Daily     bool                       `json:"daily"`
	Credited  bool                       `json:"credited"`
	LastCycle string                     `json:"last_cycle"`
	Domains   map[string]vpnAdmissionRow `json:"domains"`
	Missing   []string                   `json:"missing"`
	Pending   []string                   `json:"pending"`
}

// Select due registrations only after a credited update. Omitted and pending
// hosts remain protected from backlog processing.
func vpnStateRegistrationSchedule(r vpnStateRegistrationPlan) (vpnRegistrationScheduleResult, error) {
	if !r.Credited || (r.Daily && r.LastCycle == r.Day) {
		return vpnRegistrationScheduleResult{Due: []string{}, Retry: map[string]map[string]string{}}, nil
	}
	excluded := map[string]bool{}
	for _, h := range r.Missing {
		excluded[h] = true
	}
	for _, h := range r.Pending {
		excluded[h] = true
	}
	rows := map[string]vpnRegistrationScheduleRow{}
	for host, row := range r.Domains {
		published := row["source"] == "unknown_rotation" || row["published_rule"] == true
		key := "candidate_registration_pending"
		if published {
			key = "registration_pending"
		}
		if excluded[host] || (r.Daily && !vpnAdmissionTruthy(row["cycle_key"])) || row[key] != true ||
			journalAdmissionInt(row["consecutive_failure_cycles"]) < 3 || row["quarantine_status"] != "quarantined" {
			continue
		}
		cycle := vpnAdmissionString(row["cycle_key"])
		if cycle == "" {
			cycle = vpnAdmissionString(row["last_week_key"])
		}
		retry := map[string]string(nil)
		if raw := row["registration_retry"]; raw != nil && r.Daily {
			b, err := json.Marshal(raw)
			if err != nil || json.Unmarshal(b, &retry) != nil {
				return vpnRegistrationScheduleResult{}, fmt.Errorf("invalid registration retry")
			}
		}
		rows[host] = vpnRegistrationScheduleRow{Published: published, Cycle: cycle, Retry: retry}
	}
	return vpnRegistrationSchedule(vpnRegistrationScheduleRequest{Day: r.Day, Daily: r.Daily, Rows: rows})
}

func vpnStateRegistrationPlanCommand(raw []byte) error {
	var request vpnStateRegistrationPlan
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	d.DisallowUnknownFields()
	if err := d.Decode(&request); err != nil || d.Decode(new(any)) != io.EOF {
		return fmt.Errorf("invalid State registration plan")
	}
	result, err := vpnStateRegistrationSchedule(request)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
