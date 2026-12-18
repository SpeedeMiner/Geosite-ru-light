package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

type vpnRegistrationCandidate struct {
	Row        vpnAdmissionRow `json:"row"`
	Prior      vpnAdmissionRow `json:"prior"`
	Continuous bool            `json:"continuous"`
	Checked    string          `json:"checked"`
	Day        string          `json:"day"`
	Daily      bool            `json:"daily"`
}

// Queue registration only after the required negative streak. The queue is a
// scheduling hint and cannot authorize exclusion.
func vpnRegistrationCandidatePatch(r vpnRegistrationCandidate) (vpnAdmissionRow, error) {
	row := r.Row
	bad := journalAdmissionInt(row["consecutive_failure_cycles"])
	source := journalString(row["source"])
	if bad < 3 || source == "published_parking" || row["quarantine_status"] != "quarantined" {
		return nil, nil
	}
	published := journalAdmissionPublished(row)
	if r.Daily && published {
		receipts := vpnAdmissionList(row["failure_receipts"])
		if bad < 4 || len(receipts) != 4 {
			return nil, nil
		}
		checked, e1 := time.Parse(time.RFC3339Nano, r.Checked)
		first, e2 := time.Parse(time.RFC3339Nano, journalString(journalObject(receipts[0])["checked_at"]))
		if e1 != nil || e2 != nil {
			return nil, fmt.Errorf("invalid registration streak timestamp")
		}
		if checked.Sub(first) < 27*24*time.Hour {
			return nil, nil
		}
	}
	key := "candidate_registration_pending"
	if published {
		key = "registration_pending"
	}
	patch := vpnAdmissionRow{key: true}
	prior := r.Prior
	if r.Daily && prior["registration_retry"] != nil && prior["source"] == source &&
		prior["rule_type"] == row["rule_type"] && prior["last_status"] == row["last_status"] &&
		(r.Continuous || prior["cycle_key"] == r.Day) {
		patch["registration_retry"] = prior["registration_retry"]
	}
	return patch, nil
}

func vpnRegistrationCandidatesCommand(raw []byte) error {
	var requests []vpnRegistrationCandidate
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	d.DisallowUnknownFields()
	if err := d.Decode(&requests); err != nil || d.Decode(new(any)) != io.EOF || requests == nil || len(requests) > 512 {
		return fmt.Errorf("invalid registration candidate batch")
	}
	out := make([]vpnAdmissionRow, 0, len(requests))
	for _, r := range requests {
		patch, err := vpnRegistrationCandidatePatch(r)
		if err != nil {
			return err
		}
		out = append(out, patch)
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
