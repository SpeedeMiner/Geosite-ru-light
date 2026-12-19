package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// Build a shadow parking patch only after the shared lifecycle proof accepts
// the current observation. No publication or retirement is authorized here.
func vpnParkingPatch(q map[string]any, proof func([]any) bool) map[string]any {
	cycle := journalObject(q["cycle"])
	if q["eligible"] != true || cycle == nil || !proof([]any{cycle}) {
		return nil
	}
	receipts := []any{}
	if q["continuous"] == true {
		receipts = append(receipts, vpnAdmissionList(journalObject(q["previous"])["parking_receipts"])...)
	}
	receipts = append(receipts, cycle)
	if len(receipts) > 3 {
		receipts = receipts[len(receipts)-3:]
	}
	if !proof(receipts) {
		receipts = []any{cycle}
	}
	first := journalObject(receipts[0])
	return map[string]any{"parking_receipts": receipts, "consecutive_parking_cycles": len(receipts),
		"parking_first_seen_at": first["checked_at"], "parking_last_seen_at": cycle["checked_at"],
		"quarantine_status": "ready_for_parked_exclusion", "parking_shadow_only": true}
}

func vpnParkingUpdateCommand(raw []byte) error {
	var request struct {
		Registry string           `json:"registry"`
		Rows     []map[string]any `json:"rows"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&request); err != nil || d.Decode(new(any)) != io.EOF || len(request.Rows) > 512 {
		return fmt.Errorf("invalid parking update batch")
	}
	registry, err := readParkingRegistry(request.Registry)
	if err != nil {
		return err
	}
	result := make([]map[string]any, 0, len(request.Rows))
	for _, row := range request.Rows {
		proof := func(cycles []any) bool {
			return journalLifecycleEvidence("evidence-parking", map[string]any{"cycles": cycles, "public_ips": row["public_ips"]}, registry)
		}
		result = append(result, vpnParkingPatch(row, proof))
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
