package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"time"
)

// Recovery observations remain shadow state. Binding to the retirement
// registry and current report is checked by the caller before this boundary.
func vpnRecoveryPatch(q map[string]any, proof func([]any) bool, reasons func(map[string]any) map[string]bool) (map[string]any, error) {
	day, err := time.Parse("2006-01-02", journalString(q["day"]))
	if err != nil {
		return nil, fmt.Errorf("invalid recovery day")
	}
	cycle := journalObject(q["cycle"])
	if cycle == nil {
		return nil, fmt.Errorf("invalid recovery cycle")
	}
	receipts := []any{}
	if q["eligible"] == true && proof([]any{cycle}) {
		current := reasons(cycle)
		if len(current) > 0 {
			sorted := make([]string, 0, len(current))
			for r := range current {
				sorted = append(sorted, r)
			}
			sort.Strings(sorted)
			items := make([]any, len(sorted))
			for i, r := range sorted {
				items[i] = r
			}
			cycle["reasons"] = items
			old := vpnAdmissionList(journalObject(q["previous"])["receipts"])
			receipts = append(receipts, old...)
			receipts = append(receipts, cycle)
			if len(receipts) > 2 {
				receipts = receipts[len(receipts)-2:]
			}
			if !proof(receipts) || (len(receipts) == 2 && len(journalReasonIntersection(reasons(journalObject(receipts[0])), current)) == 0) {
				receipts = []any{cycle}
			}
		}
	}
	statuses := []string{"retired_waiting", "recovery_quarantine", "ready_for_recovery"}
	delay := 14
	if len(receipts) > 0 {
		delay = 1
	}
	return map[string]any{"operation_id": q["operation_id"], "status": statuses[len(receipts)],
		"last_cycle": q["day"], "last_run_id": q["run"], "next_check_on": day.AddDate(0, 0, delay).Format("2006-01-02"), "receipts": receipts}, nil
}

func vpnRecoveryUpdateCommand(raw []byte) error {
	var q map[string]any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&q); err != nil || d.Decode(new(any)) != io.EOF || q == nil {
		return fmt.Errorf("invalid recovery update")
	}
	host := journalString(q["host"])
	proof := func(cycles []any) bool {
		return journalLifecycleEvidence("evidence-recovery", map[string]any{"cycles": cycles, "public_ips": q["public_ips"], "host": host}, nil)
	}
	reasons := func(c map[string]any) map[string]bool {
		return journalReasonSet(host, c, "corporate_audit", journalAdmissionSet(q["seeds"]), journalAdmissionSet(q["traffic"]))
	}
	patch, err := vpnRecoveryPatch(q, proof, reasons)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(patch)
}
