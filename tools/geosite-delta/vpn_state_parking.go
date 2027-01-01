package main

import ()

// Build a shadow parking patch only after the shared lifecycle proof accepts
// the current observation. No publication or retirement is authorized here.
func vpnParkingPatch(q map[string]any, proof func([]any) bool) map[string]any {
	cycle := journalObject(q["cycle"])
	if q["eligible"] != true || cycle == nil || !proof([]any{cycle}) {
		return nil
	}
	receipts := []any{}
	if journalParkingCycleConfirmedExpiration(cycle) && q["active_child"] != true {
		receipts = []any{cycle}
	} else {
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
	}
	first := journalObject(receipts[0])
	patch := map[string]any{"parking_receipts": receipts, "consecutive_parking_cycles": len(receipts),
		"parking_first_seen_at": first["checked_at"], "parking_last_seen_at": cycle["checked_at"],
		"parking_shadow_only": true}
	if parkingRequiredCycles(receipts) && !(len(receipts) == 1 && q["active_child"] == true) {
		patch["quarantine_status"] = "ready_for_parked_exclusion"
	}
	return patch
}
