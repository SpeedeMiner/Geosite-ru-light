package main

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestVPNReceiptPatch(t *testing.T) {
	cycle := vpnAdmissionRow{"run_id": "new"}
	previous := vpnAdmissionRow{
		"consecutive_prohibited_cycles": json.Number("2"),
		"prohibited_receipts":           []any{"a", "b", "c"},
		"success_receipts":              []any{"s1", "s2"},
		"failure_receipts":              []any{"f1", "f2", "f3", "f4"},
	}
	tests := []struct {
		name    string
		request vpnReceiptRequest
		want    vpnAdmissionRow
	}{
		{"continuous prohibited", vpnReceiptRequest{Daily: true, Continuous: true, Day: "2026-12-19", Previous: previous, Prior: vpnAdmissionRow{"cycle_key": "2026-12-19"}, Cycle: cycle, Prohibited: true},
			vpnAdmissionRow{"consecutive_prohibited_cycles": 3, "prohibited_receipts": []any{"b", "c", cycle}}},
		{"published failures", vpnReceiptRequest{Daily: true, Continuous: true, Published: true, Previous: previous, Cycle: cycle, Bad: 4},
			vpnAdmissionRow{"consecutive_prohibited_cycles": 0, "prohibited_receipts": []any{"a", "b", "c"}, "failure_receipts": []any{"f2", "f3", "f4", cycle}}},
		{"reset success", vpnReceiptRequest{Daily: true, Previous: previous, Cycle: cycle, Good: 1},
			vpnAdmissionRow{"consecutive_prohibited_cycles": 0, "prohibited_receipts": []any{"a", "b", "c"}, "success_receipts": []any{cycle}}},
		{"neutral", vpnReceiptRequest{Cycle: cycle},
			vpnAdmissionRow{"consecutive_prohibited_cycles": 0, "last_cycle_evidence": cycle}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := vpnReceiptPatch(tt.request); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %#v want %#v", got, tt.want)
			}
		})
	}
}
