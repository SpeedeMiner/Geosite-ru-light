package main

import (
	"strings"
	"testing"
)

func TestVPNObservationRecordsRejectsUnboundPartition(t *testing.T) {
	r := vpnObservationRecordRequest{
		Targets:      []vpnAdmissionRow{{"host": "api.example.net", "url": "https://api.example.net/"}},
		Observations: []vpnAdmissionRow{{"host": "other.example.net", "observed_at": "2026-12-19T01:00:00Z"}},
		Binding: vpnAdmissionRow{"evidence_contract": 2, "batch_index": 0,
			"plan_sha256": strings.Repeat("a", 64), "batch_sha256": strings.Repeat("b", 64)},
		Identity: vpnAdmissionRow{"source_run": "123", "source_sha": strings.Repeat("c", 40), "source_attempt": "1"},
		ASN:      123, Address: "8.8.8.8", Receipt: strings.Repeat("d", 64),
	}
	if _, err := vpnObservationRecords(r, nil); err == nil {
		t.Fatal("accepted a mismatched host")
	}
	r.Observations[0]["host"] = "api.example.net"
	delete(r.Observations[0], "observed_at")
	if _, err := vpnObservationRecords(r, nil); err == nil {
		t.Fatal("accepted a missing observation timestamp")
	}
	delete(r.Binding, "batch_sha256")
	if _, err := vpnObservationRecords(r, nil); err == nil {
		t.Fatal("accepted an incomplete binding")
	}
}
