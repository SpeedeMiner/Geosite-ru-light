package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func vpnLogicalStateFixture() map[string]any {
	return map[string]any{
		"schema_version": json.Number("2"),
		"domains": map[string]any{
			"api.example.net": map[string]any{
				"domain": "api.example.net", "rule_type": "full:", "source": "external_candidate",
				"quarantine_status": "active", "last_status": "ALIVE_RU", "last_run_id": "123",
				"last_asns":                  []any{"12389", "12714"},
				"consecutive_success_cycles": json.Number("1"), "consecutive_failure_cycles": json.Number("0"),
				"cycle_key": "2026-12-17", "last_checked_at": "2026-12-17T10:00:00Z",
				"success_receipts": []any{map[string]any{"must": "not cross validation boundary"}},
			},
		},
		"scheduler_seen":              map[string]any{"api.example.net": "2026-12-17"},
		"vpn_pending":                 map[string]any{},
		"scheduler_first_observation": map[string]any{},
		"retirement_archive":          map[string]any{},
		"promotion_archive":           map[string]any{},
		"recovery_applied":            map[string]any{},
	}
}

func TestVPNLogicalStateValidateAcceptsCurrentSchemaProjection(t *testing.T) {
	q := vpnLogicalStateFixture()
	if err := vpnLogicalStateValidate(q); err != nil {
		t.Fatal(err)
	}
}

func TestVPNLogicalStateValidateRejectsStructuralStateFaults(t *testing.T) {
	tests := []struct {
		name string
		edit func(map[string]any)
		want string
	}{
		{"schema", func(q map[string]any) { q["schema_version"] = json.Number("3") }, "invalid quarantine schema"},
		{"domain key", func(q map[string]any) {
			delete(q["domains"].(map[string]any), "api.example.net")
			q["domains"].(map[string]any)["Example.net"] = map[string]any{}
		}, "invalid quarantine row"},
		{"status", func(q map[string]any) {
			q["domains"].(map[string]any)["api.example.net"].(map[string]any)["last_status"] = "NOT_A_VERDICT"
		}, "invalid quarantine row"},
		{"asn count", func(q map[string]any) {
			q["domains"].(map[string]any)["api.example.net"].(map[string]any)["last_asns"] = []any{"12389"}
		}, "invalid quarantine row"},
		{"duplicate asns", func(q map[string]any) {
			q["domains"].(map[string]any)["api.example.net"].(map[string]any)["last_asns"] = []any{"12389", "12389"}
		}, "invalid quarantine row"},
		{"prohibited receipt count", func(q map[string]any) {
			q["domains"].(map[string]any)["api.example.net"].(map[string]any)["prohibited_receipts"] = []any{nil, nil, nil, nil}
		}, "invalid prohibited history"},
		{"streak bool", func(q map[string]any) {
			q["domains"].(map[string]any)["api.example.net"].(map[string]any)["consecutive_success_cycles"] = true
		}, "invalid quarantine row"},
		{"date", func(q map[string]any) {
			q["domains"].(map[string]any)["api.example.net"].(map[string]any)["cycle_key"] = "2026-02-30"
		}, "invalid quarantine row"},
		{"daily plan", func(q map[string]any) {
			q["daily_plan"] = map[string]any{"cycle_key": "2026-12-17", "candidates": []any{"ru"}}
		}, "invalid daily candidate membership"},
		{"archive missing applied", func(q map[string]any) {
			q["retirement_archive"] = map[string]any{strings.Repeat("a", 64): map[string]any{"retirement_operation_id": strings.Repeat("a", 64), "quarantine_status": "excluded", "parking_shadow_only": false, "domain": "api.example.net"}}
		}, "invalid archived retirement"},
		{"promotion timezone", func(q map[string]any) {
			q["promotion_archive"] = map[string]any{"api.example.net": map[string]any{"domain": "api.example.net", "quarantine_status": "promoted", "rule_type": "full:", "applied_commit": strings.Repeat("a", 40), "applied_at": "2026-12-17T10:00:00"}}
		}, "invalid archived ordinary promotion"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			q := vpnLogicalStateFixture()
			tt.edit(q)
			if err := vpnLogicalStateValidate(q); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want %q", err, tt.want)
			}
		})
	}
}

func TestVPNLogicalStateValidateAcceptsTimezoneAwarePromotionTimestamp(t *testing.T) {
	q := vpnLogicalStateFixture()
	q["promotion_archive"] = map[string]any{
		"api.example.net": map[string]any{
			"domain": "api.example.net", "quarantine_status": "promoted", "rule_type": "full:",
			"applied_commit": strings.Repeat("a", 40), "applied_at": "2026-12-17 10:00:00+05:00",
		},
	}
	if err := vpnLogicalStateValidate(q); err != nil {
		t.Fatal(err)
	}
}

func TestVPNLogicalStateValidateRejectsOversizedRecoveryAppliedMap(t *testing.T) {
	q := vpnLogicalStateFixture()
	applied := make(map[string]any, 20001)
	// Use unique, bounded-width IDs without allocating large receipt bodies.
	for i := 0; i < 20001; i++ {
		applied[fmt.Sprintf("%060x%04x", i, i)] = true
	}
	q["recovery_applied"] = applied
	if err := vpnLogicalStateValidate(q); err == nil || !strings.Contains(err.Error(), "invalid retirement archive") {
		t.Fatalf("got %v, want invalid retirement archive", err)
	}
}

func TestVPNLogicalStateRejectsEquivalentASNs(t *testing.T) {
	for _, asns := range [][]any{{"12345", json.Number("12345")}, {"12345", "012345"}} {
		q := vpnLogicalStateFixture()
		journalObject(journalObject(q["domains"])["api.example.net"])["last_asns"] = asns
		if err := vpnLogicalStateValidate(q); err == nil {
			t.Fatalf("accepted %v", asns)
		}
	}
}
