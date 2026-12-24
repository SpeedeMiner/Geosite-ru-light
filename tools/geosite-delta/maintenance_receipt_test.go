package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMaintenanceReceiptIdentity(t *testing.T) {
	for _, event := range []string{"pull_request", "schedule"} {
		t.Run(event, func(t *testing.T) {
			receipt := map[string]any{
				"receipt_version": 2, "evidence_contract": vpnEvidenceVersion,
				"cycle_kind": "daily", "event": event, "base": "base",
				"run": "123", "attempt": "1",
			}
			base, run, attempt := "base", "123", "1"
			if event == "schedule" {
				base, run = strings.Repeat("a", 40), "1"
				t.Setenv("GITHUB_EVENT_NAME", event)
				t.Setenv("GITHUB_REF", "refs/heads/main")
				t.Setenv("GITHUB_SHA", base)
				t.Setenv("GITHUB_RUN_ID", run)
				t.Setenv("GITHUB_RUN_ATTEMPT", attempt)
				t.Setenv("VPN_CYCLE_KEY", "2026-12-19")
				digest := strings.Repeat("b", 64)
				t.Setenv("VPN_REPORT_SHA256", digest)
				report := bindingFixture(1)
				report["event"], report["full_weekly_run"] = event, false
				report["evidence_contract"], report["plan_sha256"] = json.Number("2"), digest
				report["targets"], report["complete"], report["utls_complete"] = json.Number("1"), json.Number("1"), json.Number("1")
				report["errors"], report["skipped"], report["week_key"] = []any{}, []any{}, nil
				var err error
				receipt, err = vpnPersistIdentity(report, digest, "report", true)
				if err != nil {
					t.Fatal(err)
				}
			}
			raw, err := json.Marshal(receipt)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := stateParseRaw(raw)
			if err != nil {
				t.Fatal(err)
			}
			if !maintenanceReceiptMatchesIdentity(parsed, base, run, attempt, event) {
				t.Fatal("rejected serialized v2 receipt")
			}
			for _, bad := range []struct {
				key   string
				value any
			}{
				{"evidence_contract", json.Number("1")},
				{"evidence_contract", "2"},
				{"evidence_contract", "vpn-evidence-v2"},
				{"evidence_contract", json.Number("2.5")},
				{"receipt_version", json.Number("1")},
				{"attempt", "2"}, {"run", "456"}, {"base", "other"},
				{"event", "other"}, {"cycle_kind", "reservation"},
			} {
				copy := make(map[string]any, len(parsed))
				for k, v := range parsed {
					copy[k] = v
				}
				copy[bad.key] = bad.value
				if maintenanceReceiptMatchesIdentity(copy, base, run, attempt, event) {
					t.Fatalf("accepted altered %s = %v", bad.key, bad.value)
				}
			}
		})
	}
}
