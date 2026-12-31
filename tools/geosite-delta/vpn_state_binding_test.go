package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func bindingFixture(n int) map[string]any {
	rows := make([]any, n)
	for i := range rows {
		cohort := "weekly_hold"
		if i%3 == 0 {
			cohort = "weekly_unknown"
		}
		rows[i] = map[string]any{"host": fmt.Sprintf("host%d.example.net", i), "cohort": cohort, "type": "full"}
	}
	return map[string]any{"cycle_key": "2026-12-19", "source_run": "1", "source_attempt": "1",
		"source_sha": strings.Repeat("a", 40), "state_tip": nil, "targets": rows,
		"batch_count": json.Number(fmt.Sprint((n + 19) / 20))}
}

func TestVPNBindingLifecycle(t *testing.T) {
	digest := strings.Repeat("b", 64)
	state := map[string]any{"schema_version": json.Number("1"), "domains": map[string]any{},
		vpnLegacyBudgetKey: map[string]any{"cycle_key": "2026-12-18", "bootstrap_blocked": true, "reservations": []any{}}}
	for n := 0; n <= vpnPlanRunCap; n++ {
		p := bindingFixture(n)
		row, err := vpnReserveBinding(state, p, digest, "2026-12-19")
		if err != nil {
			t.Fatalf("%d: %v", n, err)
		}
		bound := map[string]any{vpnBindingKey: row}
		report := map[string]any{}
		for k, v := range p {
			report[k] = v
		}
		targets := p["targets"].([]any)
		report["rows"] = targets
		report["targets"] = json.Number(fmt.Sprint(n))
		report["plan_sha256"] = digest
		if err := vpnVerifyBinding(bound, report, nil); err != nil {
			t.Fatalf("%d: %v", n, err)
		}
		if _, err := vpnReserveBinding(bound, p, digest, "2026-12-19"); err == nil {
			t.Fatal("replayed attempt")
		}
		if n > 0 {
			report["rows"] = targets[:n-1]
			if err := vpnVerifyBinding(bound, report, targets[n-1:]); err != nil {
				t.Fatal(err)
			}
			if err := vpnVerifyBinding(bound, report, nil); err == nil && n%3 != 1 {
				t.Fatal("missing candidate not detected")
			}
		}
		report["plan_sha256"] = strings.Repeat("c", 64)
		if vpnVerifyBinding(bound, report, nil) == nil {
			t.Fatal("accepted altered digest")
		}
	}
	p := bindingFixture(vpnPlanRunCap + 1)
	if _, err := vpnReserveBinding(state, p, digest, "2026-12-19"); err == nil {
		t.Fatal("accepted oversized plan")
	}
	p = bindingFixture(1)
	if _, err := vpnReserveBinding(state, p, digest, "2026-12-20"); err == nil {
		t.Fatal("accepted wrong UTC day")
	}
	p["batch_count"] = json.Number("0")
	if _, err := vpnReserveBinding(state, p, digest, "2026-12-19"); err == nil {
		t.Fatal("accepted wrong partition")
	}
}

func TestVPNBindingProtectsRotationPeriod(t *testing.T) {
	digest := strings.Repeat("b", 64)
	plan := bindingFixture(1)
	plan["rotation"] = map[string]any{"partitions": json.Number("12"), "snapshot_size": json.Number("480")}
	bound, err := vpnReserveBinding(map[string]any{}, plan, digest, "2026-12-19")
	if err != nil {
		t.Fatal(err)
	}
	report := map[string]any{}
	for k, v := range plan {
		report[k] = v
	}
	report["rows"], report["targets"] = plan["targets"], json.Number("1")
	report["plan_sha256"], report["rotation_days"] = digest, json.Number("12")
	state := map[string]any{"schema_version": json.Number("2"), "domains": map[string]any{}, vpnBindingKey: bound}
	if err := vpnVerifyBinding(state, report, nil); err != nil {
		t.Fatal(err)
	}
	compact, err := stateCodecEncode(state)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := stateCodecDecode(compact)
	if err != nil || !reflect.DeepEqual(decoded, state) {
		t.Fatalf("compact state lost rotation binding: %v", err)
	}
	report["rotation_days"] = json.Number("13")
	if vpnVerifyBinding(state, report, nil) == nil {
		t.Fatal("accepted altered rotation period")
	}
	delete(report, "rotation_days")
	if vpnVerifyBinding(state, report, nil) == nil {
		t.Fatal("accepted missing rotation period")
	}
	journalObject(plan["rotation"])["partitions"] = json.Number("13")
	if _, err := vpnReserveBinding(map[string]any{}, plan, digest, "2026-12-19"); err == nil {
		t.Fatal("accepted a period inconsistent with the published snapshot")
	}
}

func TestVPNResearchBacklog(t *testing.T) {
	state := map[string]any{"schema_version": json.Number("1"), "domains": map[string]any{
		"old.example.net": map[string]any{"quarantine_status": "evicted"}}}
	p := bindingFixture(3)
	p["research_queue"] = map[string]any{"old.example.net": map[string]any{}, "new.example.net": map[string]any{"source": "test"}}
	p["scheduler_seen"] = map[string]any{}
	p["scheduler_first_observation"] = map[string]any{"old.example.net": 1, "new.example.net": 2}
	out, err := vpnResearchBacklog(state, p, true, strings.Repeat("a", 64), "2026-12-19")
	if err != nil {
		t.Fatal(err)
	}
	if out["schema_version"] != json.Number("2") || out[vpnBindingKey] == nil || out["daily_plan"] != nil {
		t.Fatal(out)
	}
	if len(journalObject(out["research_queue"])) != 1 || len(journalObject(out["scheduler_first_observation"])) != 1 {
		t.Fatal(out)
	}
	if len(journalObject(out["vpn_pending"])) != 2 {
		t.Fatal(out)
	}
	if _, exists := state["vpn_pending"]; exists {
		t.Fatal("mutated input")
	}
	only, err := vpnResearchBacklog(state, p, false, nil, nil)
	if err != nil || only[vpnBindingKey] != nil || only["vpn_pending"] != nil {
		t.Fatal(only, err)
	}
	p["cycle_key"] = "2026-12-18"
	state["daily_plan"] = map[string]any{"cycle_key": "2026-12-19"}
	if _, err := vpnResearchBacklog(state, p, false, nil, nil); err == nil {
		t.Fatal("accepted stale plan")
	}
	delete(state, "daily_plan")
	p["cycle_key"] = "2026-12-19"
	p["research_queue"] = map[string]any{"ru": map[string]any{}}
	if _, err := vpnResearchBacklog(state, p, false, nil, nil); err == nil {
		t.Fatal("accepted compact root")
	}
	if reflect.DeepEqual(out, state) {
		t.Fatal("missing transition")
	}
}

func TestVPNLegacyBindingValidation(t *testing.T) {
	row := map[string]any{"run": "1", "attempt": "1", "base": strings.Repeat("a", 40), "plan_sha256": strings.Repeat("b", 64),
		"prior_tip": nil, "hosts": json.Number("80"), "candidates": json.Number("40"), "batches": json.Number("4")}
	ledger := map[string]any{"cycle_key": "2026-12-19", "bootstrap_blocked": false, "reservations": []any{row}}
	state := map[string]any{vpnLegacyBudgetKey: ledger}
	if err := vpnValidateBinding(state); err != nil {
		t.Fatal(err)
	}
	ledger["reservations"] = []any{row, row}
	if vpnValidateBinding(state) == nil {
		t.Fatal("duplicate legacy reservation")
	}
	ledger["reservations"] = []any{row}
	ledger["bootstrap_blocked"] = true
	if vpnValidateBinding(state) == nil {
		t.Fatal("blocked ledger with reservations")
	}
}

func TestVPNPersistIdentity(t *testing.T) {
	t.Setenv("GITHUB_REF", "refs/heads/main")
	t.Setenv("GITHUB_EVENT_NAME", "schedule")
	t.Setenv("GITHUB_SHA", strings.Repeat("a", 40))
	t.Setenv("GITHUB_RUN_ID", "1")
	t.Setenv("GITHUB_RUN_ATTEMPT", "1")
	t.Setenv("VPN_PLAN_SHA256", strings.Repeat("b", 64))
	t.Setenv("VPN_CYCLE_KEY", "2026-12-19")
	p := bindingFixture(0)
	p["event"] = "schedule"
	p["full_weekly_run"] = false
	p["evidence_contract"] = json.Number("2")
	p["canary_required"] = true
	p["tls_trust_store_required"] = true
	sha := strings.Repeat("b", 64)
	id, err := vpnPersistIdentity(p, sha, "research", true)
	if err != nil || id["cycle_kind"] != "research_only" {
		t.Fatal(id, err)
	}
	assertPersistIdentityReceiptRoundTrip(t, id)
	p["targets"] = []any{map[string]any{"host": "test.example.net"}}
	p["batch_count"] = json.Number("1")
	if _, err := vpnPersistIdentity(p, sha, "research", true); err == nil {
		t.Fatal("accepted nonempty research plan")
	}
	id, err = vpnPersistIdentity(p, sha, "reservation", true)
	if err != nil {
		t.Fatal(err)
	}
	assertPersistIdentityReceiptRoundTrip(t, id)

	// Reserved-evidence uses the normal report identity but still serializes
	// receipt_version through JSON before push reads it back with UseNumber.
	report := bindingFixture(1)
	report["targets"] = json.Number("1")
	report["event"] = "schedule"
	report["full_weekly_run"] = false
	report["evidence_contract"] = json.Number("2")
	report["plan_sha256"] = sha
	report["errors"] = []any{}
	report["skipped"] = []any{}
	report["complete"] = json.Number("1")
	report["utls_complete"] = json.Number("1")
	report["status"] = "complete"
	t.Setenv("VPN_REPORT_SHA256", strings.Repeat("c", 64))
	id, err = vpnPersistIdentity(report, strings.Repeat("c", 64), "report", true)
	if err != nil {
		t.Fatal(err)
	}
	assertPersistIdentityReceiptRoundTrip(t, id)
	t.Setenv("GITHUB_REF", "refs/heads/feature")
	if _, err := vpnPersistIdentity(p, sha, "reservation", true); err == nil {
		t.Fatal("accepted feature ref")
	}
}

func assertPersistIdentityReceiptRoundTrip(t *testing.T, identity map[string]any) {
	t.Helper()
	if identity["receipt_version"] != json.Number("2") {
		t.Fatalf("identity receipt_version has noncanonical Go type: %T (%v)", identity["receipt_version"], identity["receipt_version"])
	}
	encoded, err := json.Marshal(identity)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := stateParseRaw(encoded)
	if err != nil {
		t.Fatal(err)
	}
	proof := map[string]any{}
	for key, value := range parsed {
		proof[key] = value
	}
	sha := strings.Repeat("d", 64)
	proof["tip"] = nil
	proof["sha256"] = sha
	proof["changed"] = json.Number("0")
	if err := vpnPersistProof(proof, identity, sha); err != nil {
		t.Fatalf("serialized identity rejected by push proof validation: %v", err)
	}
}

func TestVPNPersistProof(t *testing.T) {
	identity := map[string]any{"base": strings.Repeat("a", 40), "receipt_version": json.Number("2")}
	sha := strings.Repeat("b", 64)
	proof := map[string]any{"base": identity["base"], "receipt_version": json.Number("2"),
		"tip": nil, "sha256": sha, "changed": json.Number("1")}
	if err := vpnPersistProof(proof, identity, sha); err != nil {
		t.Fatal(err)
	}
	for _, change := range []struct {
		key   string
		value any
	}{
		{"base", strings.Repeat("c", 40)}, {"receipt_version", true}, {"sha256", strings.Repeat("c", 64)},
		{"changed", true}, {"changed", json.Number("-1")}, {"changed", json.Number("1.0")},
	} {
		bad := map[string]any{}
		for k, v := range proof {
			bad[k] = v
		}
		bad[change.key] = change.value
		if vpnPersistProof(bad, identity, sha) == nil {
			t.Fatalf("accepted %s=%v", change.key, change.value)
		}
	}
	delete(proof, "tip")
	if vpnPersistProof(proof, identity, sha) == nil {
		t.Fatal("accepted missing tip")
	}
}

func TestVPNReservationUTCRollover(t *testing.T) {
	plan := bindingFixture(1)
	plan["planned_at"] = "2026-12-19T23:55:00Z"
	digest := strings.Repeat("a", 64)
	parse := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	before, after := parse("2026-12-19T23:59:00Z"), parse("2026-12-20T00:05:00Z")
	if _, err := vpnReserveBinding(map[string]any{}, plan, digest, after); err != nil {
		t.Fatalf("fresh rollover: %v", err)
	}
	if _, err := vpnReserveBinding(map[string]any{}, plan, digest, parse("2026-12-20T02:00:01Z")); err == nil {
		t.Fatal("accepted stale previous-day plan")
	}
	state := map[string]any{"schema_version": json.Number("1"), "domains": map[string]any{}}
	plan["research_queue"] = map[string]any{}
	plan["scheduler_seen"] = map[string]any{}
	plan["scheduler_first_observation"] = map[string]any{}
	prepared, err := vpnResearchBacklog(state, plan, true, digest, before)
	if err != nil {
		t.Fatal(err)
	}
	stamp := before.Format(time.RFC3339Nano)
	boundTime, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil {
		t.Fatal(err)
	}
	pushed, err := vpnResearchBacklog(state, plan, true, digest, boundTime)
	if err != nil || !reflect.DeepEqual(prepared, pushed) {
		t.Fatalf("reservation changed across midnight: %v", err)
	}
}
