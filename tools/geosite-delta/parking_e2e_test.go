package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func collectParkingFixture(t *testing.T, code, body string) (map[string]any, *parkingRegistry) {
	t.Helper()
	reg, err := readParkingRegistry("../../data/parking-fingerprints.json")
	if err != nil {
		t.Fatal(err)
	}
	const host = "old.example.net"
	records := []vpnCollectRecord{}
	for i, exit := range []string{"1.1.1.1", "8.8.4.4"} {
		hop := map[string]any{"url": "https://" + host + "/", "http": json.Number(code), "tcp": true, "tls": true, "tls_verified": true, "tls_trust_store": "system", "ip": "8.8.8.8", "ipv4": []any{"8.8.8.8"}, "dns_ns": []any{"ns1.expired.reg.ru"}, "headers": map[string]any{}, "body_sample": body}
		records = append(records, vpnCollectRecord{ASN: fmt.Sprint(i + 1), SHA: strings.Repeat("d", 64), Record: map[string]any{"engine": "utls-chrome", "vpn_exit_ip": exit, "observed_at": "2026-12-01T12:00:00Z", "evidence": map[string]any{"host": host, "hops": []any{hop}}}})
	}
	row, _, _, err := vpnCollectRow(vpnCollectInput{Target: map[string]any{"host": host, "type": "full", "cohort": "published_parking", "published_rule": true}, Records: records}, vpnCollectRequest{Strict: true}, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	return row, reg
}

func TestCollectedParkingLifecycleE2E(t *testing.T) {
	raw, reg := collectParkingFixture(t, "200", "Домен припаркован")
	data, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	obs, err := stateParseRaw(data)
	if err != nil {
		t.Fatal(err)
	}
	var prior map[string]any
	days := []string{"2026-12-01", "2026-12-09", "2026-12-19"}
	for i, day := range days {
		row, err := vpnObserve(vpnObserveRequest{Report: map[string]any{"cycle_key": day, "event": "schedule", "source_run": fmt.Sprint(i + 1), "source_sha": strings.Repeat("a", 40), "evidence_contract": "2", "plan_sha256": strings.Repeat("b", 64)}, Row: obs, Admission: vpnStateAdmitted{Action: "observe", Source: "published_parking", Published: true, ASNs: []string{"1", "2"}, Credit: creditResult{Continuous: i > 0, Status: "quarantined", Verdict: "PARKED"}}, Prior: prior, Checked: day + "T12:00:00Z", PublicAllowed: []string{"1.1.1.1", "8.8.4.4", "8.8.8.8"}, Seeds: []any{}, Traffic: []any{}}, reg)
		if err != nil {
			t.Fatal(err)
		}
		if row["consecutive_parking_cycles"] != i+1 {
			t.Fatalf("cycle %d: %#v", i+1, row)
		}
		if (row["quarantine_status"] == "ready_for_parked_exclusion") != (i == 2) {
			t.Fatalf("cycle %d status: %v", i+1, row["quarantine_status"])
		}
		encoded, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		prior, err = stateParseRaw(encoded)
		if err != nil {
			t.Fatal(err)
		}
	}
	host := "old.example.net"
	_, _, _, scope := lifecycleScopeFixture()
	scope["run_id"] = "3"
	prior["parking_scope"] = scope
	state := map[string]any{"domains": map[string]any{host: prior}}
	registryBytes, err := os.ReadFile("../../data/retired-domains.json")
	if err != nil {
		t.Fatal(err)
	}
	registry, err := journalParseJSON(registryBytes)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]any{journalApproved: "full:" + host + "\n", journalLocal: "full:" + host + "\n", "data/retired-domains.json": string(registryBytes)}
	cats := map[string]rules{"RU": {full: map[string]bool{host: true}}}
	base := strings.Repeat("a", 40)
	retire, recover := autoPromoParkingShadow(state, cats, nil, nil, nil, nil, days[2], base, func(string) string { return "example.net" }, nil, registry, reg, files)
	if len(vpnAdmissionList(retire["proposals"])) != 1 {
		t.Fatalf("retirement: %#v", retire)
	}
	receipt := map[string]any{"parking_retirement_shadow": retire, "parking_recovery_shadow": recover, "exclusions": []any{}, "promotions": []any{}, "blocked_by_cap": false, "cycle_key": days[2]}
	if err := parkingValidateShadow(receipt, state, registry, cats, reg, days[2], base, nil, nil); err != nil {
		t.Fatal(err)
	}
	result, err := journalReceiptMutation(map[string]any{"receipt": receipt, "files": files, "registry": registry})
	if err != nil {
		t.Fatal(err)
	}
	mutated := result.(map[string]string)
	for _, path := range []string{journalApproved, journalLocal} {
		if strings.Contains(mutated[path], "full:"+host) {
			t.Fatalf("rule remains in %s", path)
		}
	}
	if !strings.Contains(mutated["data/retired-domains.json"], host) {
		t.Fatal("retirement missing")
	}
}

func TestCollectedParkingStateUpdateE2E(t *testing.T) {
	raw, _ := collectParkingFixture(t, "200", "Домен припаркован")
	state := stateEmpty()
	const host = "old.example.net"
	for i, day := range []string{"2026-12-01", "2026-12-09", "2026-12-19"} {
		encoded, err := json.Marshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		row, err := stateParseRaw(encoded)
		if err != nil {
			t.Fatal(err)
		}
		row["host"], row["cohort"], row["rule_type"], row["published_rule"] = host, "published_parking", "full", true
		row["last_checked_at"] = day + "T12:00:00Z"
		report := map[string]any{"schema_version": json.Number("2"), "event": "schedule", "cycle_key": day, "source_run": fmt.Sprint(i + 1), "source_sha": strings.Repeat("a", 40), "evidence_contract": json.Number("2"), "plan_sha256": strings.Repeat("b", 64), "targets": json.Number("1"), "utls_complete": json.Number("1"), "rows": []any{row}}
		state, _, err = stateUpdate(state, report, func(hosts []string, scope bool, budget float64) map[string]map[string]any {
			if !scope {
				return nil
			}
			_, _, _, fixture := lifecycleScopeFixture()
			return map[string]map[string]any{host: journalObject(fixture["registration"])}
		}, nil, nil, nil, "../../data/parking-fingerprints.json")
		if err != nil {
			t.Fatalf("cycle %d: %v row=%#v", i+1, err, row)
		}
		got := journalObject(journalObject(state["domains"])[host])
		if len(vpnAdmissionList(got["parking_receipts"])) != i+1 {
			t.Fatalf("cycle %d: %#v", i+1, got)
		}
		if i == 2 && journalObject(got["parking_scope"]) == nil {
			t.Fatalf("missing scope: %#v", got)
		}
	}
	row := journalObject(journalObject(state["domains"])[host])
	registryBytes, err := os.ReadFile("../../data/retired-domains.json")
	if err != nil {
		t.Fatal(err)
	}
	registry, err := journalParseJSON(registryBytes)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := readParkingRegistry("../../data/parking-fingerprints.json")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]any{journalApproved: "full:" + host + "\n", journalLocal: "full:" + host + "\n", "data/retired-domains.json": string(registryBytes)}
	base := strings.Repeat("a", 40)
	cats := map[string]rules{"RU": {full: map[string]bool{host: true}}}
	retire, recovery := autoPromoParkingShadow(state, cats, nil, nil, nil, nil, "2026-12-19", base, func(string) string { return "example.net" }, nil, registry, reg, files)
	if len(vpnAdmissionList(retire["proposals"])) != 1 {
		t.Fatalf("retirement: %#v", retire)
	}
	receipt := map[string]any{"parking_retirement_shadow": retire, "parking_recovery_shadow": recovery, "exclusions": []any{}, "promotions": []any{}, "blocked_by_cap": false, "cycle_key": "2026-12-19"}
	if err := parkingValidateShadow(receipt, state, registry, cats, reg, "2026-12-19", base, nil, nil); err != nil {
		t.Fatal(err)
	}
	result, err := journalReceiptMutation(map[string]any{"receipt": receipt, "files": files, "registry": registry})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(result.(map[string]string)["data/retired-domains.json"], host) {
		t.Fatal("retirement missing")
	}
	archive, err := stateDeepCopy(row)
	if err != nil {
		t.Fatal(err)
	}
	oid := strings.Repeat("a", 64)
	archive["retirement_operation_id"], archive["quarantine_status"], archive["parking_shadow_only"] = oid, "excluded", false
	state["retirement_archive"] = map[string]any{oid: archive}
	state["recovery_applied"] = map[string]any{oid: map[string]any{}}
	if err := stateValidateFull(state); err != nil {
		t.Fatalf("archive rejected: %v", err)
	}
	for _, raw := range vpnAdmissionList(archive["parking_receipts"]) {
		for _, a := range journalObject(journalObject(raw)["asns"]) {
			journalObject(journalObject(a)["parking"])["registry_sha256"] = strings.Repeat("e", 64)
		}
	}
	if err := stateValidateFull(state); err != nil {
		t.Fatalf("historical registry rejected: %v", err)
	}
	archive["domain"] = ""
	if err := stateValidateFull(state); err == nil {
		t.Fatal("archive with empty domain accepted")
	}
}

func TestCollectedServiceClosureProof(t *testing.T) {
	row, reg := collectParkingFixture(t, "410", "сервис завершил свою работу")
	for _, encoded := range []bool{false, true} {
		obs := row
		if encoded {
			data, err := json.Marshal(row)
			if err != nil {
				t.Fatal(err)
			}
			obs, err = stateParseRaw(data)
			if err != nil {
				t.Fatal(err)
			}
		}
		q, _ := lifecycleFixtures(t, "UNKNOWN")
		cycle := journalObject(vpnAdmissionList(q["cycles"])[0])
		cycle["asns"] = obs["cycle_evidence"]
		q["cycles"] = []any{cycle}
		q["host"] = "old.example.net"
		delete(q, "row")
		if !journalLifecycleEvidence("evidence-parking", q, reg) {
			t.Fatalf("closure rejected encoded=%v: %#v", encoded, obs["cycle_evidence"])
		}
	}
}

func TestCollectedRedirectParkingCannotCreateReceipt(t *testing.T) {
	_, reg := collectParkingFixture(t, "200", "Срок регистрации домена истёк")
	const host = "old.example.net"
	records := []vpnCollectRecord{}
	for i, exit := range []string{"1.1.1.1", "8.8.4.4"} {
		hop := map[string]any{"url": "https://" + host, "http": json.Number("302"), "tcp": true, "tls": true, "tls_verified": true, "tls_trust_store": "system", "ip": "104.219.250.37", "ipv4": []any{"104.219.250.37"}, "headers": map[string]any{"location": "https://expired.reg.ru/"}}
		records = append(records, vpnCollectRecord{ASN: fmt.Sprint(i + 1), SHA: strings.Repeat("d", 64), Record: map[string]any{"engine": "utls-chrome", "vpn_exit_ip": exit, "evidence": map[string]any{"host": host, "hops": []any{hop}}}})
	}
	obs, _, _, err := vpnCollectRow(vpnCollectInput{Target: map[string]any{"host": host, "type": "full", "published_rule": true}, Records: records}, vpnCollectRequest{Strict: true}, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if obs["verdict"] != "PARKED" {
		t.Fatalf("expected redirect-only PARKED classification, got %v", obs["verdict"])
	}
	for _, a := range journalObject(obs["cycle_evidence"]) {
		if journalObject(a)["parking"] != nil {
			t.Fatalf("redirect received proof: %#v", a)
		}
	}
	row, err := vpnObserve(vpnObserveRequest{Report: map[string]any{"cycle_key": "2026-12-01", "event": "schedule", "source_run": "1", "source_sha": strings.Repeat("a", 40), "evidence_contract": "2", "plan_sha256": strings.Repeat("b", 64)}, Row: obs, Admission: vpnStateAdmitted{Action: "observe", Source: "published_parking", Published: true, ASNs: []string{"1", "2"}, Credit: creditResult{Status: "quarantined", Verdict: "PARKED"}}, Checked: "2026-12-01T12:00:00Z", PublicAllowed: []string{"1.1.1.1", "8.8.4.4", "104.219.250.37"}}, reg)
	if err != nil {
		t.Fatal(err)
	}
	if len(vpnAdmissionList(row["parking_receipts"])) != 0 {
		t.Fatalf("redirect received receipts: %#v", row)
	}
}
