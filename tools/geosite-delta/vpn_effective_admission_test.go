package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func vpnAdmissionFixture(t *testing.T, raw string) vpnAdmissionRequest {
	t.Helper()
	var r vpnAdmissionRequest
	d := json.NewDecoder(strings.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestVPNEffectiveAdmissionPriorFacts(t *testing.T) {
	r := vpnAdmissionFixture(t, `{"domains":{
 "good.test.net":{"last_checked_at":"2026-12-17T01:00:00.123456+03:00","cycle_key":"2026-12-16","last_asns":["001",2],"last_run_id":"12","last_status":"ALIVE_RU","success_receipts":[{"run_id":12,"cycle_key":"2026-12-16","reasons":["ru_asn_ip","unknown","ru_asn_ip"],"asns":{"1":{"dns":true,"tls":true}}}]},
 "duplicate.test.net":{"last_checked_at":"2026-12-17T01:00:00Z","cycle_key":"2026-12-17","last_asns":["001",1],"last_run_id":12,"last_status":"UNKNOWN"},
 "nozone.test.net":{"last_checked_at":"2026-12-17T01:00:00","last_asns":[1,2],"last_run_id":"12","last_status":"ALIVE_RU"},
 "stale.test.net":{"last_checked_at":"2026-12-17T01:00:00Z","cycle_key":"2026-12-16","last_asns":[1,2],"last_run_id":"12","last_status":"ALIVE_RU"},
 "degraded.test.net":{"last_checked_at":"2026-12-17T01:00:00Z","last_asns":[1,2],"last_run_id":"12","last_status":"VPN_EXIT_DEGRADED"},
 "revive.test.net":{"last_status":"UNKNOWN","last_run_id":"12","failure_receipts":[{"run_id":"11","asns":{"1":{"dns":true,"tls":true}}}],"last_cycle_evidence":{"asns":{"1":{"dns":false,"tls":false}}}},
 "legacy.test.net":{"last_checked_at":"2026-12-14T01:00:00Z","last_week_key":"2026-12-14","last_asns":[1,2],"last_run_id":"12","last_status":"INFRA_EXPECTED","success_receipts":[{"run_id":"12","week_key":"2026-12-14","reasons":["direct_traffic_candidate"]}]},
 "mismatch.test.net":{"last_checked_at":"2026-12-17T01:00:00Z","cycle_key":"2026-12-17","last_asns":[1,2],"last_run_id":"12","last_status":"ALIVE_RU","success_receipts":[{"run_id":"11","cycle_key":"2026-12-17","reasons":["ru_asn_ip"]}]}
 },"health":{"good.test.net":{"dns":true,"tls":true},"revive.test.net":{"dns":true},"http.test.net":{"http":451},"timeout.test.net":{},"tls.test.net":{"tls":false}}}`)
	facts := vpnAdmissionFacts(r.Domains, r.Health)
	if !facts["good.test.net"].Credited || !reflect.DeepEqual(facts["good.test.net"].Reasons, []string{"ru_asn_ip"}) || facts["good.test.net"].Revived {
		t.Fatal(facts)
	}
	for _, h := range []string{"duplicate", "nozone", "stale", "degraded"} {
		if facts[h+".test.net"].Credited {
			t.Fatalf("incorrect credit: %s", h)
		}
	}
	if !facts["legacy.test.net"].Credited || !reflect.DeepEqual(facts["legacy.test.net"].Reasons, []string{"direct_traffic_candidate"}) || !facts["mismatch.test.net"].Credited || len(facts["mismatch.test.net"].Reasons) != 0 {
		t.Fatal(facts)
	}
	if !facts["revive.test.net"].Revived || !facts["http.test.net"].Degraded || !facts["tls.test.net"].Degraded || facts["timeout.test.net"].Degraded {
		t.Fatal(facts)
	}
}

func TestVPNEffectiveAdmissionPolicy(t *testing.T) {
	r := vpnAdmissionFixture(t, `{"categories":{"RU":{"domain":["archive.vendor.net","gone.vendor.net"],"domain_suffix":["covered.vendor.net"]},"BLOCK":{"domain_suffix":["protected.vendor.net"]}},"daily":true,"manual_context":true,"fresh":true,"cycle":"2026-12-17","excluded":["excluded.vendor.net"],"manual_holds":["hold.vendor.net","child.reject.vendor.net","cool.vendor.net","retired.vendor.net","excluded.vendor.net","a.protected.vendor.net"],"reviews":{"reject.vendor.net":"reject"},"retired":["retired.vendor.net"],"retirement_names":["retired.vendor.net"],"hold_cooldown":["cool.vendor.net"],"archive":["archive.vendor.net","off.vendor.net","gone.vendor.net"],"targets":{
 "archive.vendor.net":{"host":"archive.vendor.net","cohort":"weekly_unknown","type":"full"},"gone.vendor.net":{"host":"gone.vendor.net","cohort":"weekly_unknown","type":"full"},"absent.vendor.net":{"host":"absent.vendor.net","cohort":"weekly_unknown","type":"full"},
 "hold.vendor.net":{"host":"hold.vendor.net","cohort":"weekly_delta","type":"full"},"child.reject.vendor.net":{"host":"child.reject.vendor.net","cohort":"weekly_delta","type":"full"},"cool.vendor.net":{"host":"cool.vendor.net","cohort":"weekly_delta","type":"full"},"retired.vendor.net":{"host":"retired.vendor.net","cohort":"weekly_delta","type":"full"},
 "excluded.vendor.net":{"host":"excluded.vendor.net","cohort":"weekly_delta","type":"full"},"a.protected.vendor.net":{"host":"a.protected.vendor.net","cohort":"weekly_delta","type":"full"},"a.covered.vendor.net":{"host":"a.covered.vendor.net","cohort":"weekly_delta","type":"full"},"same.vendor.net":{"host":"same.vendor.net","cohort":"weekly_delta","type":"full"},"fresh.vendor.net":{"host":"fresh.vendor.net","cohort":"weekly_delta","type":"full"},"due.vendor.net":{"host":"due.vendor.net","cohort":"weekly_delta","type":"full"},"diag.vendor.net":{"host":"diag.vendor.net","cohort":"weekly_hold","type":"full"}},
 "queue":{"hold.vendor.net":{"reasons":["ru_asn_ip"]},"off.vendor.net":{"reasons":["ru_asn_ip"]},"corp.vendor.net":{"reasons":["corporate_san_or_seed"]},"retired.vendor.net":{"reasons":[]},"demo.vendor.net":{"reasons":[]},"doc.vendor.net":{"reasons":[],"signals":["OFFICIAL_ENDPOINT"],"official_endpoints":["https://doc.vendor.net/"]}},
 "domains":{"gone.vendor.net":{"quarantine_status":"evicted"},"same.vendor.net":{"cycle_key":"2026-12-17","last_checked_at":"2026-12-17T01:00:00Z","last_asns":[1,2],"last_run_id":"12","last_status":"UNKNOWN"},"diag.vendor.net":{"cycle_key":"2026-12-16","last_checked_at":"2026-12-16T01:00:00Z","last_asns":[1,2],"last_run_id":"11","last_status":"ALIVE_RU"},"due.vendor.net":{"next_check_after":"2026-12-18"},"retry.vendor.net":{"next_check_after":"2026-12-18"},"revive.vendor.net":{"vpn_suspended":true,"last_status":"HTTPS_INVALID","source":"external_candidate","rule_type":"full:"}},"pending":{"retry.vendor.net":{"cohort":"weekly_delta","type":"full"}},"health":{"revive.vendor.net":{"tls":true}}}`)
	got, err := vpnAdmitEffective(r)
	if err != nil {
		t.Fatal(err)
	}
	want := vpnAdmissionSet([]string{"archive.vendor.net", "gone.vendor.net", "hold.vendor.net", "fresh.vendor.net", "corp.vendor.net", "doc.vendor.net", "retry.vendor.net", "revive.vendor.net"})
	if len(got.Targets) != len(want) {
		t.Fatalf("targets: %+v", got.Targets)
	}
	for h := range got.Targets {
		if !want[h] {
			t.Fatalf("unexpected target %s", h)
		}
	}
	hold := got.Targets["hold.vendor.net"]
	if hold["type"] != "domain" || hold["source"] != "manual hold review only" || vpnAdmissionTruthy(hold["direct_reasons"]) || !got.Holds["hold.vendor.net"] || hold["research"] == nil {
		t.Fatal(hold)
	}
	if got.Targets["archive.vendor.net"]["published_rule"] != true || !reflect.DeepEqual(got.Targets["fresh.vendor.net"]["direct_reasons"], []string{"trusted_external_ru_feed"}) || vpnAdmissionTruthy(got.Targets["retry.vendor.net"]["direct_reasons"]) || got.Targets["revive.vendor.net"]["source"] != "U1/U2 revival" {
		t.Fatal(got.Targets)
	}
	if _, ok := got.Queue["retired.vendor.net"]; ok {
		t.Fatal("retired diagnostic admitted")
	}
	if _, ok := got.Queue["demo.vendor.net"]; ok {
		t.Fatal("sandbox diagnostic admitted")
	}
	for _, h := range []string{"excluded.vendor.net", "a.protected.vendor.net", "child.reject.vendor.net"} {
		if _, ok := got.Targets[h]; ok {
			t.Fatalf("protected or rejected manual hold admitted: %s", h)
		}
	}
}

func TestVPNResearchQueueTSVReachesEffectiveQueueAndTargets(t *testing.T) {
	classify, err := officialLevel0(officialPolicy{Categories: map[string]officialCategory{"RU": {}}, Reviews: map[string]string{}})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := vpnResearchQueueIntake("../../data/research-queue.tsv", classify, map[string]any{}, "2026-12-24", 0, "2026-12-24T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("fixture research queue yielded no rows")
	}
	got, err := vpnAdmitEffective(vpnAdmissionRequest{Categories: map[string]officialCategory{"RU": {}}, Queue: rows, Daily: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Queue) != len(rows) || len(got.Targets) != len(rows) {
		t.Fatalf("external imports were dropped: intake=%d effective_queue=%d targets=%d", len(rows), len(got.Queue), len(got.Targets))
	}
	for host, row := range got.Queue {
		if row["first_source"] != "external_import" || !reflect.DeepEqual(vpnStringValues(row["signals"]), []string{"external_import"}) {
			t.Fatalf("lost external intake provenance for %s: %#v", host, row)
		}
		if got.Targets[host]["source"] != "corporate research queue" || got.Targets[host]["cohort"] != "corporate_audit" {
			t.Fatalf("external intake did not produce a valid research target for %s: %#v", host, got.Targets[host])
		}
	}

	const host = "tsv-source.vendor.net"
	admitted, err := vpnStateAdmit(vpnStateAdmitRequest{
		Report: vpnAdmissionRow{"schema_version": json.Number("2"), "event": "schedule", "cycle_key": "2026-12-24",
			"source_run": "123", "targets": json.Number("1"), "utls_complete": json.Number("1")},
		Rows: []vpnAdmissionRow{{"host": host, "cohort": "corporate_audit", "rule_type": "full", "utls_complete": true,
			"last_checked_at": "2026-12-24T12:00:00Z", "asn_verdicts": vpnAdmissionRow{"1": "ALIVE_RU", "2": "ALIVE_RU"}}}, HasDaily: true,
	})
	if err != nil || len(admitted) != 1 || admitted[0].Source != "corporate_audit" {
		t.Fatalf("TSV target got invalid persisted source: %#v %v", admitted, err)
	}
	fixture, _ := admissionFixture()
	cycles := vpnAdmissionList(fixture["success_receipts"])
	persisted, err := vpnAssemble(vpnAssemblyRequest{Host: host, Source: admitted[0].Source, Rule: "full", Run: "2",
		Day: "2026-12-24", Checked: "2026-12-24T12:00:00Z", ASNs: []string{"1", "2"}, Daily: true,
		Previous: vpnAdmissionRow{"success_receipts": cycles[:1]}, Credit: creditResult{Continuous: true, Good: 2, Status: "active", Verdict: "ALIVE_RU"},
		Cycle: journalObject(cycles[1]), PublicIPs: []string{"1.1.1.1", "8.8.4.4", "8.8.8.8"}, Seeds: []any{}, Traffic: []any{}})
	if err != nil {
		t.Fatal(err)
	}
	rawState, err := stateCodecCanonical(map[string]any{"schema_version": json.Number("2"), "domains": map[string]any{host: persisted}})
	if err != nil {
		t.Fatal(err)
	}
	state, err := stateParseRaw(rawState)
	if err != nil {
		t.Fatal(err)
	}
	if err := stateValidateFull(state); err != nil {
		t.Fatalf("corporate_audit row failed full state validation: %v", err)
	}
}

func TestVPNEffectiveAdmissionPreservesWeeklyTargetsWithResearch(t *testing.T) {
	for _, cohort := range []string{"weekly_delta", "weekly_hold"} {
		t.Run(cohort, func(t *testing.T) {
			const host = "weekly.example.net"
			row := vpnAdmissionRow{"host": host, "cohort": cohort, "type": "domain", "rule": "original-rule", "source": "weekly feed"}
			research := vpnAdmissionRow{"reasons": []any{"ru_asn_ip"}}
			got, err := vpnAdmitEffective(vpnAdmissionRequest{
				Categories: map[string]officialCategory{"RU": {}},
				Targets:    map[string]vpnAdmissionRow{host: row},
				Queue:      map[string]vpnAdmissionRow{host: research},
				Fresh:      true,
			})
			if err != nil {
				t.Fatal(err)
			}
			target := got.Targets[host]
			if target["cohort"] != cohort || target["type"] != "domain" || target["rule"] != "original-rule" || target["source"] != "weekly feed" || !reflect.DeepEqual(target["research"], research) {
				t.Fatalf("target: %#v", target)
			}
			if cohort == "weekly_delta" && !reflect.DeepEqual(target["direct_reasons"], []string{"trusted_external_ru_feed"}) {
				t.Fatalf("direct reasons: %#v", target["direct_reasons"])
			}
		})
	}
}

func TestVPNEffectiveAdmissionSkipsUnder20hAndRetiresCreditedDiagnostics(t *testing.T) {
	r := vpnAdmissionFixture(t, `{"categories":{"RU":{}},"daily":true,"fresh":true,"cycle":"2026-12-20","planned_at":"2026-12-20T06:10:00Z","targets":{
 "recent.vendor.net":{"host":"recent.vendor.net","cohort":"weekly_delta","type":"domain"},
 "ready.vendor.net":{"host":"ready.vendor.net","cohort":"weekly_delta","type":"domain"}
},"queue":{
 "diag-done.vendor.net":{"reasons":[],"signals":["EXTERNAL_INVENTORY"]},
 "diag-core.vendor.net":{"reasons":[],"signals":["EXTERNAL_INVENTORY"],"diagnostic_kind":"external_inventory","dns_checked":"yes"},
 "diag-fresh.vendor.net":{"reasons":[],"signals":["OFFICIAL_ENDPOINT"],"official_endpoints":["https://diag-fresh.vendor.net/"]},
 "reasoned.vendor.net":{"reasons":["corporate_san_or_seed"]}
},"domains":{
 "recent.vendor.net":{"cycle_key":"2026-12-19","last_checked_at":"2026-12-19T16:23:00Z","last_asns":[1,2],"last_run_id":"10","last_status":"ALIVE_RU"},
 "ready.vendor.net":{"cycle_key":"2026-12-19","last_checked_at":"2026-12-19T06:00:00Z","last_asns":[1,2],"last_run_id":"10","last_status":"ALIVE_RU"},
 "diag-done.vendor.net":{"cycle_key":"2026-12-18","last_checked_at":"2026-12-18T06:00:00Z","last_asns":[1,2],"last_run_id":"9","last_status":"UNKNOWN"},
 "diag-core.vendor.net":{"cycle_key":"2026-12-18","last_checked_at":"2026-12-18T06:00:00Z","last_asns":[1,2],"last_run_id":"9","last_status":"ALIVE_RU","success_receipts":[{"run_id":"9","cycle_key":"2026-12-18","reasons":["ru_asn_ip"]}]},
 "reasoned.vendor.net":{"cycle_key":"2026-12-18","last_checked_at":"2026-12-18T06:00:00Z","last_asns":[1,2],"last_run_id":"9","last_status":"UNKNOWN"}
}}`)
	got, err := vpnAdmitEffective(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.Targets["recent.vendor.net"]; ok {
		t.Fatalf("admitted domain checked <20h ago: %+v", got.Targets["recent.vendor.net"])
	}
	if _, ok := got.Targets["ready.vendor.net"]; !ok {
		t.Fatalf("expected >=20h domain to be admitted: %+v", got.Targets)
	}
	if _, ok := got.Queue["diag-done.vendor.net"]; ok {
		t.Fatalf("credited reasonless diagnostic stayed in research_queue: %+v", got.Queue)
	}
	for _, host := range []string{"diag-core.vendor.net", "diag-fresh.vendor.net", "reasoned.vendor.net"} {
		if _, ok := got.Queue[host]; !ok {
			t.Fatalf("expected %s to remain in research_queue: %+v", host, got.Queue)
		}
		if _, ok := got.Targets[host]; !ok {
			t.Fatalf("expected %s to be scheduled: %+v", host, got.Targets)
		}
	}
}
