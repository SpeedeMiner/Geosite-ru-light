package main

import (
	"encoding/json"
	"reflect"
	"strconv"
	"testing"
)

func TestVPNCollectRows(t *testing.T) {
	registry, err := readParkingRegistry("../../data/parking-fingerprints.json")
	if err != nil {
		t.Fatal(err)
	}
	record := func(exit, body string, status int, headers map[string]any) map[string]any {
		hop := map[string]any{"tcp": true, "tls": true, "tls_verified": true, "tls_trust_store": "system",
			"http": json.Number(strconv.Itoa(status)), "body_sample": body, "headers": headers,
			"ip": "8.8.8.8", "ipv4": []any{"8.8.8.8"}, "alpn": "h2"}
		return map[string]any{"engine": "utls-chrome", "vpn_exit_ip": exit, "http": json.Number(strconv.Itoa(status)),
			"tls_verify_result": json.Number("0"), "state": "available", "observed_at": "2026-12-08T09:35:00Z",
			"evidence": map[string]any{"host": "example.com", "final_url": "https://example.com/private?token=secret", "hops": []any{hop}}}
	}
	target := map[string]any{"host": "example.com", "cohort": "weekly_delta", "type": "full",
		"published_rule": true, "direct_reasons": []any{"corporate_domain"}}
	req := vpnCollectRequest{Strict: true, Event: "schedule"}
	in := vpnCollectInput{Target: target, Records: []vpnCollectRecord{
		{ASN: "1", Record: record("1.1.1.1", "content", 200, nil), SHA: "a"},
		{ASN: "2", Record: record("9.9.9.9", "content", 200, nil), SHA: "b"},
	}}
	row, p, s, err := vpnCollectRow(in, req, registry, map[string]bool{"8.8.8.8": true})
	if err != nil {
		t.Fatal(err)
	}
	if row["verdict"] != "ALIVE_RU" || row["status"] != "TWO_RU_2XX" || row["utls_complete"] != true || p["h2"] != 2 || s["system"] != 2 {
		t.Fatalf("unexpected row: %+v, %+v, %+v", row, p, s)
	}
	proof := vpnAdmissionMap(vpnAdmissionMap(row["cycle_evidence"])["1"])
	if proof["ru_core"] != true || proof["first_tls_trust_store"] != "system" || proof["sha256"] != "a" || proof["final_host"] != "example.com" {
		t.Fatalf("unexpected proof: %+v", proof)
	}
	target["source"] = "manual hold review only"
	target["cohort"] = "weekly_hold"
	target["direct_reasons"] = []any{}
	row, _, _, err = vpnCollectRow(in, req, registry, map[string]bool{"8.8.8.8": true})
	if err != nil || row["manual_hold"] != true || !reflect.DeepEqual(row["direct_reasons"], []string{"ru_asn_ip"}) {
		t.Fatalf("verified core manual hold: %+v %v", row, err)
	}
	row, _, _, err = vpnCollectRow(in, req, registry, nil)
	if err != nil || row["manual_hold"] != true || len(row["direct_reasons"].([]string)) != 0 {
		t.Fatalf("manual hold: %+v %v", row, err)
	}
	in.Records[1].Record["vpn_exit_ip"] = "1.1.1.1"
	row, _, _, err = vpnCollectRow(in, req, registry, nil)
	if err != nil || row["utls_complete"] != false || len(vpnAdmissionMap(row["cycle_evidence"])) != 0 {
		t.Fatalf("duplicate exit: %+v %v", row, err)
	}
	in.Records[1].ASN = "1"
	if _, _, _, err = vpnCollectRow(in, req, registry, nil); err == nil {
		t.Fatal("duplicate ASN accepted")
	}
}

func TestVPNCollectSevenVerifiedShardsAndOneMissing(t *testing.T) {
	// Seven verified matrix shards plus one failed shard without an artifact is
	// a valid partial collection. No verified shard remains a hard failure.
	if err := vpnPartialShardError(false, 8, 1); err != nil {
		t.Fatalf("7 verified shards and 1 missing shard must be accepted: %v", err)
	}
	if err := vpnPartialShardError(false, 8, 8); err == nil {
		t.Fatal("collection with no verified shards must fail")
	}
	if err := vpnPartialShardError(true, 8, 1); err == nil {
		t.Fatal("strict-all-shards must reject an incomplete collection")
	}
}

func TestVPNCollectInfraSignatureConflict(t *testing.T) {
	registry, err := readParkingRegistry("../../data/parking-fingerprints.json")
	if err != nil {
		t.Fatal(err)
	}
	makeRecord := func(status string) map[string]any {
		return map[string]any{"engine": "utls-chrome", "vpn_exit_ip": status,
			"evidence": map[string]any{"host": "example.com", "hops": []any{map[string]any{
				"tcp": true, "tls": true, "tls_verified": true, "http": json.Number(status),
				"body_sample": `{"error":"missing"}`, "ru_prefixes": map[string]any{"8.8.8.8": []any{"8.8.8.0/24 AS1"}}, "ip": "8.8.8.8"}}}}
	}
	in := vpnCollectInput{Target: map[string]any{"host": "example.com"}, Records: []vpnCollectRecord{
		{ASN: "1", Record: makeRecord("404")}, {ASN: "2", Record: makeRecord("405")}}}
	row, _, _, err := vpnCollectRow(in, vpnCollectRequest{}, registry, nil)
	if err != nil || row["contradictory"] != true || row["verdict"] != "UNKNOWN" {
		t.Fatalf("%+v %v", row, err)
	}
	vpnAdmissionLast(vpnAdmissionMap(in.Records[1].Record["evidence"])["hops"])["http"] = json.Number("404")
	row, _, _, err = vpnCollectRow(in, vpnCollectRequest{}, registry, nil)
	if err != nil || row["contradictory"] != false || row["verdict"] != "INFRA_EXPECTED" {
		t.Fatalf("%+v %v", row, err)
	}
}

func TestVPNCollectDiagnosticRedacts(t *testing.T) {
	obs := map[string]any{"final_url": "https://example.com/private?token=secret", "error": "token=secret",
		"hops": []any{map[string]any{"http": json.Number("403"), "tls_trust_store": "system"}}}
	d := vpnCollectDiagnostic(obs, vpnClassification{Reason: "untrusted secret"})
	if d["reason"] != "other" || d["error"] != "other" || d["final_host"] != "example.com" || d["http"] != int64(403) {
		t.Fatal(d)
	}
}
