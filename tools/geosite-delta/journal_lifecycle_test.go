package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func lifecycleFixtures(t *testing.T, kind string) (map[string]any, *parkingRegistry) {
	t.Helper()
	reg, err := readParkingRegistry("../../data/parking-fingerprints.json")
	if err != nil {
		t.Fatal(err)
	}
	row, _ := admissionFixture()
	cycles := vpnAdmissionList(row["success_receipts"])
	for i, raw := range cycles {
		c := journalObject(raw)
		c["verdict"] = kind
		if kind != "ALIVE_RU" {
			day := []string{"2026-12-08", "2026-12-17"}[i]
			c["cycle_key"] = day
			c["checked_at"] = day + "T12:00:00Z"
		}
		for _, a := range journalObject(c["asns"]) {
			proof := journalObject(a)
			proof["verdict"] = kind
			switch kind {
			case "PARKED":
				proof["parking"] = map[string]any{"registry_sha256": reg.digest, "categories": []any{"dns_ns", "html_content"}, "strong_page": true, "fingerprints": []any{"expired_ru", "registrar_parking_dns"}}
			case "UNKNOWN":
				proof["http"] = json.Number("410")
				proof["first_tls_trust_store"] = "system"
				proof["service_closed"] = map[string]any{"registry_sha256": reg.digest, "http_status": json.Number("410"), "markers": []any{"shutdown_ru"}, "dns_categories": []any{"dns_ns"}, "dns_fingerprints": []any{"registrar_parking_dns"}}
			case "ALIVE_RU":
				proof["http"] = json.Number("200")
				proof["tls_trust_store"] = "system"
				proof["final_host"] = row["domain"]
			}
		}
	}
	row["last_status"] = kind
	return map[string]any{"cycles": cycles, "host": row["domain"], "row": row, "current": true, "public_ips": []any{"1.1.1.1", "8.8.4.4", "8.8.8.8"}}, reg
}

func TestJournalLifecycleEvidence(t *testing.T) {
	for _, kind := range []string{"PARKED", "UNKNOWN", "ALIVE_RU"} {
		for _, fault := range []string{"none", "same-exit", "replay", "date", "gap", "stale", "last-asn", "typed", "malformed", "mixed-kind"} {
			t.Run(kind+"/"+fault, func(t *testing.T) {
				q, reg := lifecycleFixtures(t, kind)
				cs := vpnAdmissionList(q["cycles"])
				first, last := journalObject(cs[0]), journalObject(cs[1])
				a := journalObject(journalObject(last["asns"])["2"])
				row := journalObject(q["row"])
				switch fault {
				case "same-exit":
					a["exit_ip"] = "1.1.1.1"
				case "replay":
					last["run_id"] = first["run_id"]
					row["last_run_id"] = first["run_id"]
				case "date":
					last["checked_at"] = "2026-12-16T23:59:00Z"
				case "gap":
					first["cycle_key"], first["checked_at"] = "2026-12-01", "2026-12-01T00:00:00Z"
				case "stale":
					row["cycle_key"] = "2026-12-18"
				case "last-asn":
					row["last_asns"] = []any{"1", "3"}
				case "mixed-kind":
					first["verdict"] = "DEAD"
				case "typed":
					switch kind {
					case "PARKED":
						journalObject(a["parking"])["fingerprints"] = []any{"shutdown_ru", "registrar_parking_dns"}
					case "UNKNOWN":
						a["first_tls_trust_store"] = "unverified"
					case "ALIVE_RU":
						a["final_host"] = "other.example.net"
					}
				case "malformed":
					switch kind {
					case "PARKED":
						journalObject(a["parking"])["categories"] = []any{map[string]any{}, "html_content"}
					case "UNKNOWN":
						journalObject(a["service_closed"])["dns_fingerprints"] = []any{[]any{}}
					case "ALIVE_RU":
						last["reasons"] = []any{[]any{}}
					}
				}
				mode := "evidence-parking"
				if kind == "ALIVE_RU" {
					mode = "evidence-recovery"
				}
				got := journalLifecycleEvidence(mode, q, reg)
				if got != (fault == "none") {
					t.Fatalf("got %v", got)
				}
			})
		}
	}
}
func TestJournalLifecycleRegistryAndClosure(t *testing.T) {
	q, reg := lifecycleFixtures(t, "PARKED")
	setHash := func(hash string) {
		for _, raw := range vpnAdmissionList(q["cycles"]) {
			for _, v := range journalObject(journalObject(raw)["asns"]) {
				journalObject(journalObject(v)["parking"])["registry_sha256"] = hash
			}
		}
	}
	setHash(strings.Repeat("e", 64))
	if journalLifecycleEvidence("evidence-parking", q, reg) {
		t.Fatal("stale registry credited")
	}
	q["current"] = false
	if !journalLifecycleEvidence("evidence-parking", q, reg) {
		t.Fatal("historical registry rejected")
	}
	a := journalObject(journalObject(journalObject(vpnAdmissionList(q["cycles"])[0])["asns"])["1"])
	journalObject(a["parking"])["registry_sha256"] = strings.Repeat("f", 64)
	if journalLifecycleEvidence("evidence-parking", q, reg) {
		t.Fatal("mixed registry credited")
	}
	q, reg = lifecycleFixtures(t, "UNKNOWN")
	if journalLifecycleEvidence("evidence-closure", q, reg) {
		t.Fatal("closure must have exactly one current receipt")
	}
	q["cycles"] = vpnAdmissionList(q["cycles"])[1:]
	if !journalLifecycleEvidence("evidence-closure", q, reg) {
		t.Fatal("closure rejected")
	}
}
func TestJournalLifecycleRecoveryContinuity(t *testing.T) {
	q, reg := lifecycleFixtures(t, "ALIVE_RU")
	last := journalObject(vpnAdmissionList(q["cycles"])[1])
	last["checked_at"] = "2026-12-17T01:00:00Z"
	if journalLifecycleEvidence("evidence-recovery", q, reg) {
		t.Fatal("less than 20h credited")
	}
	last["checked_at"] = "2026-12-17T12:00:00Z"
	last["reasons"] = []any{"direct_traffic_candidate"}
	if journalLifecycleEvidence("evidence-recovery", q, reg) {
		t.Fatal("disjoint reasons credited")
	}
}
