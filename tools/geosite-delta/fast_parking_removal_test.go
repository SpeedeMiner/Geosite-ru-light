package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fastParkingLoadRegistry(t *testing.T) *parkingRegistry {
	t.Helper()
	reg, err := readParkingRegistry(filepath.Join("..", "..", "data", "parking-fingerprints.json"))
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func fastParkingCollect(t *testing.T, reg *parkingRegistry, host string, records []vpnCollectRecord) map[string]any {
	t.Helper()
	raw, _, _, err := vpnCollectRow(vpnCollectInput{
		Target:  map[string]any{"host": host, "type": "full", "cohort": "published_parking", "published_rule": true},
		Records: records,
	}, vpnCollectRequest{Strict: true}, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	obs, err := stateParseRaw(data)
	if err != nil {
		t.Fatal(err)
	}
	return obs
}

func fastParkingHop(host, code, body string, ns []any, headers map[string]any, san []any) map[string]any {
	if headers == nil {
		headers = map[string]any{}
	}
	hop := map[string]any{
		"url":             "https://" + host + "/",
		"http":            json.Number(code),
		"tcp":             true,
		"tls":             true,
		"tls_verified":    true,
		"tls_trust_store": "system",
		"ip":              "8.8.8.8",
		"ipv4":            []any{"8.8.8.8"},
		"dns_ns":          ns,
		"headers":         headers,
		"body_sample":     body,
	}
	if san != nil {
		hop["san"] = san
	}
	return hop
}

func fastParkingRecords(host, code, body string, ns []any, headers map[string]any, san []any) []vpnCollectRecord {
	records := []vpnCollectRecord{}
	for i, exit := range []string{"1.1.1.1", "8.8.4.4"} {
		hop := fastParkingHop(host, code, body, ns, headers, san)
		records = append(records, vpnCollectRecord{
			ASN: fmt.Sprint(i + 1),
			SHA: strings.Repeat("d", 64),
			Record: map[string]any{
				"engine":      "utls-chrome",
				"vpn_exit_ip": exit,
				"observed_at": "2026-12-01T12:00:00Z",
				"evidence":    map[string]any{"host": host, "final_url": "https://" + host + "/", "hops": []any{hop}},
			},
		})
	}
	return records
}

func fastParkingObserveDay(t *testing.T, reg *parkingRegistry, obs, prior map[string]any, day, run, verdict string, continuous, activeChild bool) map[string]any {
	t.Helper()
	asns := []string{"1", "2"}
	row, err := vpnObserve(vpnObserveRequest{
		Report: map[string]any{
			"cycle_key":         day,
			"event":             "schedule",
			"source_run":        run,
			"source_sha":        strings.Repeat("a", 40),
			"evidence_contract": "2",
			"plan_sha256":       strings.Repeat("b", 64),
		},
		Row:           obs,
		Admission:     vpnStateAdmitted{Action: "observe", Source: "published_parking", Published: true, ASNs: asns, Credit: creditResult{Continuous: continuous, Status: "quarantined", Verdict: verdict}},
		Prior:         prior,
		Checked:       day + "T12:00:00Z",
		PublicAllowed: []string{"1.1.1.1", "8.8.4.4", "8.8.8.8", "104.219.250.37"},
		Seeds:         []any{},
		Traffic:       []any{},
		ActiveChild:   activeChild,
	}, reg)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := stateParseRaw(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func fastParkingRetireHost(t *testing.T, reg *parkingRegistry, host, day, run string, prior map[string]any, cats map[string]rules) (map[string]any, map[string]any, map[string]string) {
	t.Helper()
	_, _, _, scope := lifecycleScopeFixture()
	scope["cycle_key"] = day
	scope["run_id"] = run
	prior["parking_scope"] = scope
	state := map[string]any{"domains": map[string]any{host: prior}}
	registryBytes, err := os.ReadFile(filepath.Join("..", "..", "data", "retired-domains.json"))
	if err != nil {
		t.Fatal(err)
	}
	registry, err := journalParseJSON(registryBytes)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]any{
		journalApproved:             "full:" + host + "\n",
		journalLocal:                "full:" + host + "\n",
		"data/retired-domains.json": string(registryBytes),
	}
	base := strings.Repeat("a", 40)
	retire, recover := autoPromoParkingShadow(state, cats, nil, nil, nil, nil, day, base, func(string) string { return "example.net" }, nil, registry, reg, files)
	if len(vpnAdmissionList(retire["proposals"])) != 1 {
		return retire, recover, nil
	}
	receipt := map[string]any{
		"parking_retirement_shadow": retire,
		"parking_recovery_shadow":   recover,
		"exclusions":                []any{},
		"promotions":                []any{},
		"blocked_by_cap":            false,
		"cycle_key":                 day,
	}
	if err := parkingValidateShadow(receipt, state, registry, cats, reg, day, base, nil, nil); err != nil {
		t.Fatalf("parkingValidateShadow failed: %v", err)
	}
	result, err := journalReceiptMutation(map[string]any{"receipt": receipt, "files": files, "registry": registry})
	if err != nil {
		t.Fatalf("journalReceiptMutation failed: %v", err)
	}
	return retire, recover, result.(map[string]string)
}

func TestFastParkingRemovalSevenStatePolicy(t *testing.T) {
	reg := fastParkingLoadRegistry(t)
	const host = "old.example.net"
	cats := map[string]rules{"RU": {full: map[string]bool{host: true}}}
	falsePositives := 0

	t.Run("state1_confirmed_expiration_1_cycle", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body string
		}{
			{"ru", "Срок регистрации домена истёк"},
			{"en", "This domain has expired"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				obs := fastParkingCollect(t, reg, host, fastParkingRecords(host, "200", tc.body, []any{"ns1.expired.reg.ru"}, nil, []any{host}))
				if obs["verdict"] != "PARKED" {
					t.Fatalf("expected PARKED, got %v", obs["verdict"])
				}
				for _, raw := range journalObject(obs["cycle_evidence"]) {
					if journalObject(journalObject(raw)["parking"])["registrar_expired"] != true {
						t.Fatalf("expected registrar_expired=true, got %#v", raw)
					}
				}
				row := fastParkingObserveDay(t, reg, obs, nil, "2026-12-01", "1", "PARKED", false, false)
				if row["consecutive_parking_cycles"] != json.Number("1") || row["quarantine_status"] != "ready_for_parked_exclusion" {
					t.Fatalf("expected 1-cycle ready_for_parked_exclusion, got %#v", row)
				}
				retire, _, mutated := fastParkingRetireHost(t, reg, host, "2026-12-01", "1", row, cats)
				if len(vpnAdmissionList(retire["proposals"])) != 1 || mutated == nil {
					t.Fatalf("expected 1-cycle retirement proposal, got %#v", retire)
				}
				if strings.Contains(mutated[journalApproved], "full:"+host) || strings.Contains(mutated[journalLocal], "full:"+host) {
					t.Fatalf("expected full:%s removed", host)
				}
				if !strings.Contains(mutated["data/retired-domains.json"], `"reason": "confirmed_parked"`) {
					t.Fatalf("expected confirmed_parked reason in registry: %s", mutated["data/retired-domains.json"])
				}
			})
		}
	})

	t.Run("state2_confirmed_service_closed_1_cycle", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body string
		}{
			{"shutdown_ru", "сервис завершил свою работу"},
			{"icq_shutdown", "сервис завершил работу. используйте VK мессенджер"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				obs := fastParkingCollect(t, reg, host, fastParkingRecords(host, "410", tc.body, []any{"ns1.expired.reg.ru"}, nil, []any{host}))
				if obs["verdict"] != "UNKNOWN" {
					t.Fatalf("expected UNKNOWN, got %v", obs["verdict"])
				}
				row := fastParkingObserveDay(t, reg, obs, nil, "2026-12-01", "1", "UNKNOWN", false, false)
				if row["consecutive_parking_cycles"] != json.Number("1") || row["quarantine_status"] != "ready_for_parked_exclusion" {
					t.Fatalf("expected 1-cycle closure ready, got %#v", row)
				}
				retire, _, mutated := fastParkingRetireHost(t, reg, host, "2026-12-01", "1", row, cats)
				if len(vpnAdmissionList(retire["proposals"])) != 1 || mutated == nil {
					t.Fatalf("expected 1-cycle closure proposal, got %#v", retire)
				}
				if !strings.Contains(mutated["data/retired-domains.json"], `"reason": "confirmed_service_closed"`) {
					t.Fatalf("expected confirmed_service_closed reason: %s", mutated["data/retired-domains.json"])
				}
			})
		}
	})

	t.Run("state3_ordinary_parking_3_cycles", func(t *testing.T) {
		obs := fastParkingCollect(t, reg, host, fastParkingRecords(host, "200", "Домен припаркован", []any{"ns1.parkingcrew.net"}, nil, []any{host}))
		if obs["verdict"] != "PARKED" {
			t.Fatalf("expected PARKED, got %v", obs["verdict"])
		}
		var prior map[string]any
		days := []string{"2026-12-01", "2026-12-10", "2026-12-19"}
		for i, day := range days {
			prior = fastParkingObserveDay(t, reg, obs, prior, day, fmt.Sprint(i+1), "PARKED", i > 0, false)
			ready := prior["quarantine_status"] == "ready_for_parked_exclusion"
			if ready != (i == 2) {
				if i < 2 && ready {
					falsePositives++
				}
				t.Fatalf("cycle %d: ready=%v want=%v row=%#v", i+1, ready, i == 2, prior)
			}
		}
		retire, _, mutated := fastParkingRetireHost(t, reg, host, days[2], "3", prior, cats)
		if len(vpnAdmissionList(retire["proposals"])) != 1 || mutated == nil {
			t.Fatalf("expected 3-cycle ordinary parking retirement, got %#v", retire)
		}
	})

	t.Run("state4_domain_sale_and_suspicious_redirect", func(t *testing.T) {
		cases := []struct {
			name    string
			code    string
			body    string
			ns      []any
			headers map[string]any
		}{
			{"for_sale_en", "200", "This domain is for sale", []any{"ns1.parkingcrew.net"}, nil},
			{"domain_name_for_sale", "200", "Domain name for sale", []any{"ns1.parkingcrew.net"}, nil},
			{"for_sale_ru", "200", "Этот домен продаётся", []any{"ns1.parkingcrew.net"}, nil},
			{"redirect_expired", "302", "", []any{"ns1.example.net"}, map[string]any{"location": "https://expired.reg.ru/"}},
			{"redirect_dan", "302", "", []any{"ns1.example.net"}, map[string]any{"location": "https://dan.com/buy-domain/" + host}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				obs := fastParkingCollect(t, reg, host, fastParkingRecords(host, tc.code, tc.body, tc.ns, tc.headers, []any{host}))
				for _, raw := range journalObject(obs["cycle_evidence"]) {
					if journalObject(raw)["parking"] != nil {
						falsePositives++
						t.Fatalf("sale/redirect must not emit parking proof: %#v", raw)
					}
				}
				verdict := journalString(obs["verdict"])
				row := fastParkingObserveDay(t, reg, obs, nil, "2026-12-01", "1", verdict, false, false)
				if len(vpnAdmissionList(row["parking_receipts"])) != 0 || row["quarantine_status"] == "ready_for_parked_exclusion" {
					falsePositives++
					t.Fatalf("sale/redirect must not create parking receipt or exclude: %#v", row)
				}
			})
		}
	})

	t.Run("state5_nxdomain_uses_registration_check", func(t *testing.T) {
		records := []vpnCollectRecord{}
		for i, exit := range []string{"1.1.1.1", "8.8.4.4"} {
			records = append(records, vpnCollectRecord{
				ASN: fmt.Sprint(i + 1),
				SHA: strings.Repeat("d", 64),
				Record: map[string]any{
					"engine":      "utls-chrome",
					"vpn_exit_ip": exit,
					"observed_at": "2026-12-01T12:00:00Z",
					"evidence": map[string]any{
						"host":  host,
						"error": "dns_nxdomain",
						"hops":  []any{map[string]any{"url": "https://" + host + "/", "error": "dns_nxdomain"}},
					},
				},
			})
		}
		obs := fastParkingCollect(t, reg, host, records)
		if obs["verdict"] != "UNKNOWN" {
			t.Fatalf("expected UNKNOWN for nxdomain, got %v", obs["verdict"])
		}
		row := fastParkingObserveDay(t, reg, obs, nil, "2026-12-01", "1", "UNKNOWN", false, false)
		if len(vpnAdmissionList(row["parking_receipts"])) != 0 || row["quarantine_status"] == "ready_for_parked_exclusion" {
			falsePositives++
			t.Fatalf("nxdomain must not trigger parking removal: %#v", row)
		}
	})

	t.Run("state6_waf_timeout_tls_retry_no_removal", func(t *testing.T) {
		cases := []struct {
			name string
			ev   map[string]any
		}{
			{"waf_403_challenge", map[string]any{"host": host, "hops": []any{fastParkingHop(host, "403", "Checking your browser", []any{"ns1.example.net"}, map[string]any{"cf-mitigated": "challenge"}, []any{host})}}},
			{"http_timeout", map[string]any{"host": host, "error": "http_timeout", "hops": []any{map[string]any{"url": "https://" + host + "/", "error": "http_timeout"}}}},
			{"tls_timeout", map[string]any{"host": host, "error": "tls_timeout", "hops": []any{map[string]any{"url": "https://" + host + "/", "error": "tls_timeout"}}}},
			{"dns_timeout", map[string]any{"host": host, "error": "dns_timeout", "hops": []any{map[string]any{"url": "https://" + host + "/", "error": "dns_timeout"}}}},
			{"tls_cert_invalid", map[string]any{"host": host, "error": "tls_cert_invalid", "hops": []any{map[string]any{"url": "https://" + host + "/", "error": "tls_cert_invalid"}}}},
			{"tls_handshake_failed", map[string]any{"host": host, "error": "tls_handshake_failed", "hops": []any{map[string]any{"url": "https://" + host + "/", "error": "tls_handshake_failed"}}}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				records := []vpnCollectRecord{}
				for i, exit := range []string{"1.1.1.1", "8.8.4.4"} {
					records = append(records, vpnCollectRecord{
						ASN:    fmt.Sprint(i + 1),
						SHA:    strings.Repeat("d", 64),
						Record: map[string]any{"engine": "utls-chrome", "vpn_exit_ip": exit, "observed_at": "2026-12-01T12:00:00Z", "evidence": tc.ev},
					})
				}
				obs := fastParkingCollect(t, reg, host, records)
				verdict := journalString(obs["verdict"])
				row := fastParkingObserveDay(t, reg, obs, nil, "2026-12-01", "1", verdict, false, false)
				if len(vpnAdmissionList(row["parking_receipts"])) != 0 || row["quarantine_status"] == "ready_for_parked_exclusion" {
					falsePositives++
					t.Fatalf("%s must not cause removal: %#v", tc.name, row)
				}
			})
		}
	})

	t.Run("state7_restored_domain_auto_recovery", func(t *testing.T) {
		q, fingerprints := lifecycleFixtures(t, "ALIVE_RU")
		row := journalObject(q["row"])
		recHost := journalString(row["domain"])
		cycles := vpnAdmissionList(q["cycles"])
		for _, c := range cycles {
			journalObject(c)["reasons"] = []any{"direct_traffic_candidate"}
		}
		row["quarantine_status"], row["parking_shadow_only"], row["rule_type"] = "excluded", false, "full:"
		row["retirement_operation_id"] = "operation"
		state := map[string]any{
			"domains": map[string]any{recHost: row},
			"recovery_observations": map[string]any{
				recHost: map[string]any{"status": "ready_for_recovery", "last_cycle": row["cycle_key"], "operation_id": "operation", "receipts": cycles},
			},
		}
		retiredReg := map[string]any{"domains": map[string]any{recHost: map[string]any{"status": "retired", "rule": "full:" + recHost, "operation_id": "operation"}}}
		traffic := map[string]bool{recHost: true}
		_, recover := autoPromoParkingShadow(state, map[string]rules{}, nil, nil, nil, traffic, "2026-12-17", "", nil, nil, retiredReg, fingerprints, nil)
		if len(vpnAdmissionList(recover["proposals"])) != 1 {
			t.Fatalf("expected recovery proposal, got %#v", recover)
		}
		op, err := parkingMaterializeRecovery(journalObject(vpnAdmissionList(recover["proposals"])[0]), state, retiredReg)
		if err != nil {
			t.Fatal(err)
		}
		if err := parkingValidateRecovery(op, state, retiredReg, "2026-12-17", "", nil, traffic); err != nil {
			t.Fatalf("recovery validation failed: %v", err)
		}
	})

	if falsePositives != 0 {
		t.Fatalf("falsePositives=%d, want 0", falsePositives)
	}
}

func TestFastParkingRemovalFourGuardsBlockFalsePositives(t *testing.T) {
	reg := fastParkingLoadRegistry(t)
	const host = "old.example.net"
	cats := map[string]rules{"RU": {full: map[string]bool{host: true}}}
	falsePositives := 0

	t.Run("guard1_single_asn", func(t *testing.T) {
		records := fastParkingRecords(host, "200", "Срок регистрации домена истёк", []any{"ns1.expired.reg.ru"}, nil, []any{host})[:1]
		obs := fastParkingCollect(t, reg, host, records)
		if obs["utls_complete"] == true {
			falsePositives++
			t.Fatalf("single ASN must be incomplete: %#v", obs)
		}
	})

	t.Run("guard1_same_exit_ip", func(t *testing.T) {
		records := fastParkingRecords(host, "200", "Срок регистрации домена истёк", []any{"ns1.expired.reg.ru"}, nil, []any{host})
		records[1].Record["vpn_exit_ip"] = records[0].Record["vpn_exit_ip"]
		obs := fastParkingCollect(t, reg, host, records)
		if obs["utls_complete"] == true {
			falsePositives++
			t.Fatalf("duplicate exit IP must be incomplete: %#v", obs)
		}
	})

	t.Run("guard1_contradictory_asns", func(t *testing.T) {
		records := fastParkingRecords(host, "200", "Срок регистрации домена истёк", []any{"ns1.expired.reg.ru"}, nil, []any{host})
		records[1].Record["evidence"] = map[string]any{
			"host":      host,
			"final_url": "https://" + host + "/",
			"hops":      []any{fastParkingHop(host, "200", "<html><body>Active Russian service portal</body></html>", []any{"ns1.example.net"}, nil, []any{host})},
		}
		obs := fastParkingCollect(t, reg, host, records)
		if obs["contradictory"] != true {
			falsePositives++
			t.Fatalf("expected contradictory=true, got %#v", obs)
		}
	})

	t.Run("guard2_missing_dns_match", func(t *testing.T) {
		records := fastParkingRecords(host, "200", "Срок регистрации домена истёк", []any{"ns1.expired.reg.ru"}, nil, []any{host})
		for _, rec := range records {
			hop := journalObject(vpnAdmissionList(journalObject(rec.Record["evidence"])["hops"])[0])
			hop["ipv4"] = []any{"9.9.9.9"}
		}
		obs := fastParkingCollect(t, reg, host, records)
		for _, raw := range journalObject(obs["cycle_evidence"]) {
			if journalObject(journalObject(raw)["parking"])["registrar_expired"] == true {
				falsePositives++
				t.Fatalf("expected registrar_expired blocked when dns=false: %#v", raw)
			}
		}
	})

	t.Run("guard2_no_dns_parking_category", func(t *testing.T) {
		obs := fastParkingCollect(t, reg, host, fastParkingRecords(host, "200", "Срок регистрации домена истёк", []any{"ns1.example.net"}, nil, []any{host, "ns.expired.reg.ru"}))
		for _, raw := range journalObject(obs["cycle_evidence"]) {
			if journalObject(journalObject(raw)["parking"])["registrar_expired"] == true {
				falsePositives++
				t.Fatalf("expected registrar_expired blocked without dns_ns/dns_cname: %#v", raw)
			}
		}
	})

	t.Run("guard3_ownership_mismatch", func(t *testing.T) {
		cases := []struct {
			name string
			mod  func([]vpnCollectRecord)
		}{
			{"wrong_obs_host", func(rs []vpnCollectRecord) {
				for _, r := range rs {
					journalObject(r.Record["evidence"])["host"] = "other.example.org"
				}
			}},
			{"wrong_san", func(rs []vpnCollectRecord) {
				for _, r := range rs {
					hop := journalObject(vpnAdmissionList(journalObject(r.Record["evidence"])["hops"])[0])
					hop["san"] = []any{"other.example.org"}
				}
			}},
			{"foreign_domain_in_body", func(rs []vpnCollectRecord) {
				for _, r := range rs {
					hop := journalObject(vpnAdmissionList(journalObject(r.Record["evidence"])["hops"])[0])
					hop["body_sample"] = "Срок регистрации домена foreign.example.org истёк"
				}
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				records := fastParkingRecords(host, "200", "Срок регистрации домена "+host+" истёк", []any{"ns1.expired.reg.ru"}, nil, []any{host})
				tc.mod(records)
				obs := fastParkingCollect(t, reg, host, records)
				for _, raw := range journalObject(obs["cycle_evidence"]) {
					if journalObject(raw)["parking"] != nil {
						falsePositives++
						t.Fatalf("%s must block parking proof: %#v", tc.name, raw)
					}
				}
			})
		}
	})

	t.Run("guard4_active_child_service_protection", func(t *testing.T) {
		obs := fastParkingCollect(t, reg, host, fastParkingRecords(host, "200", "Срок регистрации домена истёк", []any{"ns1.expired.reg.ru"}, nil, []any{host}))

		// Blocked at observe/patch layer when activeChild=true.
		blockedRow := fastParkingObserveDay(t, reg, obs, nil, "2026-12-01", "1", "PARKED", false, true)
		if blockedRow["quarantine_status"] == "ready_for_parked_exclusion" {
			falsePositives++
			t.Fatalf("active child must block 1-cycle readiness: %#v", blockedRow)
		}

		// Blocked at shadow proposal layer when active child exists in RU category.
		readyRow := fastParkingObserveDay(t, reg, obs, nil, "2026-12-01", "1", "PARKED", false, false)
		catsWithChild := map[string]rules{"RU": {full: map[string]bool{host: true, "api." + host: true}}}
		retire, _, mutated := fastParkingRetireHost(t, reg, host, "2026-12-01", "1", readyRow, catsWithChild)
		if len(vpnAdmissionList(retire["proposals"])) != 0 || mutated != nil {
			falsePositives++
			t.Fatalf("active child in RU must hold 1-cycle retirement: %#v", retire)
		}
		holds := vpnAdmissionList(retire["holds"])
		if len(holds) != 1 || journalObject(holds[0])["reason"] != "parking_active_child_service" {
			t.Fatalf("expected parking_active_child_service hold, got %#v", holds)
		}

		// Blocked independently at parkingValidateShadow when active child exists only in cats["RU"].
		shadowRow := parkingFaultClone(readyRow)
		_, _, _, scope := lifecycleScopeFixture()
		scope["cycle_key"] = "2026-12-01"
		scope["run_id"] = "1"
		shadowRow["parking_scope"] = scope
		state := map[string]any{"domains": map[string]any{host: shadowRow}}
		registryBytes, err := os.ReadFile(filepath.Join("..", "..", "data", "retired-domains.json"))
		if err != nil {
			t.Fatal(err)
		}
		registry, err := journalParseJSON(registryBytes)
		if err != nil {
			t.Fatal(err)
		}
		files := map[string]any{
			journalApproved:             "full:" + host + "\n",
			journalLocal:                "full:" + host + "\n",
			"data/retired-domains.json": string(registryBytes),
		}
		base := strings.Repeat("a", 40)
		retireNoChild, recoverNoChild := autoPromoParkingShadow(state, cats, nil, nil, nil, nil, "2026-12-01", base, func(string) string { return "example.net" }, nil, registry, reg, files)
		if len(vpnAdmissionList(retireNoChild["proposals"])) != 1 {
			t.Fatalf("expected 1-cycle proposal without child, got %#v", retireNoChild)
		}
		receipt := map[string]any{
			"parking_retirement_shadow": retireNoChild,
			"parking_recovery_shadow":   recoverNoChild,
			"exclusions":                []any{},
			"promotions":                []any{},
			"blocked_by_cap":            false,
			"cycle_key":                 "2026-12-01",
		}
		if err := parkingValidateShadow(receipt, state, registry, catsWithChild, reg, "2026-12-01", base, nil, nil); err == nil {
			falsePositives++
			t.Fatalf("parkingValidateShadow must reject 1-cycle retirement when active child exists only in cats[RU]")
		} else if !strings.Contains(err.Error(), "1-cycle parking retirement blocked by active child service") {
			t.Fatalf("unexpected parkingValidateShadow error: %v", err)
		}

		// Suffix rule_type domain: is held.
		suffixRow := parkingFaultClone(readyRow)
		suffixRow["rule_type"] = "domain:"
		retireSuffix, _, mutatedSuffix := fastParkingRetireHost(t, reg, host, "2026-12-01", "1", suffixRow, cats)
		if len(vpnAdmissionList(retireSuffix["proposals"])) != 0 || mutatedSuffix != nil {
			falsePositives++
			t.Fatalf("domain: rule must hold retirement: %#v", retireSuffix)
		}
	})

	if falsePositives != 0 {
		t.Fatalf("falsePositives=%d, want 0", falsePositives)
	}
}

func TestFastParkingRemovalOfflineHTTPTestFixture(t *testing.T) {
	reg := fastParkingLoadRegistry(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/expired":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, "<html><head><title>Expired</title></head><body>Срок регистрации домена истёк</body></html>")
		case "/sale":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, "<html><head><title>For Sale</title></head><body>This domain is for sale</body></html>")
		case "/waf":
			w.Header().Set("cf-mitigated", "challenge")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "<html><head><title>Just a moment...</title></head><body>Checking your browser</body></html>")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	readPath := func(path string) (string, string, map[string]any) {
		resp, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		hdrs := map[string]any{}
		if v := resp.Header.Get("cf-mitigated"); v != "" {
			hdrs["cf-mitigated"] = v
		}
		return fmt.Sprint(resp.StatusCode), string(b), hdrs
	}

	const host = "old.example.net"
	code, body, hdrs := readPath("/expired")
	expiredObs := fastParkingCollect(t, reg, host, fastParkingRecords(host, code, body, []any{"ns1.expired.reg.ru"}, hdrs, []any{host}))
	if expiredObs["verdict"] != "PARKED" {
		t.Fatalf("expired fixture expected PARKED, got %v", expiredObs["verdict"])
	}
	for _, raw := range journalObject(expiredObs["cycle_evidence"]) {
		if journalObject(journalObject(raw)["parking"])["registrar_expired"] != true {
			t.Fatalf("expired fixture missing registrar_expired: %#v", raw)
		}
	}

	code, body, hdrs = readPath("/sale")
	saleObs := fastParkingCollect(t, reg, host, fastParkingRecords(host, code, body, []any{"ns1.parkingcrew.net"}, hdrs, []any{host}))
	for _, raw := range journalObject(saleObs["cycle_evidence"]) {
		if journalObject(raw)["parking"] != nil {
			t.Fatalf("sale fixture must not emit parking proof: %#v", raw)
		}
	}

	code, body, hdrs = readPath("/waf")
	wafObs := fastParkingCollect(t, reg, host, fastParkingRecords(host, code, body, []any{"ns1.example.net"}, hdrs, []any{host}))
	if wafObs["verdict"] != "GEO_OR_WAF_BLOCKED" {
		t.Fatalf("waf fixture expected GEO_OR_WAF_BLOCKED, got %v", wafObs["verdict"])
	}
}
