package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func asymSingleRecord(host, exitIP, code, body string, ns []any, headers map[string]any, san []any, errCode string) []vpnCollectRecord {
	var ev map[string]any
	if errCode != "" {
		ev = map[string]any{
			"host":  host,
			"error": errCode,
			"hops":  []any{map[string]any{"url": "https://" + host + "/", "error": errCode}},
		}
	} else {
		hop := fastParkingHop(host, code, body, ns, headers, san)
		ev = map[string]any{
			"host":      host,
			"final_url": "https://" + host + "/",
			"hops":      []any{hop},
		}
	}
	return []vpnCollectRecord{{
		ASN: "12389",
		SHA: strings.Repeat("d", 64),
		Record: map[string]any{
			"engine":            "utls-chrome",
			"vpn_exit_ip":       exitIP,
			"http":              json.Number(code),
			"tls_verify_result": json.Number("0"),
			"state":             "available",
			"observed_at":       "2026-12-01T12:00:00Z",
			"evidence":          ev,
		},
	}}
}

func asymCollectSingle(t *testing.T, reg *parkingRegistry, host, cohort string, published bool, recs []vpnCollectRecord, dc map[string]any) map[string]any {
	t.Helper()
	raw, _, _, err := vpnCollectRow(vpnCollectInput{
		Target:              map[string]any{"host": host, "type": "full", "cohort": cohort, "published_rule": published, "direct_reasons": []any{"trusted_external_ru_feed"}},
		Records:             recs,
		QuorumMode:          "single_ru_asn",
		DirectCorroboration: dc,
	}, vpnCollectRequest{Strict: true, Event: "schedule", AllowSingleExit: true}, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	out, err := stateParseRaw(b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func asymObserveSingle(t *testing.T, reg *parkingRegistry, obs, prior map[string]any, source string, published bool, day, run, verdict string, continuous, activeChild bool) map[string]any {
	t.Helper()
	report := map[string]any{
		"schema_version":    json.Number("2"),
		"cycle_key":         day,
		"event":             "schedule",
		"source_run":        run,
		"source_sha":        strings.Repeat("a", 40),
		"evidence_contract": json.Number("2"),
		"plan_sha256":       strings.Repeat("b", 64),
		"targets":           json.Number("1"),
		"utls_complete":     json.Number("1"),
		"errors":            []any{},
		"skipped":           []any{},
	}
	var priorMap map[string]vpnAdmissionRow
	if prior != nil {
		priorMap = map[string]vpnAdmissionRow{vpnAdmissionString(obs["host"]): prior}
	}
	admitted, err := vpnStateAdmit(vpnStateAdmitRequest{
		Report:   report,
		Rows:     []vpnAdmissionRow{obs},
		Missing:  []vpnAdmissionRow{},
		Prior:    priorMap,
		HasDaily: true,
	})
	if err != nil {
		t.Fatalf("vpnStateAdmit failed: %v", err)
	}
	if len(admitted) != 1 || admitted[0].Action != "observe" {
		t.Fatalf("unexpected admission: %+v", admitted)
	}
	row, err := vpnObserve(vpnObserveRequest{
		Report:        report,
		Row:           obs,
		Admission:     admitted[0],
		Prior:         prior,
		Checked:       day + "T12:00:00Z",
		PublicAllowed: []string{"1.1.1.1", "8.8.8.8", "90.154.72.166", "104.219.250.37"},
		Seeds:         []any{},
		Traffic:       []any{},
		ActiveChild:   activeChild,
	}, reg)
	if err != nil {
		t.Fatalf("vpnObserve failed: %v", err)
	}
	if source != "" && row["source"] != source {
		t.Fatalf("expected source %s, got %v", source, row["source"])
	}
	b, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := stateParseRaw(b)
	if err != nil {
		t.Fatal(err)
	}
	_ = published
	_ = verdict
	_ = continuous
	return parsed
}

func TestAsymmetricQuorumSingleRUALIVE(t *testing.T) {
	reg := fastParkingLoadRegistry(t)
	const host = "alive.example.net"

	recs1 := asymSingleRecord(host, "90.154.72.166", "200", "<html><body>Active service</body></html>", []any{"ns1.example.net"}, nil, []any{host}, "")
	obs1 := asymCollectSingle(t, reg, host, "weekly_delta", false, recs1, nil)
	if obs1["verdict"] != "ALIVE_RU" || obs1["status"] != "SINGLE_RU_2XX" || obs1["utls_complete"] != true || obs1["quorum_mode"] != "single_ru_asn" {
		t.Fatalf("unexpected single ALIVE_RU observation: %#v", obs1)
	}
	row1 := asymObserveSingle(t, reg, obs1, nil, "external_candidate", false, "2026-12-01", "101", "ALIVE_RU", false, false)
	if row1["quarantine_status"] != "active" || row1["consecutive_success_cycles"] != json.Number("1") || row1["quorum_mode"] != "single_ru_asn" {
		t.Fatalf("unexpected day 1 row: %#v", row1)
	}

	// Second consecutive day with 1 RU ASN advances to ready_for_promotion and passes logical State validation.
	recs2 := asymSingleRecord(host, "90.154.72.166", "200", "<html><body>Active service</body></html>", []any{"ns1.example.net"}, nil, []any{host}, "")
	recs2[0].Record["observed_at"] = "2026-12-02T12:00:00Z"
	obs2 := asymCollectSingle(t, reg, host, "weekly_delta", false, recs2, nil)
	obs2["last_checked_at"] = "2026-12-02T12:00:00Z"
	row2 := asymObserveSingle(t, reg, obs2, row1, "external_candidate", false, "2026-12-02", "102", "ALIVE_RU", true, false)
	if row2["consecutive_success_cycles"] != json.Number("2") || row2["quarantine_status"] != "ready_for_promotion" {
		t.Fatalf("expected day 2 single_ru_asn ALIVE_RU ready_for_promotion, got: %#v", row2)
	}
	if err := vpnLogicalStateValidate(map[string]any{"schema_version": json.Number("2"), "domains": map[string]any{host: row2}}); err != nil {
		t.Fatalf("vpnLogicalStateValidate rejected valid single_ru_asn row: %v", err)
	}
	if !vpnAdmissionCredit(row2) {
		t.Fatalf("vpnAdmissionCredit rejected valid single_ru_asn row")
	}
}

func TestAsymmetricQuorumDirectParkingCorroboration(t *testing.T) {
	reg := fastParkingLoadRegistry(t)
	const host = "expired.example.net"
	cats := map[string]rules{"RU": {full: map[string]bool{host: true}}}
	nowFn := func() time.Time { return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC) }

	resolveExpiredDNS := func(_ context.Context, _ string, _ bool) parkingAuditDNSResult {
		return parkingAuditDNSResult{
			IPs: []string{"8.8.8.8"},
			Evidence: []parkingAuditDNSRow{
				{"type": "A", "exit": 0, "output": ";; status: NOERROR\n" + host + ". 300 IN A 8.8.8.8\n"},
				{"type": "NS", "exit": 0, "output": ";; status: NOERROR\n" + host + ". 300 IN NS ns1.expired.reg.ru.\n"},
			},
		}
	}

	// Offline httptest fixture serving expired / waf / live pages.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/expired":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, "<html><head><title>Expired</title></head><body>Срок регистрации домена истёк</body></html>")
		case "/closed":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusGone)
			_, _ = io.WriteString(w, "<html><head><title>Closed</title></head><body>сервис завершил свою работу</body></html>")
		case "/waf403":
			w.Header().Set("cf-mitigated", "challenge")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "<html><head><title>Just a moment...</title></head><body>Checking your browser</body></html>")
		case "/blocked451":
			w.WriteHeader(http.StatusUnavailableForLegalReasons)
			_, _ = io.WriteString(w, "<html><body>Unavailable for legal reasons</body></html>")
		case "/live":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, "<html><head><title>Portal</title></head><body>Welcome to our active online portal</body></html>")
		}
	}))
	defer srv.Close()

	fetchPath := func(path string) parkingAuditFetchFunc {
		return func(_ context.Context, raw, target, ip string) (parkingAuditDNSRow, []byte, error) {
			resp, err := http.Get(srv.URL + path)
			if err != nil {
				return nil, nil, err
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				return nil, nil, err
			}
			hdrs := parkingAuditDNSRow{"content-type": resp.Header.Get("Content-Type")}
			if v := resp.Header.Get("cf-mitigated"); v != "" {
				hdrs["cf-mitigated"] = v
			}
			return parkingAuditDNSRow{
				"url": raw, "ip": ip, "http": resp.StatusCode, "curl_exit": 0, "headers": hdrs,
			}, body, nil
		}
	}

	t.Run("corroborated_expiration_allows_1_cycle_removal", func(t *testing.T) {
		dc := runDirectParkingCorroboration(context.Background(), host, "registrar_expired", reg, resolveExpiredDNS, fetchPath("/expired"), nowFn)
		if dc["corroborated"] != true || dc["blocked_or_inconclusive"] == true || dc["matched_category"] != "registrar_expired" {
			t.Fatalf("expected corroborated registrar_expired, got %#v", dc)
		}
		recs := asymSingleRecord(host, "90.154.72.166", "200", "Срок регистрации домена истёк", []any{"ns1.expired.reg.ru"}, nil, []any{host}, "")
		obs := asymCollectSingle(t, reg, host, "published_parking", true, recs, dc)
		row := asymObserveSingle(t, reg, obs, nil, "published_parking", true, "2026-12-01", "201", "PARKED", false, false)
		if row["quarantine_status"] != "ready_for_parked_exclusion" || row["consecutive_parking_cycles"] != json.Number("1") {
			t.Fatalf("expected 1-cycle ready_for_parked_exclusion with direct corroboration, got %#v", row)
		}
		retire, _, mutated := fastParkingRetireHost(t, reg, host, "2026-12-01", "201", row, cats)
		if len(vpnAdmissionList(retire["proposals"])) != 1 || mutated == nil {
			t.Fatalf("expected 1-cycle retirement proposal with single RU ASN + direct corroboration, got %#v", retire)
		}
		// Active child service protection must still block 1-cycle removal.
		blockedRow := asymObserveSingle(t, reg, obs, nil, "published_parking", true, "2026-12-01", "202", "PARKED", false, true)
		if blockedRow["quarantine_status"] == "ready_for_parked_exclusion" {
			t.Fatalf("active child must still block 1-cycle removal: %#v", blockedRow)
		}
	})

	t.Run("corroborated_service_closed_allows_1_cycle_removal", func(t *testing.T) {
		dc := runDirectParkingCorroboration(context.Background(), host, "service_closed", reg, resolveExpiredDNS, fetchPath("/closed"), nowFn)
		if dc["corroborated"] != true || dc["matched_category"] != "service_closed" {
			t.Fatalf("expected corroborated service_closed, got %#v", dc)
		}
		recs := asymSingleRecord(host, "90.154.72.166", "410", "сервис завершил свою работу", []any{"ns1.expired.reg.ru"}, nil, []any{host}, "")
		obs := asymCollectSingle(t, reg, host, "published_parking", true, recs, dc)
		row := asymObserveSingle(t, reg, obs, nil, "published_parking", true, "2026-12-01", "203", "UNKNOWN", false, false)
		if row["quarantine_status"] != "ready_for_parked_exclusion" {
			t.Fatalf("expected 1-cycle closure ready with direct corroboration, got %#v", row)
		}
		retire, _, mutated := fastParkingRetireHost(t, reg, host, "2026-12-01", "203", row, cats)
		if len(vpnAdmissionList(retire["proposals"])) != 1 || mutated == nil {
			t.Fatalf("expected 1-cycle closure retirement proposal, got %#v", retire)
		}
	})

	t.Run("corroborated_nxdomain", func(t *testing.T) {
		resolveNX := func(_ context.Context, _ string, _ bool) parkingAuditDNSResult {
			return parkingAuditDNSResult{
				IPs: []string{},
				Evidence: []parkingAuditDNSRow{
					{"type": "A", "exit": 0, "output": ";; status: NXDOMAIN\n"},
					{"type": "NS", "exit": 0, "output": ";; status: NXDOMAIN\n"},
				},
			}
		}
		dc := runDirectParkingCorroboration(context.Background(), host, "nxdomain", reg, resolveNX, fetchPath("/live"), nowFn)
		if dc["corroborated"] != true || dc["matched_category"] != "nxdomain" {
			t.Fatalf("expected corroborated nxdomain, got %#v", dc)
		}
	})

	t.Run("direct_403_451_timeout_waf_live_block_removal", func(t *testing.T) {
		cases := []struct {
			name  string
			fetch parkingAuditFetchFunc
		}{
			{"waf_403", fetchPath("/waf403")},
			{"http_451", fetchPath("/blocked451")},
			{"live_200", fetchPath("/live")},
			{"timeout", func(_ context.Context, raw, _, ip string) (parkingAuditDNSRow, []byte, error) {
				return parkingAuditDNSRow{"url": raw, "ip": ip, "http": 0, "curl_exit": 28, "headers": parkingAuditDNSRow{}}, nil, nil
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dc := runDirectParkingCorroboration(context.Background(), host, "registrar_expired", reg, resolveExpiredDNS, tc.fetch, nowFn)
				if dc["corroborated"] == true {
					t.Fatalf("%s must NEVER corroborate parking removal: %#v", tc.name, dc)
				}
				recs := asymSingleRecord(host, "90.154.72.166", "200", "Срок регистрации домена истёк", []any{"ns1.expired.reg.ru"}, nil, []any{host}, "")
				obs := asymCollectSingle(t, reg, host, "published_parking", true, recs, dc)
				row := asymObserveSingle(t, reg, obs, nil, "published_parking", true, "2026-12-01", "210", "PARKED", false, false)
				if len(vpnAdmissionList(row["parking_receipts"])) != 0 || row["quarantine_status"] == "ready_for_parked_exclusion" {
					t.Fatalf("%s must block parking receipt and removal: %#v", tc.name, row)
				}
			})
		}
	})

	t.Run("single_ru_asn_waf_and_https_invalid_block_failure_streak", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			recs []vpnCollectRecord
		}{
			{"geo_or_waf_403", asymSingleRecord(host, "90.154.72.166", "403", "Checking your browser", []any{"ns1.example.net"}, map[string]any{"cf-mitigated": "challenge"}, []any{host}, "")},
			{"https_invalid", asymSingleRecord(host, "90.154.72.166", "0", "", nil, nil, nil, "tls_cert_invalid")},
			{"timeout_unknown", asymSingleRecord(host, "90.154.72.166", "0", "", nil, nil, nil, "http_timeout")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				obs := asymCollectSingle(t, reg, host, "published_parking", true, tc.recs, nil)
				cls := vpnClassify(reg.annotate(vpnClassificationInput{Evidence: vpnAdmissionMap(tc.recs[0].Record["evidence"])}))
				if _, needed := vpnNeedsDirectCorroboration(vpnAdmissionMap(tc.recs[0].Record["evidence"]), cls, reg); needed {
					t.Fatalf("%s must not trigger direct parking corroboration", tc.name)
				}
				row := asymObserveSingle(t, reg, obs, nil, "published_parking", true, "2026-12-01", "220", fmt.Sprint(obs["verdict"]), false, false)
				if row["consecutive_failure_cycles"] != json.Number("0") || row["quarantine_status"] == "ready_for_parked_exclusion" || len(vpnAdmissionList(row["parking_receipts"])) != 0 {
					t.Fatalf("%s must not advance failure streak or allow removal: %#v", tc.name, row)
				}
			})
		}
	})
}
