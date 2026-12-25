package journal

import (
	"encoding/json"
	"strings"
	"testing"
)

func admissionFixture() (map[string]any, map[string]bool) {
	cycle := func(day, run string) map[string]any {
		asns := map[string]any{}
		for id, ip := range map[string]string{"1": "1.1.1.1", "2": "8.8.4.4"} {
			asns[id] = map[string]any{"verdict": "ALIVE_RU", "dns": true, "tls": true, "ip": "8.8.8.8", "exit_ip": ip, "sha256": strings.Repeat("d", 64)}
		}
		return map[string]any{"cycle_key": day, "checked_at": day + "T12:00:00Z", "run_id": run, "source_sha": strings.Repeat("a", 40), "verdict": "ALIVE_RU", "asns": asns, "reasons": []any{"trusted_external_ru_feed"}}
	}
	row := map[string]any{"domain": "api.example.net", "source": "external_candidate", "cycle_key": "2026-12-17", "last_run_id": "2", "last_asns": []any{"1", "2"}, "last_status": "ALIVE_RU", "quarantine_status": "ready_for_promotion", "consecutive_success_cycles": json.Number("2"), "success_receipts": []any{cycle("2026-12-16", "1"), cycle("2026-12-17", "2")}}
	return row, map[string]bool{"1.1.1.1": true, "8.8.4.4": true, "8.8.8.8": true}
}
func TestJournalAdmissionEvidence(t *testing.T) {
	for _, fault := range []string{"none", "early", "duplicate-asn", "same-exit", "nonpublic", "tls", "sha", "source", "run", "date", "20h", "stale", "last-asn", "reason", "published", "malformed-reason"} {
		t.Run(fault, func(t *testing.T) {
			row, public := admissionFixture()
			cs := vpnAdmissionList(row["success_receipts"])
			first, last := JournalObject(cs[0]), JournalObject(cs[1])
			asns := JournalObject(last["asns"])
			a := JournalObject(asns["2"])
			switch fault {
			case "early":
				last["early_rehearsal"] = true
			case "duplicate-asn":
				asns["01"] = asns["2"]
			case "same-exit":
				a["exit_ip"] = "1.1.1.1"
			case "nonpublic":
				a["ip"] = "10.0.0.1"
			case "tls":
				a["tls"] = false
			case "sha":
				a["sha256"] = "short"
			case "source":
				last["source_sha"] = "short"
			case "run":
				last["run_id"] = first["run_id"]
				row["last_run_id"] = first["run_id"]
			case "date":
				last["checked_at"] = "2026-12-18T12:00:00Z"
			case "20h":
				last["checked_at"] = "2026-12-17T01:00:00Z"
			case "stale":
				row["cycle_key"] = "2026-12-18"
			case "last-asn":
				row["last_asns"] = []any{"1", "3"}
			case "reason":
				last["reasons"] = []any{"direct_traffic_candidate"}
			case "published":
				row["published_rule"] = true
			case "malformed-reason":
				last["reasons"] = []any{"trusted_external_ru_feed", map[string]any{}}
			}
			reason := JournalPromotionEligibility(row, public, []any{}, []any{})
			plan := journalPlanEvidence(row, "2026-12-17", true, public, []any{}, []any{})
			if (reason == "") != (fault == "none") || (plan["hold"] == "") != (fault == "none") {
				t.Fatalf("eligibility=%s plan=%v", reason, plan)
			}
		})
	}
}
func TestJournalAdmissionPolicyAndRegistration(t *testing.T) {
	row, public := admissionFixture()
	c := JournalObject(vpnAdmissionList(row["success_receipts"])[0])
	c["reasons"] = []any{"corporate_san_or_seed", "ru_asn_ip", "direct_traffic_candidate", "trusted_external_ru_feed"}
	c["research"] = map[string]any{"seeds": []any{"seed.example.net"}, "signals": []any{"CT_SAN"}}
	c["core_snapshot"] = map[string]any{"repository": "SpeedeMiner/Geoip-ru-server", "assets": map[string]any{"geoip_RU_company_asn_core_bgp_prefixes.txt": map[string]any{"sha256": strings.Repeat("e", 64)}}}
	for _, raw := range JournalObject(c["asns"]) {
		JournalObject(raw)["ru_core"] = true
	}
	reasons := JournalReasonSet("api.example.net", c, "corporate_audit", map[string]bool{"seed.example.net": true}, map[string]bool{"api.example.net": true})
	if len(reasons) != 3 || !reasons["ru_asn_ip"] || !reasons["corporate_san_or_seed"] || !reasons["direct_traffic_candidate"] {
		t.Fatal(reasons)
	}
	JournalObject(JournalObject(c["asns"])["2"])["ru_core"] = false
	if len(JournalReasonSet("api.example.net", c, "corporate_audit", nil, nil)) != 0 {
		t.Fatal("unproven reasons")
	}
	row["registration_checked_cycle"] = "2026-12-17"
	answer := func(ns, ip string) map[string]any {
		return map[string]any{"ns": ns, "ip": ip, "aa": true, "parent_soa": true, "rcode": "NXDOMAIN"}
	}
	a, b := answer("a.example", "1.1.1.1"), answer("b.example", "8.8.4.4")
	rdap := map[string]any{"status": "absent", "http": json.Number("404"), "url": "https://registry.example/domain/api.example.net"}
	reg := map[string]any{"status": "unregistered", "registrable_domain": "api.example.net", "dns": map[string]any{"status": "absent", "answers": []any{a, b}}, "rdap": rdap}
	row["registration"] = reg
	check := func() bool { return journalRegistrationProof("api.example.net", row, "2026-12-17", true, public) }
	if !check() {
		t.Fatal("valid registration rejected")
	}
	b["ns"] = a["ns"]
	if check() {
		t.Fatal("duplicate NS accepted")
	}
	b["ns"] = "b.example"
	b["ip"] = "10.0.0.1"
	if check() {
		t.Fatal("private address accepted")
	}
	b["ip"] = "8.8.4.4"
	rdap["url"] = "http://registry.example"
	if check() {
		t.Fatal("insecure RDAP accepted")
	}
	rdap["status"] = "no_bootstrap"
	reg["whois"] = map[string]any{"status": "absent", "server": "whois.example"}
	if !check() {
		t.Fatal("WHOIS fallback rejected")
	}
	row["quarantine_status"] = "ready_for_unregistered_exclusion"
	row["last_status"] = "UNREGISTERED"
	row["registration_pending"] = true
	row["registration_retry"] = map[string]any{}
	updated := JournalLegacyRow(row, public, nil, nil)
	if updated["quarantine_status"] != "evicted" || updated["candidate_registration_pending"] != false || updated["registration_retry"] != nil || updated["registration_pending"] != nil || row["registration_pending"] != true {
		t.Fatal(updated)
	}
}

func TestJournalCycleReasonsAddsVerifiedCoreReason(t *testing.T) {
	row, public := admissionFixture()
	cycles := vpnAdmissionList(row["success_receipts"])
	for _, raw := range cycles {
		c := JournalObject(raw)
		c["reasons"] = []any{}
		c["core_snapshot"] = map[string]any{"repository": "SpeedeMiner/Geoip-ru-server", "assets": map[string]any{
			"geoip_RU_company_asn_core_bgp_prefixes.txt": map[string]any{"sha256": strings.Repeat("e", 64)},
		}}
		for _, proof := range JournalObject(c["asns"]) {
			JournalObject(proof)["ru_core"] = true
		}
		c["reasons"] = JournalCycleReasons(c)
	}
	if reason := JournalPromotionEligibility(row, public, []any{}, []any{}); reason != "" {
		t.Fatalf("verified core cycles were not eligible: %s", reason)
	}
	first := JournalObject(cycles[0])
	JournalObject(first["core_snapshot"])["assets"] = map[string]any{}
	first["reasons"] = []any{}
	if got := JournalCycleReasons(first); len(got) != 0 {
		t.Fatalf("accepted a missing core asset hash: %#v", got)
	}
}
