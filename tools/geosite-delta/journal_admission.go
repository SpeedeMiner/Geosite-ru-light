package main

import (
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The compatibility boundary supplies public addresses classified by the existing
// Python ipaddress policy, which varies between interpreter versions. These are
// derived from the evidence by the trusted caller, never read from State as claims.
// All remaining receipt predicates are shared by State and promotion planning.
var journalDecimal = regexp.MustCompile(`^[0-9]+$`)
var journalDirectReasons = vpnAdmissionSet([]string{"corporate_san_or_seed", "trusted_external_ru_feed", "direct_traffic_candidate", "ru_asn_ip"})
var journalSuccess = vpnAdmissionSet([]string{"ALIVE_RU", "INFRA_EXPECTED"})
var journalFailure = vpnAdmissionSet([]string{"UNKNOWN", "DEAD"})

func journalAdmissionSet(v any) map[string]bool {
	out := map[string]bool{}
	for _, x := range vpnAdmissionList(v) {
		if s, ok := x.(string); ok {
			out[s] = true
		}
	}
	return out
}
func journalAdmissionStringList(v any) bool {
	if v == nil {
		return true
	}
	a, ok := v.([]any)
	if !ok {
		return false
	}
	for _, x := range a {
		if _, ok := x.(string); !ok {
			return false
		}
	}
	return true
}
func journalAdmissionInt(v any) int {
	n, ok := v.(json.Number)
	if !ok {
		return -1
	}
	i, e := strconv.Atoi(string(n))
	if e != nil {
		return -1
	}
	return i
}
func journalAdmissionPublished(row map[string]any) bool {
	return row["source"] == "unknown_rotation" || row["published_rule"] == true
}
func journalVerifiedCycle(c map[string]any, allowed, public map[string]bool, positive bool) bool {
	verdict := journalString(c["verdict"])
	if c == nil || c["early_rehearsal"] == true || !allowed[verdict] || !journalDecimal.MatchString(vpnAdmissionText(c["run_id"])) || !officialOID.MatchString(journalString(c["source_sha"])) {
		return false
	}
	asns := journalObject(c["asns"])
	if len(asns) < 2 {
		return false
	}
	ids, exits := map[string]bool{}, map[string]bool{}
	for id, raw := range asns {
		normalized := strings.TrimLeft(id, "0")
		a := journalObject(raw)
		exit := journalString(a["exit_ip"])
		if !journalDecimal.MatchString(id) || normalized == "" || ids[normalized] || a == nil || journalString(a["verdict"]) != verdict || !public[exit] || !liveSHA.MatchString(journalString(a["sha256"])) || (positive && (a["dns"] != true || a["tls"] != true || !public[journalString(a["ip"])])) {
			return false
		}
		ids[normalized] = true
		exits[exit] = true
	}
	return len(exits) >= 2
}
func journalAdmissionStreak(row map[string]any, key string, count, interval int, allowed, public map[string]bool, positive, daily bool) bool {
	cycles := vpnAdmissionList(row[key])
	if count < 1 || len(cycles) != count || interval < 1 || interval > 63 {
		return false
	}
	field, rowField := "week_key", "last_week_key"
	if daily {
		field, rowField = "cycle_key", "cycle_key"
	}
	var prevDay, prevTime, firstTime time.Time
	runs := map[string]bool{}
	for _, raw := range cycles {
		c := journalObject(raw)
		if !journalVerifiedCycle(c, allowed, public, positive) {
			return false
		}
		day, err := time.Parse("2006-01-02", journalString(c[field]))
		if err != nil || day.Year() < 1 || (!daily && day.Weekday() != time.Monday) || (!prevDay.IsZero() && !prevDay.AddDate(0, 0, interval).Equal(day)) {
			return false
		}
		prevDay = day
		if daily {
			at, err := time.Parse(time.RFC3339Nano, journalString(c["checked_at"]))
			if err != nil || at.UTC().Format("2006-01-02") != journalString(c[field]) || (!prevTime.IsZero() && at.Sub(prevTime) < 20*time.Hour) {
				return false
			}
			if firstTime.IsZero() {
				firstTime = at
			}
			prevTime = at
		}
		run := vpnAdmissionText(c["run_id"])
		if runs[run] {
			return false
		}
		runs[run] = true
	}
	if daily && interval == 9 && prevTime.Sub(firstTime) < 27*24*time.Hour {
		return false
	}
	last := journalObject(cycles[len(cycles)-1])
	asns := journalObject(last["asns"])
	lastASNs := map[string]bool{}
	for _, a := range vpnAdmissionList(row["last_asns"]) {
		lastASNs[vpnAdmissionText(a)] = true
	}
	return journalString(last[field]) == journalString(row[rowField]) && vpnAdmissionText(last["run_id"]) == vpnAdmissionText(row["last_run_id"]) && journalSeenKeys(lastASNs, asns)
}
func journalReasonSet(host string, c map[string]any, source string, seeds, traffic map[string]bool) map[string]bool {
	out := map[string]bool{}
	if !journalAdmissionStringList(c["reasons"]) || (vpnAdmissionTruthy(c["research"]) && journalObject(c["research"]) == nil) {
		return out
	}
	reasons := journalAdmissionSet(c["reasons"])
	core := journalObject(c["core_snapshot"])
	asns := journalObject(c["asns"])
	if reasons["ru_asn_ip"] && core["repository"] == "SpeedeMiner/Geoip-ru-server" && len(asns) > 0 {
		all := true
		for _, a := range asns {
			if journalObject(a)["ru_core"] != true {
				all = false
			}
		}
		assets := journalObject(core["assets"])
		if raw, ok := core["assets"]; all && ok && journalObject(raw) == nil {
			return map[string]bool{}
		}
		asset := journalObject(assets["geoip_RU_company_asn_core_bgp_prefixes.txt"])
		if raw, ok := assets["geoip_RU_company_asn_core_bgp_prefixes.txt"]; all && ok && journalObject(raw) == nil {
			return map[string]bool{}
		}
		if all && liveSHA.MatchString(journalString(asset["sha256"])) {
			out["ru_asn_ip"] = true
		}
	}
	research := journalObject(c["research"])
	if !journalAdmissionStringList(research["signals"]) || !journalAdmissionStringList(research["seeds"]) {
		return map[string]bool{}
	}
	signals := journalAdmissionSet(research["signals"])
	if reasons["corporate_san_or_seed"] && source == "corporate_audit" && (signals["TLS_SAN"] || signals["CT_SAN"]) {
		for seed := range journalAdmissionSet(research["seeds"]) {
			if seeds[seed] {
				out["corporate_san_or_seed"] = true
			}
		}
	}
	if reasons["trusted_external_ru_feed"] && source == "external_candidate" {
		out["trusted_external_ru_feed"] = true
	}
	if reasons["direct_traffic_candidate"] && traffic[host] {
		out["direct_traffic_candidate"] = true
	}
	return out
}
func journalReasonIntersection(a, b map[string]bool) []string {
	out := []string{}
	for r := range a {
		if b[r] && journalDirectReasons[r] {
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return out
}
func journalSuccessReasons(row map[string]any, seeds, traffic any) []string {
	cycles := vpnAdmissionList(row["success_receipts"])
	if len(cycles) != 2 {
		return []string{}
	}
	host, source := journalString(row["domain"]), journalString(row["source"])
	allowed := make([]map[string]bool, 2)
	for i, raw := range cycles {
		c := journalObject(raw)
		knownSeeds, knownTraffic := journalAdmissionSet(seeds), journalAdmissionSet(traffic)
		if seeds == nil {
			knownSeeds = journalAdmissionSet(journalObject(c["research"])["seeds"])
		}
		if traffic == nil {
			knownTraffic = map[string]bool{host: true}
		}
		allowed[i] = journalReasonSet(host, c, source, knownSeeds, knownTraffic)
	}
	return journalReasonIntersection(allowed[0], allowed[1])
}
func journalPromotionEligibility(row map[string]any, public map[string]bool, seeds, traffic any) string {
	const missing = "missing_verified_success_receipts"
	const noReason = "verified_no_direct_reason"
	cycles := vpnAdmissionList(row["success_receipts"])
	if journalAdmissionPublished(row) || journalAdmissionInt(row["consecutive_success_cycles"]) < 2 || journalString(row["cycle_key"]) == "" || len(cycles) != 2 {
		return missing
	}
	if journalObject(cycles[0]) == nil || journalObject(cycles[1]) == nil || journalString(row["domain"]) == "" || journalString(row["source"]) == "" {
		return missing
	}
	if !journalAdmissionStringList(journalObject(cycles[0])["reasons"]) || !journalAdmissionStringList(journalObject(cycles[1])["reasons"]) {
		return missing
	}
	if len(journalReasonIntersection(journalAdmissionSet(journalObject(cycles[0])["reasons"]), journalAdmissionSet(journalObject(cycles[1])["reasons"]))) == 0 {
		return noReason
	}
	if !journalAdmissionStreak(row, "success_receipts", 2, 1, journalSuccess, public, true, true) {
		return missing
	}
	if len(journalSuccessReasons(row, seeds, traffic)) == 0 {
		return noReason
	}
	return ""
}
func journalRegistrationProof(host string, row map[string]any, week string, daily bool, public map[string]bool) bool {
	field := "registration_checked_week"
	if daily {
		field = "registration_checked_cycle"
	}
	reg := journalObject(row["registration"])
	dns := journalObject(reg["dns"])
	if host == "" || week == "" || vpnAdmissionTruthy(row["registration_pending"]) || journalString(row[field]) != week || reg["status"] != "unregistered" || reg["registrable_domain"] != host || dns["status"] != "absent" {
		return false
	}
	ips, names := map[string]bool{}, map[string]bool{}
	for _, raw := range vpnAdmissionList(dns["answers"]) {
		a := journalObject(raw)
		ip, ns := journalString(a["ip"]), journalString(a["ns"])
		if a["aa"] == true && a["parent_soa"] == true && a["rcode"] == "NXDOMAIN" && public[ip] && ns != "" {
			ips[ip] = true
			names[ns] = true
		}
	}
	if len(ips) < 2 || len(names) < 2 {
		return false
	}
	rdap, whois := journalObject(reg["rdap"]), journalObject(reg["whois"])
	return (rdap["status"] == "absent" && journalAdmissionInt(rdap["http"]) == 404 && strings.HasPrefix(journalString(rdap["url"]), "https://")) || (rdap["status"] == "no_bootstrap" && whois["status"] == "absent" && vpnAdmissionTruthy(whois["server"]))
}
func journalLegacyRow(row map[string]any, public map[string]bool, seeds, traffic any) map[string]any {
	out := maps.Clone(row)
	status := journalString(row["quarantine_status"])
	if status == "promoted" || status == "excluded" || status == "evicted" {
		return out
	}
	if status == "ready_for_promotion" && journalString(row["cycle_key"]) != "" {
		if reason := journalPromotionEligibility(row, public, seeds, traffic); reason != "" {
			out["quarantine_status"] = "active"
			out["eligibility_reason"] = reason
		}
	}
	if !journalAdmissionPublished(row) {
		if row["registration_pending"] == true {
			delete(out, "registration_pending")
			out["candidate_registration_pending"] = true
		}
		if status == "ready_for_unregistered_exclusion" {
			if row["last_status"] == "UNREGISTERED" && journalObject(row["registration"])["status"] == "unregistered" {
				out["quarantine_status"] = "evicted"
				out["eligibility_reason"] = "unregistered_candidate"
				out["candidate_registration_pending"] = false
			} else {
				out["quarantine_status"] = "quarantined"
				out["candidate_registration_pending"] = journalAdmissionInt(row["consecutive_failure_cycles"]) >= 3
			}
			delete(out, "registration_retry")
		}
	}
	return out
}

// The planner checks exact current evidence here; the caller retains the
// independent routing, registrable-root, golden, cap and transaction guards.
func journalPlanEvidence(row map[string]any, week string, daily bool, public map[string]bool, seeds, traffic any) map[string]any {
	hold := func(reason string) map[string]any { return map[string]any{"hold": reason} }
	field := "last_week_key"
	if daily {
		field = "cycle_key"
	}
	if journalString(row[field]) != week {
		return hold("stale_cycle")
	}
	switch journalString(row["quarantine_status"]) {
	case "ready_for_promotion":
		switch journalString(row["last_status"]) {
		case "PARKED", "HTTP_ONLY", "HTTPS_INVALID", "GEO_OR_WAF_BLOCKED", "HTTPS_DOWNGRADE", "VPN_EXIT_DEGRADED":
			return hold("prohibited_or_degraded_evidence")
		}
		interval := 7
		if daily {
			interval = 1
		}
		if journalAdmissionInt(row["consecutive_success_cycles"]) < 2 || !journalSuccess[journalString(row["last_status"])] || journalAdmissionPublished(row) || !journalAdmissionStreak(row, "success_receipts", 2, interval, journalSuccess, public, true, daily) {
			return hold("missing_two_verified_success_receipts")
		}
		// Unlike the State test-fixture fallback, planning requires the explicit
		// current policy inventories, even when they are empty.
		if seeds == nil || traffic == nil {
			return hold("no_consistent_DIRECT_reason")
		}
		reasons := journalSuccessReasons(row, seeds, traffic)
		if len(reasons) == 0 {
			return hold("no_consistent_DIRECT_reason")
		}
		return map[string]any{"hold": "", "reasons": reasons}
	case "ready_for_unregistered_exclusion":
		count, interval := 3, 63
		if daily {
			count, interval = 4, 9
		}
		if !journalAdmissionPublished(row) || journalAdmissionInt(row["consecutive_failure_cycles"]) < 3 || row["last_status"] != "UNREGISTERED" || !journalAdmissionStreak(row, "failure_receipts", count, interval, journalFailure, public, false, daily) || !journalRegistrationProof(journalString(row["domain"]), row, week, daily, public) {
			return hold("missing_three_cycles_or_registry_proof")
		}
		return map[string]any{"hold": ""}
	}
	return hold("missing_two_verified_success_receipts")
}
func journalAdmissionRequest(mode string, q map[string]any) any {
	row, c := journalObject(q["row"]), journalObject(q["cycle"])
	public := journalAdmissionSet(q["public_ips"])
	daily := q["daily"] == true
	switch mode {
	case "evidence-plan":
		return journalPlanEvidence(row, journalString(q["week"]), daily, public, q["seeds"], q["traffic"])
	case "evidence-cycle":
		return journalVerifiedCycle(c, journalAdmissionSet(q["allowed"]), public, q["positive"] == true)
	case "evidence-streak":
		return journalAdmissionStreak(row, journalString(q["key"]), journalAdmissionInt(q["count"]), journalAdmissionInt(q["interval"]), journalAdmissionSet(q["allowed"]), public, q["positive"] == true, daily)
	case "evidence-reasons":
		return slices.Sorted(maps.Keys(journalReasonSet(journalString(q["host"]), c, journalString(q["source"]), journalAdmissionSet(q["seeds"]), journalAdmissionSet(q["traffic"]))))
	case "evidence-eligibility":
		return journalPromotionEligibility(row, public, q["seeds"], q["traffic"])
	case "evidence-legacy":
		return journalLegacyRow(row, public, q["seeds"], q["traffic"])
	}
	return nil
}
