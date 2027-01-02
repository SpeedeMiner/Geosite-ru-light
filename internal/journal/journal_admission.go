package journal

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
var JournalSuccess = vpnAdmissionSet([]string{"ALIVE_RU", "INFRA_EXPECTED"})
var journalFailure = vpnAdmissionSet([]string{"UNKNOWN", "DEAD"})

func JournalAdmissionSet(v any) map[string]bool {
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
func JournalAdmissionInt(v any) int {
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
func JournalAdmissionPublished(row map[string]any) bool {
	return row["source"] == "unknown_rotation" || row["published_rule"] == true
}
func journalSingleRUQuorumAllowed(c map[string]any, verdict string) bool {
	if c == nil || JournalString(c["quorum_mode"]) != "single_ru_asn" {
		return false
	}
	switch verdict {
	case "ALIVE_RU", "INFRA_EXPECTED":
		return true
	case "PARKED":
		dc := JournalObject(c["direct_corroboration"])
		cat := JournalString(dc["matched_category"])
		return dc != nil && dc["corroborated"] == true && dc["blocked_or_inconclusive"] != true && (cat == "parked" || cat == "registrar_expired")
	case "UNKNOWN":
		dc := JournalObject(c["direct_corroboration"])
		cat := JournalString(dc["matched_category"])
		return dc != nil && dc["corroborated"] == true && dc["blocked_or_inconclusive"] != true && (cat == "service_closed" || cat == "nxdomain")
	default:
		return false
	}
}

func JournalVerifiedCycle(c map[string]any, allowed, public map[string]bool, positive bool) bool {
	verdict := JournalString(c["verdict"])
	if c == nil || c["early_rehearsal"] == true || !allowed[verdict] || !journalDecimal.MatchString(vpnAdmissionText(c["run_id"])) || !officialOID.MatchString(JournalString(c["source_sha"])) {
		return false
	}
	asns := JournalObject(c["asns"])
	minExits := 2
	if journalSingleRUQuorumAllowed(c, verdict) {
		minExits = 1
	}
	if len(asns) < minExits {
		return false
	}
	ids, exits := map[string]bool{}, map[string]bool{}
	for id, raw := range asns {
		normalized := strings.TrimLeft(id, "0")
		a := JournalObject(raw)
		exit := JournalString(a["exit_ip"])
		if !journalDecimal.MatchString(id) || normalized == "" || ids[normalized] || a == nil || JournalString(a["verdict"]) != verdict || !public[exit] || !liveSHA.MatchString(JournalString(a["sha256"])) || (positive && (a["dns"] != true || a["tls"] != true || !public[JournalString(a["ip"])])) {
			return false
		}
		ids[normalized] = true
		exits[exit] = true
	}
	return len(exits) >= minExits
}
func JournalAdmissionStreak(row map[string]any, key string, count, interval int, allowed, public map[string]bool, positive, daily bool) bool {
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
		c := JournalObject(raw)
		if !JournalVerifiedCycle(c, allowed, public, positive) {
			return false
		}
		day, err := time.Parse("2006-01-02", JournalString(c[field]))
		if err != nil || day.Year() < 1 || (!daily && day.Weekday() != time.Monday) || (!prevDay.IsZero() && !prevDay.AddDate(0, 0, interval).Equal(day)) {
			return false
		}
		prevDay = day
		if daily {
			at, err := time.Parse(time.RFC3339Nano, JournalString(c["checked_at"]))
			if err != nil || at.UTC().Format("2006-01-02") != JournalString(c[field]) || (!prevTime.IsZero() && at.Sub(prevTime) < 20*time.Hour) {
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
	last := JournalObject(cycles[len(cycles)-1])
	asns := JournalObject(last["asns"])
	lastASNs := map[string]bool{}
	for _, a := range vpnAdmissionList(row["last_asns"]) {
		lastASNs[vpnAdmissionText(a)] = true
	}
	return JournalString(last[field]) == JournalString(row[rowField]) && vpnAdmissionText(last["run_id"]) == vpnAdmissionText(row["last_run_id"]) && journalSeenKeys(lastASNs, asns)
}
func JournalReasonSet(host string, c map[string]any, source string, seeds, traffic map[string]bool) map[string]bool {
	out := map[string]bool{}
	if !journalAdmissionStringList(c["reasons"]) || (vpnAdmissionTruthy(c["research"]) && JournalObject(c["research"]) == nil) {
		return out
	}
	reasons := JournalAdmissionSet(c["reasons"])
	core := JournalObject(c["core_snapshot"])
	asns := JournalObject(c["asns"])
	if reasons["ru_asn_ip"] && core["repository"] == "SpeedeMiner/Geoip-ru-server" && len(asns) > 0 {
		all := true
		for _, a := range asns {
			if JournalObject(a)["ru_core"] != true {
				all = false
			}
		}
		assets := JournalObject(core["assets"])
		if raw, ok := core["assets"]; all && ok && JournalObject(raw) == nil {
			return map[string]bool{}
		}
		asset := JournalObject(assets["geoip_RU_company_asn_core_bgp_prefixes.txt"])
		if raw, ok := assets["geoip_RU_company_asn_core_bgp_prefixes.txt"]; all && ok && JournalObject(raw) == nil {
			return map[string]bool{}
		}
		if all && liveSHA.MatchString(JournalString(asset["sha256"])) {
			out["ru_asn_ip"] = true
		}
	}
	research := JournalObject(c["research"])
	if !journalAdmissionStringList(research["signals"]) || !journalAdmissionStringList(research["seeds"]) {
		return map[string]bool{}
	}
	signals := JournalAdmissionSet(research["signals"])
	if reasons["corporate_san_or_seed"] && source == "corporate_audit" && (signals["TLS_SAN"] || signals["CT_SAN"]) {
		for seed := range JournalAdmissionSet(research["seeds"]) {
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

// JournalCycleReasons adds the RU core reason when every confirming ASN is in
// the verified RU core snapshot. The receipt remains ordinary reason metadata;
// JournalReasonSet still checks the full proof before granting it.
func JournalCycleReasons(c map[string]any) []any {
	items := vpnAdmissionList(c["reasons"])
	core := JournalObject(c["core_snapshot"])
	assets := JournalObject(core["assets"])
	asset := JournalObject(assets["geoip_RU_company_asn_core_bgp_prefixes.txt"])
	asns := JournalObject(c["asns"])
	allCore := len(asns) > 0
	for _, raw := range asns {
		if JournalObject(raw)["ru_core"] != true {
			allCore = false
		}
	}
	if allCore && core["repository"] == "SpeedeMiner/Geoip-ru-server" && liveSHA.MatchString(JournalString(asset["sha256"])) {
		items = append(items, "ru_asn_ip")
	}
	set := JournalAdmissionSet(items)
	out := make([]any, 0, len(set))
	for reason := range set {
		out = append(out, reason)
	}
	slices.SortFunc(out, func(a, b any) int { return strings.Compare(JournalString(a), JournalString(b)) })
	return out
}
func JournalReasonIntersection(a, b map[string]bool) []string {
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
	host, source := JournalString(row["domain"]), JournalString(row["source"])
	allowed := make([]map[string]bool, 2)
	for i, raw := range cycles {
		c := JournalObject(raw)
		knownSeeds, knownTraffic := JournalAdmissionSet(seeds), JournalAdmissionSet(traffic)
		if seeds == nil {
			knownSeeds = JournalAdmissionSet(JournalObject(c["research"])["seeds"])
		}
		if traffic == nil {
			knownTraffic = map[string]bool{host: true}
		}
		allowed[i] = JournalReasonSet(host, c, source, knownSeeds, knownTraffic)
	}
	return JournalReasonIntersection(allowed[0], allowed[1])
}
func JournalPromotionEligibility(row map[string]any, public map[string]bool, seeds, traffic any) string {
	const missing = "missing_verified_success_receipts"
	const noReason = "verified_no_direct_reason"
	cycles := vpnAdmissionList(row["success_receipts"])
	if JournalAdmissionPublished(row) || JournalAdmissionInt(row["consecutive_success_cycles"]) < 2 || JournalString(row["cycle_key"]) == "" || len(cycles) != 2 {
		return missing
	}
	if JournalObject(cycles[0]) == nil || JournalObject(cycles[1]) == nil || JournalString(row["domain"]) == "" || JournalString(row["source"]) == "" {
		return missing
	}
	if !journalAdmissionStringList(JournalObject(cycles[0])["reasons"]) || !journalAdmissionStringList(JournalObject(cycles[1])["reasons"]) {
		return missing
	}
	if len(JournalReasonIntersection(JournalAdmissionSet(JournalObject(cycles[0])["reasons"]), JournalAdmissionSet(JournalObject(cycles[1])["reasons"]))) == 0 {
		return noReason
	}
	if !JournalAdmissionStreak(row, "success_receipts", 2, 1, JournalSuccess, public, true, true) {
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
	reg := JournalObject(row["registration"])
	dns := JournalObject(reg["dns"])
	if host == "" || week == "" || vpnAdmissionTruthy(row["registration_pending"]) || JournalString(row[field]) != week || reg["status"] != "unregistered" || reg["registrable_domain"] != host || dns["status"] != "absent" {
		return false
	}
	ips, names := map[string]bool{}, map[string]bool{}
	for _, raw := range vpnAdmissionList(dns["answers"]) {
		a := JournalObject(raw)
		ip, ns := JournalString(a["ip"]), JournalString(a["ns"])
		if a["aa"] == true && a["parent_soa"] == true && a["rcode"] == "NXDOMAIN" && public[ip] && ns != "" {
			ips[ip] = true
			names[ns] = true
		}
	}
	if len(ips) < 2 || len(names) < 2 {
		return false
	}
	rdap, whois := JournalObject(reg["rdap"]), JournalObject(reg["whois"])
	return (rdap["status"] == "absent" && JournalAdmissionInt(rdap["http"]) == 404 && strings.HasPrefix(JournalString(rdap["url"]), "https://")) || (rdap["status"] == "no_bootstrap" && whois["status"] == "absent" && vpnAdmissionTruthy(whois["server"]))
}
func JournalLegacyRow(row map[string]any, public map[string]bool, seeds, traffic any) map[string]any {
	out := maps.Clone(row)
	status := JournalString(row["quarantine_status"])
	if status == "promoted" || status == "excluded" || status == "evicted" {
		return out
	}
	if status == "ready_for_promotion" && JournalString(row["cycle_key"]) != "" {
		if reason := JournalPromotionEligibility(row, public, seeds, traffic); reason != "" {
			out["quarantine_status"] = "active"
			out["eligibility_reason"] = reason
		}
	}
	if !JournalAdmissionPublished(row) {
		if row["registration_pending"] == true {
			delete(out, "registration_pending")
			out["candidate_registration_pending"] = true
		}
		if status == "ready_for_unregistered_exclusion" {
			if row["last_status"] == "UNREGISTERED" && JournalObject(row["registration"])["status"] == "unregistered" {
				out["quarantine_status"] = "evicted"
				out["eligibility_reason"] = "unregistered_candidate"
				out["candidate_registration_pending"] = false
			} else {
				out["quarantine_status"] = "quarantined"
				out["candidate_registration_pending"] = JournalAdmissionInt(row["consecutive_failure_cycles"]) >= 3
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
	if JournalString(row[field]) != week {
		return hold("stale_cycle")
	}
	switch JournalString(row["quarantine_status"]) {
	case "ready_for_promotion":
		switch JournalString(row["last_status"]) {
		case "PARKED", "HTTP_ONLY", "HTTPS_INVALID", "GEO_OR_WAF_BLOCKED", "HTTPS_DOWNGRADE", "VPN_EXIT_DEGRADED":
			return hold("prohibited_or_degraded_evidence")
		}
		interval := 7
		if daily {
			interval = 1
		}
		if JournalAdmissionInt(row["consecutive_success_cycles"]) < 2 || !JournalSuccess[JournalString(row["last_status"])] || JournalAdmissionPublished(row) || !JournalAdmissionStreak(row, "success_receipts", 2, interval, JournalSuccess, public, true, daily) {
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
		if !JournalAdmissionPublished(row) || JournalAdmissionInt(row["consecutive_failure_cycles"]) < 3 || row["last_status"] != "UNREGISTERED" || !JournalAdmissionStreak(row, "failure_receipts", count, interval, journalFailure, public, false, daily) || !journalRegistrationProof(JournalString(row["domain"]), row, week, daily, public) {
			return hold("missing_three_cycles_or_registry_proof")
		}
		return map[string]any{"hold": ""}
	}
	return hold("missing_two_verified_success_receipts")
}
func JournalAdmissionRequest(mode string, q map[string]any) any {
	row, c := JournalObject(q["row"]), JournalObject(q["cycle"])
	public := JournalAdmissionSet(q["public_ips"])
	daily := q["daily"] == true
	switch mode {
	case "evidence-plan":
		return journalPlanEvidence(row, JournalString(q["week"]), daily, public, q["seeds"], q["traffic"])
	case "evidence-cycle":
		return JournalVerifiedCycle(c, JournalAdmissionSet(q["allowed"]), public, q["positive"] == true)
	case "evidence-streak":
		return JournalAdmissionStreak(row, JournalString(q["key"]), JournalAdmissionInt(q["count"]), JournalAdmissionInt(q["interval"]), JournalAdmissionSet(q["allowed"]), public, q["positive"] == true, daily)
	case "evidence-reasons":
		return slices.Sorted(maps.Keys(JournalReasonSet(JournalString(q["host"]), c, JournalString(q["source"]), JournalAdmissionSet(q["seeds"]), JournalAdmissionSet(q["traffic"]))))
	case "evidence-eligibility":
		return JournalPromotionEligibility(row, public, q["seeds"], q["traffic"])
	case "evidence-legacy":
		return JournalLegacyRow(row, public, q["seeds"], q["traffic"])
	}
	return nil
}
