package main

import (
	"context"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Direct parking corroboration runs on the runner host outside the RU VPN
// namespace. It may only corroborate an explicit parking, expiration,
// service-closed, or NXDOMAIN observation made by a healthy RU ASN exit.
// Timeouts, resets, 403/451/429/503, WAF challenges, and live responses NEVER
// corroborate removal.

func vpnNeedsDirectCorroboration(obs map[string]any, cls vpnClassification, registry *parkingRegistry) (string, bool) {
	if obs == nil || registry == nil {
		return "", false
	}
	switch cls.Verdict {
	case "PARKED":
		hops := vpnAdmissionList(obs["hops"])
		if len(hops) == 0 {
			return "parked", true
		}
		h := vpnAdmissionMap(hops[0])
		hasExpiredPage, hasDNSProof := false, false
		for _, s := range registry.hop(h) {
			if s.ID == "expired_ru" || s.ID == "expired_en" {
				hasExpiredPage = true
			}
			if (s.Category == "dns_ns" && s.ID == "registrar_parking_dns") ||
				(s.Category == "dns_cname" && s.ID == "parking_cname") {
				hasDNSProof = true
			}
		}
		if hasExpiredPage && hasDNSProof {
			return "registrar_expired", true
		}
		return "parked", true
	case "UNKNOWN":
		if obs["error"] == "dns_nxdomain" {
			return "nxdomain", true
		}
		hops := vpnAdmissionList(obs["hops"])
		if len(hops) > 0 {
			h := vpnAdmissionMap(hops[0])
			if h["error"] == "dns_nxdomain" {
				return "nxdomain", true
			}
			if vpnCode(h, "http") == 410 {
				hasMarker, hasDNSProof := false, false
				for _, s := range registry.page(vpnText(h, "body_sample"), vpnText(h, "title")) {
					if s.ID == "shutdown_ru" || s.ID == "icq_shutdown" {
						hasMarker = true
					}
				}
				for _, s := range registry.hop(h) {
					if (s.Category == "dns_ns" && s.ID == "registrar_parking_dns") ||
						(s.Category == "dns_cname" && s.ID == "parking_cname") {
						hasDNSProof = true
					}
				}
				if hasMarker && hasDNSProof {
					return "service_closed", true
				}
			}
		}
	}
	return "", false
}

func vpnExtractDNSRecords(rows []parkingAuditDNSRow, host string) (nsList, cnameList []string, status string) {
	nsSet, cnameSet := map[string]bool{}, map[string]bool{}
	hasNOERROR, hasNXDOMAIN := false, false
	for _, row := range rows {
		if parkingAuditExitOK(row) {
			if parkingAuditStatus(row, "NXDOMAIN") {
				hasNXDOMAIN = true
			}
			if parkingAuditStatus(row, "NOERROR") {
				hasNOERROR = true
			}
		}
		for _, line := range strings.Split(vpnText(row, "output"), "\n") {
			c := strings.Fields(line)
			if len(c) < 5 {
				continue
			}
			owner := parkingAuditDNSName(c[0])
			if host != "" && owner != host {
				continue
			}
			val := strings.ToLower(strings.TrimSuffix(c[4], "."))
			switch c[3] {
			case "NS":
				if val != "" {
					nsSet[val] = true
				}
			case "CNAME":
				if val != "" {
					cnameSet[val] = true
				}
			}
		}
	}
	nsList = sortedMapKeys(nsSet)
	cnameList = sortedMapKeys(cnameSet)
	switch {
	case hasNOERROR:
		status = "NOERROR"
	case hasNXDOMAIN:
		status = "NXDOMAIN"
	default:
		status = "UNCONFIRMED"
	}
	return nsList, cnameList, status
}

func vpnDirectNXDOMAINConfirmed(rows []parkingAuditDNSRow, ips []string) bool {
	if len(ips) > 0 {
		return false
	}
	aNX, nsNX := false, false
	for _, row := range rows {
		kind := vpnText(row, "type")
		if parkingAuditExitOK(row) && parkingAuditStatus(row, "NOERROR") && (kind == "A" || kind == "AAAA") {
			for _, line := range strings.Split(vpnText(row, "output"), "\n") {
				c := strings.Fields(line)
				if len(c) == 5 && (c[3] == "A" || c[3] == "AAAA") && parkingAuditPublic(c[4]) {
					return false
				}
			}
		}
		if parkingAuditExitOK(row) && parkingAuditStatus(row, "NXDOMAIN") {
			if kind == "A" {
				aNX = true
			}
			if kind == "NS" {
				nsNX = true
			}
		}
	}
	return aNX && nsNX
}

func vpnDirectParkingCorroborated(obs vpnAdmissionRow, verdict string) bool {
	dc := vpnAdmissionMap(obs["direct_corroboration"])
	if dc == nil || dc["corroborated"] != true || dc["blocked_or_inconclusive"] == true {
		return false
	}
	cat := vpnAdmissionString(dc["matched_category"])
	switch verdict {
	case "PARKED":
		return cat == "parked" || cat == "registrar_expired"
	case "UNKNOWN":
		return cat == "service_closed" || cat == "nxdomain"
	default:
		return false
	}
}

func defaultDirectParkingCorroborator(ctx context.Context, host, expectedCategory string, reg *parkingRegistry) map[string]any {
	return runDirectParkingCorroboration(ctx, host, expectedCategory, reg, func(c context.Context, h string, retry bool) parkingAuditDNSResult {
		return parkingAuditResolve(c, h, retry, parkingAuditDig, parkingAuditDoH)
	}, parkingAuditFetch, time.Now)
}

func runDirectParkingCorroboration(
	parent context.Context,
	host, expectedCategory string,
	reg *parkingRegistry,
	resolveFn parkingAuditResolveFunc,
	fetchFn parkingAuditFetchFunc,
	now func() time.Time,
) map[string]any {
	if now == nil {
		now = time.Now
	}
	checkedAt := now().UTC().Format(time.RFC3339)
	out := map[string]any{
		"checked_at":              checkedAt,
		"expected_category":       expectedCategory,
		"corroborated":            false,
		"blocked_or_inconclusive": true,
		"status":                  "UNCONFIRMED",
	}
	if reg == nil || !parkingAuditHost(host) || expectedCategory == "" {
		out["status"] = "NOT_APPLICABLE"
		out["reason"] = "missing_registry_or_invalid_host"
		return out
	}
	out["registry_sha256"] = reg.digest

	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()

	if expectedCategory == "nxdomain" {
		resolved := resolveFn(ctx, host, true)
		nsList, cnameList, dnsStatus := vpnExtractDNSRecords(resolved.Evidence, host)
		if len(nsList) > 0 {
			out["dns_ns"] = toAnySlice(nsList)
		}
		if len(cnameList) > 0 {
			out["dns_cname"] = toAnySlice(cnameList)
		}
		out["dns_status"] = dnsStatus
		signals := reg.parkingAuditDNSSignals(resolved.IPs, resolved.Evidence, host)
		hasParkingNS := false
		fpSet := map[string]bool{}
		catSet := map[string]bool{}
		for _, s := range signals {
			if s.Category == "dns_ns" && s.ID == "registrar_parking_dns" {
				hasParkingNS = true
				fpSet[s.ID] = true
				catSet[s.Category] = true
			}
		}
		if vpnDirectNXDOMAINConfirmed(resolved.Evidence, resolved.IPs) {
			out["status"] = "CORROBORATED_NXDOMAIN"
			out["matched_category"] = "nxdomain"
			out["matched_categories"] = []any{"dns_nxdomain"}
			out["corroborated"] = true
			out["blocked_or_inconclusive"] = false
			return out
		}
		if len(resolved.IPs) == 0 && hasParkingNS {
			out["status"] = "CORROBORATED_NXDOMAIN"
			out["dns_status"] = "PARKING_NS"
			out["matched_category"] = "nxdomain"
			out["matched_categories"] = toAnySlice(sortedMapKeys(catSet))
			out["matched_fingerprints"] = toAnySlice(sortedMapKeys(fpSet))
			out["corroborated"] = true
			out["blocked_or_inconclusive"] = false
			return out
		}
		if len(resolved.IPs) > 0 {
			out["status"] = "LIVE_RESPONSE"
			out["blocked_or_inconclusive"] = false
			out["reason"] = "direct_dns_resolved_public_ip"
			return out
		}
		out["status"] = "DNS_UNCONFIRMED"
		out["reason"] = "direct_dns_not_confirmed_nxdomain"
		return out
	}

	probe := reg.parkingAuditProbe(ctx, host, true, false, nil, resolveFn, fetchFn, now)
	probeStatus := vpnText(probe, "status")
	hops := parkingAuditRows(probe["hops"])
	var finalHop parkingAuditDNSRow
	var dnsRows []parkingAuditDNSRow
	httpCode := 0
	if len(hops) > 0 {
		finalHop = hops[len(hops)-1]
		httpCode = parkingAuditInt(finalHop["http"])
		dnsRows = parkingAuditRows(finalHop["dns"])
	}
	if httpCode > 0 {
		out["http_status"] = httpCode
	}
	nsList, cnameList, dnsStatus := vpnExtractDNSRecords(dnsRows, host)
	if len(nsList) > 0 {
		out["dns_ns"] = toAnySlice(nsList)
	}
	if len(cnameList) > 0 {
		out["dns_cname"] = toAnySlice(cnameList)
	}
	if dnsStatus != "" {
		out["dns_status"] = dnsStatus
	}

	// Hard block rule: 401/403/429/451/503, WAF, timeouts, resets, TLS errors
	// from the foreign runner IP are NEVER corroboration of parking/death.
	switch httpCode {
	case 401, 403, 429, 451, 503:
		out["status"] = "WAF_OR_RESTRICTED"
		out["reason"] = "direct_http_restricted"
		return out
	}
	switch probeStatus {
	case "WAF_OR_RESTRICTED", "TRANSFER_ERROR", "TLS_ERROR", "UNCONFIRMED", "REDIRECT_LOOP", "REDIRECT_LIMIT", "DNS_UNCONFIRMED":
		out["status"] = probeStatus
		out["reason"] = "direct_probe_blocked_or_inconclusive"
		return out
	case "RESPONDED", "EMPTY_OR_NON_HTML", "WEAK_SIGNAL":
		out["status"] = "LIVE_RESPONSE"
		out["blocked_or_inconclusive"] = false
		out["reason"] = "direct_live_or_weak_response"
		return out
	}

	if finalHop != nil {
		if fu := vpnText(probe, "final_url"); fu != "" {
			if u, err := url.Parse(fu); err == nil && vpnCollectHost(fu) != host && u.Hostname() != "" {
				// Direct probe ended on a different host; do not treat as same-host stub.
				out["status"] = "UNCONFIRMED"
				out["reason"] = "direct_final_host_mismatch"
				return out
			}
		}
		if vpnCollectStubForeignDomain("", vpnText(probe, "title"), host) {
			out["status"] = "UNCONFIRMED"
			out["reason"] = "direct_stub_foreign_domain"
			return out
		}
	}

	markers, _ := probe["markers"].([]parkingSignal)
	dnsSignals, _ := probe["dns_parking_signals"].([]parkingSignal)
	catSet := map[string]bool{}
	fpSet := map[string]bool{}
	hasDNSProof := false
	hasShutdownMarker := false
	hasExpiredMarker := false
	hasStrongParkingMarker := false
	for _, s := range dnsSignals {
		if (s.Category == "dns_ns" && s.ID == "registrar_parking_dns") ||
			(s.Category == "dns_cname" && s.ID == "parking_cname") {
			hasDNSProof = true
			catSet[s.Category] = true
			fpSet[s.ID] = true
		}
	}
	for _, s := range markers {
		if s.ID == "shutdown_ru" || s.ID == "icq_shutdown" {
			hasShutdownMarker = true
			catSet[s.Category] = true
			fpSet[s.ID] = true
			continue
		}
		if parkingWeak[s.ID] || s.ID == "for_sale_en" || s.ID == "for_sale_ru" {
			continue
		}
		if s.Category == "html_content" && s.Strength == "strong" {
			hasStrongParkingMarker = true
			catSet[s.Category] = true
			fpSet[s.ID] = true
			if s.ID == "expired_ru" || s.ID == "expired_en" {
				hasExpiredMarker = true
			}
		}
	}

	if expectedCategory == "service_closed" {
		if httpCode == 410 && hasShutdownMarker && hasDNSProof {
			out["status"] = "CORROBORATED_SERVICE_CLOSED"
			out["matched_category"] = "service_closed"
			out["matched_categories"] = toAnySlice(sortedMapKeys(catSet))
			out["matched_fingerprints"] = toAnySlice(sortedMapKeys(fpSet))
			out["corroborated"] = true
			out["blocked_or_inconclusive"] = false
			return out
		}
		out["status"] = "UNCONFIRMED"
		out["reason"] = "direct_service_closed_not_confirmed"
		return out
	}

	if probeStatus == "HTTP_NON_SUCCESS" || httpCode < 200 || httpCode >= 300 {
		out["status"] = "UNCONFIRMED"
		out["reason"] = "direct_http_non_success"
		return out
	}

	confirmed := probe["confirmed_parked"] == true
	if !confirmed || !hasStrongParkingMarker || len(catSet) < 2 {
		out["status"] = "UNCONFIRMED"
		out["reason"] = "direct_parking_not_confirmed"
		return out
	}

	matchedCats := toAnySlice(sortedMapKeys(catSet))
	matchedFPs := toAnySlice(sortedMapKeys(fpSet))
	if expectedCategory == "registrar_expired" && hasExpiredMarker && hasDNSProof {
		out["status"] = "CORROBORATED_EXPIRED"
		out["matched_category"] = "registrar_expired"
		out["matched_categories"] = matchedCats
		out["matched_fingerprints"] = matchedFPs
		out["corroborated"] = true
		out["blocked_or_inconclusive"] = false
		return out
	}

	out["status"] = "CORROBORATED_PARKED"
	out["matched_category"] = "parked"
	out["matched_categories"] = matchedCats
	out["matched_fingerprints"] = matchedFPs
	out["corroborated"] = true
	out["blocked_or_inconclusive"] = false
	return out
}

func sortStringsCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}
