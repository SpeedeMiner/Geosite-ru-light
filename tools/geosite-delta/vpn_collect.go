package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// The collector validates plan, shard and receipt bindings before calling this
// read-only aggregation. It cannot authorize a routing or State change.
type vpnCollectRecord struct {
	ASN    string         `json:"asn"`
	Record map[string]any `json:"record"`
	SHA    string         `json:"sha256"`
}
type vpnCollectInput struct {
	Target              map[string]any     `json:"target"`
	Records             []vpnCollectRecord `json:"records"`
	QuorumMode          string             `json:"quorum_mode,omitempty"`
	DirectCorroboration map[string]any     `json:"direct_corroboration,omitempty"`
}
type vpnCollectRequest struct {
	Rows            []vpnCollectInput `json:"rows"`
	CoreIPs         []string          `json:"core_ips"`
	Core            any               `json:"core"`
	Strict          bool              `json:"strict"`
	AllowSingleExit bool              `json:"allow_single_exit,omitempty"`
	Event           string            `json:"event"`
}

var vpnCollectErrors = vpnAdmissionSet(strings.Fields(`dns_timeout dns_nxdomain dns_no_answer dns_error dns_no_public_address
tls_timeout tls_not_tls tls_cert_invalid tls_handshake_failed tls_error
tcp_timeout tcp_reset tcp_refused tcp_error http_timeout http_error unsupported_alpn
invalid_target redirect_limit redirect_loop redirect_invalid redirect_unverified
https_to_http_downgrade`))
var vpnCollectReasons = func() map[string]bool {
	out := vpnAdmissionSet(strings.Fields(`missing_evidence missing_hops malformed_hop invalid_tls_trust_store
malformed_headers invalid_redirect_location explicit_block_or_challenge parking_or_default
redirect_target_tls_cert_invalid http_upgrade_without_working_https plaintext_http_without_https
tls_not_verified missing_http_status uninspected_encoded_body corporate_https_redirect
protocol_service_identity verified_nonempty_content ambiguous_http`))
	for k := range vpnCollectErrors {
		out[k] = true
	}
	return out
}()

func vpnCollectHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}
func vpnCollectDiagnostic(obs map[string]any, result vpnClassification) map[string]any {
	last := vpnAdmissionLast(obs["hops"])
	reason := result.Reason
	if !vpnCollectReasons[reason] {
		reason = "other"
	}
	e := obs["error"]
	if !vpnAdmissionTruthy(e) {
		e = last["error"]
	}
	var errCode, http, store, host any
	if vpnAdmissionTruthy(e) {
		errCode = "other"
		if s, ok := e.(string); ok && vpnCollectErrors[s] {
			errCode = s
		}
	}
	if n, ok := vpnEvidenceInt(last["http"]); ok && n >= 100 && n <= 599 {
		http = n
	}
	if s := vpnText(last, "tls_trust_store"); s == "system" || s == "russian_trusted_ca" {
		store = s
	}
	raw := vpnText(obs, "final_url")
	if raw == "" {
		raw = vpnText(last, "url")
	}
	if s := vpnCollectHost(raw); vpnValidHost(s) {
		host = s
	}
	return map[string]any{"reason": reason, "http": http, "error": errCode, "tls_trust_store": store, "final_host": host}
}

var vpnCollectStubDomainPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)срок\s+(?:регистрации|действия)\s+домена\s+([a-z0-9-]+(?:\.[a-z0-9-]+)+)\s+ист[её]к`),
	regexp.MustCompile(`(?i)\bdomain(?:\s+name)?\s+([a-z0-9-]+(?:\.[a-z0-9-]+)+)\s+(?:has\s+expired|is\s+parked|has\s+been\s+parked)\b`),
	regexp.MustCompile(`(?i)сервис\s+([a-z0-9-]+(?:\.[a-z0-9-]+)+)\s+(?:завершил|прекратил)\s+(?:свою\s+)?работу`),
}

func vpnCollectSANCoversHost(san []any, host string) bool {
	if len(san) == 0 {
		return true
	}
	normHost := strings.TrimRight(strings.ToLower(host), ".")
	for _, raw := range san {
		s, ok := raw.(string)
		if !ok {
			continue
		}
		entry := strings.TrimRight(strings.ToLower(s), ".")
		if entry == normHost {
			return true
		}
		if strings.HasPrefix(entry, "*.") {
			parent := entry[2:]
			if parent != "" && strings.HasSuffix(normHost, "."+parent) {
				prefix := strings.TrimSuffix(normHost, "."+parent)
				if prefix != "" && !strings.Contains(prefix, ".") {
					return true
				}
			}
		}
	}
	return false
}

func vpnCollectStubForeignDomain(body, title, host string) bool {
	normHost := strings.TrimPrefix(strings.TrimRight(strings.ToLower(host), "."), "www.")
	sample := vpnLimitRunes(title+" "+body, 65536)
	for _, re := range vpnCollectStubDomainPatterns {
		for _, m := range re.FindAllStringSubmatch(sample, -1) {
			if len(m) < 2 {
				continue
			}
			mentioned := strings.TrimPrefix(strings.TrimRight(strings.ToLower(m[1]), "."), "www.")
			if mentioned != "" && mentioned != normHost {
				return true
			}
		}
	}
	return false
}

// vpnCollectLifecycleProof emits only evidence that the lifecycle validator
// can independently bind to a direct, inspected HTTPS response.
func vpnCollectLifecycleProof(p, obs vpnAdmissionRow, host, verdict string, registry *parkingRegistry) {
	if registry == nil || obs["error"] != nil {
		return
	}
	if obsHost := vpnText(obs, "host"); obsHost != "" && obsHost != host {
		return
	}
	hops := vpnAdmissionList(obs["hops"])
	if len(hops) != 1 {
		return
	}
	h := vpnAdmissionMap(hops[0])
	u, err := url.Parse(vpnText(h, "url"))
	if err != nil || u.Scheme != "https" || u.User != nil || (u.Port() != "" && u.Port() != "443") ||
		vpnCollectHost(vpnText(h, "url")) != host || h["error"] != nil ||
		!vpnFlag(h, "tls_verified") || !vpnVerifiedTLS(h, true) || !vpnInspected(h, vpnAdmissionMap(h["headers"])) {
		return
	}
	if finalURL := vpnText(obs, "final_url"); finalURL != "" && vpnCollectHost(finalURL) != host {
		return
	}
	if vpnText(p, "final_host") != host {
		return
	}
	if !vpnCollectSANCoversHost(vpnAdmissionList(h["san"]), host) {
		return
	}
	if vpnCollectStubForeignDomain(vpnText(h, "body_sample"), vpnText(h, "title"), host) {
		return
	}
	signals := registry.hop(h)
	code := vpnCode(h, "http")
	if verdict == "PARKED" && code >= 200 && code < 300 {
		categories, fingerprints := map[string]bool{}, map[string]bool{}
		strong, hasExpiredPage, hasDNSProof := false, false, false
		for _, s := range signals {
			if parkingWeak[s.ID] || s.ID == "for_sale_en" || s.ID == "for_sale_ru" {
				continue
			}
			if s.Category == "dns_ns" || s.Category == "dns_cname" || s.Category == "tls_cert" || s.Category == "html_content" {
				categories[s.Category], fingerprints[s.ID] = true, true
				strong = strong || (s.Category == "html_content" && s.Strength == "strong")
				hasExpiredPage = hasExpiredPage || s.ID == "expired_ru" || s.ID == "expired_en"
				hasDNSProof = hasDNSProof || (s.Category == "dns_ns" && s.ID == "registrar_parking_dns") || (s.Category == "dns_cname" && s.ID == "parking_cname")
			}
		}
		if len(categories) >= 2 && strong {
			proof := map[string]any{"registry_sha256": registry.digest, "strong_page": true,
				"categories": vpnCollectSortedSet(categories), "fingerprints": vpnCollectSortedSet(fingerprints)}
			if hasExpiredPage && hasDNSProof && p["dns"] == true {
				proof["registrar_expired"] = true
			}
			p["parking"] = proof
		}
	}
	if verdict == "UNKNOWN" && code == 410 && p["dns"] == true {
		markers, categories, fingerprints := map[string]bool{}, map[string]bool{}, map[string]bool{}
		for _, s := range registry.page(vpnText(h, "body_sample"), vpnText(h, "title")) {
			if s.ID == "shutdown_ru" || s.ID == "icq_shutdown" {
				markers[s.ID] = true
			}
		}
		for _, s := range signals {
			switch {
			case s.Category == "dns_ns" && s.ID == "registrar_parking_dns":
				categories[s.Category], fingerprints[s.ID] = true, true
			case s.Category == "dns_cname" && s.ID == "parking_cname":
				categories[s.Category], fingerprints[s.ID] = true, true
			}
		}
		if len(markers) > 0 && len(categories) > 0 {
			p["http"] = json.Number("410")
			p["service_closed"] = map[string]any{"registry_sha256": registry.digest, "http_status": json.Number("410"),
				"markers": vpnCollectSortedSet(markers), "dns_categories": vpnCollectSortedSet(categories), "dns_fingerprints": vpnCollectSortedSet(fingerprints)}
		}
	}
}

func vpnCollectSortedSet(set map[string]bool) []any {
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]any, len(keys))
	for i, key := range keys {
		out[i] = key
	}
	return out
}
func vpnCollectRow(in vpnCollectInput, req vpnCollectRequest, registry *parkingRegistry, core map[string]bool) (map[string]any, map[string]int, map[string]int, error) {
	t := in.Target
	host := vpnText(t, "host")
	if host == "" {
		return nil, nil, nil, fmt.Errorf("missing collector target")
	}
	asns, replies, available := []string{}, []string{}, []string{}
	verdicts, codes, trusts, proof := map[string]string{}, map[string]string{}, map[string]any{}, map[string]any{}
	classifications := map[string]vpnClassification{}
	protocols, stores := map[string]int{}, map[string]int{}
	values := map[string]bool{}
	exits := map[string]bool{}
	signatures := map[string]bool{}
	infraMissing := false
	lastChecked := ""
	validProof := true
	seen := map[string]bool{}
	for _, item := range in.Records {
		a, r := item.ASN, item.Record
		if a == "" || seen[a] || r == nil {
			return nil, nil, nil, fmt.Errorf("invalid collector record")
		}
		seen[a] = true
		asns = append(asns, a)
		if n, ok := vpnEvidenceInt(r["http"]); ok && n >= 100 && n <= 599 && r["tls_verify_result"] == json.Number("0") {
			replies = append(replies, a)
			if r["state"] == "available" && n >= 200 && n < 300 {
				available = append(available, a)
			}
		}
		if r["engine"] != "utls-chrome" {
			continue
		}
		obs := vpnAdmissionMap(r["evidence"])
		classified := vpnClassify(registry.annotate(vpnClassificationInput{Evidence: obs}))
		classifications[a] = classified
		verdicts[a], codes[a] = classified.Verdict, classified.Code
		values[classified.Verdict] = true
		exits[vpnText(r, "vpn_exit_ip")] = true
		if stamp := vpnText(r, "observed_at"); stamp > lastChecked {
			lastChecked = stamp
		}
		hops := vpnAdmissionList(obs["hops"])
		trust := []map[string]any{}
		for _, v := range hops {
			h := vpnAdmissionMap(v)
			trust = append(trust, map[string]any{"url": h["url"], "tls_trust_store": h["tls_trust_store"], "tls_verified": h["tls_verified"], "error": h["error"]})
			if vpnFlag(h, "tls_verified") {
				alpn := vpnText(h, "alpn")
				if alpn == "" {
					alpn = "not_negotiated"
				}
				protocols[alpn]++
				if s := vpnText(h, "tls_trust_store"); s != "" {
					stores[s]++
				}
			}
		}
		trusts[a] = trust
		if classified.Verdict == "INFRA_EXPECTED" {
			target := ""
			if classified.Reason == "corporate_https_redirect" {
				target = vpnCollectHost(vpnText(obs, "final_url"))
				infraMissing = infraMissing || target == ""
			}
			last := vpnAdmissionLast(obs["hops"])
			signatures[fmt.Sprint(classified.Reason, "|", last["http"], "|", target)] = true
		}
	}
	dualRU := len(verdicts) >= 2 && len(exits) >= 2
	singleRU := (req.AllowSingleExit || in.QuorumMode == "single_ru_asn") && len(verdicts) == 1 && len(exits) == 1
	complete := dualRU || singleRU
	quorumMode := "incomplete"
	if dualRU {
		quorumMode = "dual_ru_asn"
	} else if singleRU {
		quorumMode = "single_ru_asn"
	}
	inconsistent := dualRU && len(values) == 1 && values["INFRA_EXPECTED"] && (len(signatures) > 1 || infraMissing)
	if inconsistent {
		values["UNKNOWN"] = true
	}
	verdict := "UNKNOWN"
	if complete && len(values) == 1 {
		for v := range values {
			verdict = v
		}
	} else if complete {
		for _, v := range []string{"PARKED", "HTTPS_INVALID", "HTTP_ONLY", "HTTPS_DOWNGRADE", "GEO_OR_WAF_BLOCKED"} {
			if values[v] {
				verdict = v
				break
			}
		}
	}
	if complete {
		for _, item := range in.Records {
			r, a := item.Record, item.ASN
			if r["engine"] != "utls-chrome" {
				continue
			}
			obs := vpnAdmissionMap(r["evidence"])
			var first vpnAdmissionRow
			if hops := vpnAdmissionList(obs["hops"]); len(hops) > 0 {
				first = vpnAdmissionMap(hops[0])
			}
			ip := first["ip"]
			ipText, _ := ip.(string)
			dns := false
			if ipText != "" {
				for _, key := range []string{"ipv4", "ipv6"} {
					for _, v := range vpnAdmissionList(first[key]) {
						if v == ipText {
							dns = true
						}
					}
				}
			}
			tls := vpnFlag(first, "tls_verified")
			p := vpnCollectDiagnostic(obs, classifications[a])
			p["verdict"], p["dns"], p["tls"], p["ip"], p["ru_core"] = verdicts[a], dns, tls, ip, dns && tls && core[ipText]
			p["exit_ip"], p["sha256"] = r["vpn_exit_ip"], item.SHA
			if req.Strict && tls && vpnVerifiedTLS(first, true) {
				p["first_tls_trust_store"] = first["tls_trust_store"]
			}
			vpnCollectLifecycleProof(p, obs, host, verdicts[a], registry)
			proof[a] = p
			validProof = validProof && dns && tls
		}
	}
	sort.Strings(asns)
	status := "REVIEW_NETWORK_OR_TLS"
	if singleRU {
		if len(available) >= 1 {
			status = "SINGLE_RU_2XX"
		} else if len(replies) >= 1 {
			status = "SINGLE_RU_HTTP_RESPONSES"
		}
	} else if len(asns) < 2 {
		status = "INCOMPLETE"
	} else if len(available) >= 2 {
		status = "TWO_RU_2XX"
	} else if len(replies) >= 2 {
		status = "TWO_RU_HTTP_RESPONSES"
	}
	reasons := map[string]bool{}
	if complete && len(values) == 1 && (values["ALIVE_RU"] || values["INFRA_EXPECTED"]) && validProof {
		for _, v := range vpnAdmissionList(t["direct_reasons"]) {
			if s, ok := v.(string); ok {
				reasons[s] = true
			}
		}
		allCore := len(proof) > 0
		for _, p := range proof {
			allCore = allCore && vpnAdmissionMap(p)["ru_core"] == true
		}
		if allCore {
			reasons["ru_asn_ip"] = true
		}
	}
	direct := []string{}
	for v := range reasons {
		direct = append(direct, v)
	}
	sort.Strings(direct)
	legacy := verdict
	switch verdict {
	case "PARKED", "HTTP_ONLY", "HTTPS_INVALID", "GEO_OR_WAF_BLOCKED", "HTTPS_DOWNGRADE":
		legacy = "UNKNOWN"
	case "INFRA_EXPECTED":
		legacy = "INFRASTRUCTURE"
	}
	row := map[string]any{"host": host, "cohort": t["cohort"], "status": status, "cycle_evidence": proof,
		"direct_reasons": direct, "published_rule": t["published_rule"] == true, "research": t["research"], "core_snapshot": req.Core,
		"distinct_asns": asns, "valid_http_asns": replies, "available_asns": available, "tls_trust_store": trusts,
		"rule_type": t["type"], "verdict": verdict, "asn_reason_codes": codes, "legacy_verdict": legacy, "asn_verdicts": verdicts,
		"quorum_mode":   quorumMode,
		"utls_complete": complete, "contradictory": complete && (len(values) > 1 || inconsistent), "last_checked_at": lastChecked}
	if in.DirectCorroboration != nil {
		row["direct_corroboration"] = in.DirectCorroboration
	}
	if req.Strict && req.Event == "schedule" && t["cohort"] == "weekly_hold" && t["source"] == "manual hold review only" {
		row["manual_hold"] = true
	}
	if t["cohort"] == "retired_recovery" {
		row["retirement_operation_id"] = t["retirement_operation_id"]
	}
	return row, protocols, stores, nil
}

func vpnCollectTrustValid(obs, record map[string]any) bool {
	hops, ok := obs["hops"].([]any)
	if !ok && obs["hops"] != nil {
		return false
	}
	var final any
	for _, raw := range hops {
		hop, ok := raw.(map[string]any)
		if !ok || !vpnVerifiedTLS(hop, true) {
			return false
		}
		final = hop["tls_trust_store"]
	}
	if final == nil {
		return record["tls_trust_store"] == nil
	}
	store, ok := record["tls_trust_store"].(string)
	return ok && store == final
}
