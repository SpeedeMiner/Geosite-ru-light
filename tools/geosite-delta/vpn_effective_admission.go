package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"
)

// Admission only schedules measurements; it does not authorize DIRECT or
// replace State's independent receipt/streak/eligibility checks.
type vpnAdmissionRow = map[string]any

type vpnAdmissionRequest struct {
	Categories      map[string]officialCategory `json:"categories"`
	Reviews         map[string]string           `json:"reviews"`
	Excluded        []string                    `json:"excluded"`
	ManualHolds     []string                    `json:"manual_holds"`
	Retired         []string                    `json:"retired"`
	RetirementNames []string                    `json:"retirement_names"`
	Archive         []string                    `json:"archive"`
	Targets         map[string]vpnAdmissionRow  `json:"targets"`
	Queue           map[string]vpnAdmissionRow  `json:"queue"`
	Domains         map[string]vpnAdmissionRow  `json:"domains"`
	Pending         map[string]vpnAdmissionRow  `json:"pending"`
	Health          map[string]vpnAdmissionRow  `json:"health"`
	HoldCooldown    []string                    `json:"hold_cooldown"`
	Cycle           string                      `json:"cycle"`
	PlannedAt       string                      `json:"planned_at,omitempty"`
	Daily           bool                        `json:"daily"`
	ManualContext   bool                        `json:"manual_context"`
	Pilot           bool                        `json:"pilot"`
	Fresh           bool                        `json:"fresh"`
}

type vpnAdmissionFact struct {
	Credited bool     `json:"credited"`
	Reasons  []string `json:"reasons"`
	Revived  bool     `json:"revived"`
	Degraded bool     `json:"degraded"`
}

type vpnAdmissionResult struct {
	Targets map[string]vpnAdmissionRow  `json:"targets"`
	Queue   map[string]vpnAdmissionRow  `json:"queue"`
	Facts   map[string]vpnAdmissionFact `json:"facts"`
	Holds   map[string]bool             `json:"holds"`
}

func vpnAdmissionSet(values []string) map[string]bool {
	out := map[string]bool{}
	for _, v := range values {
		out[v] = true
	}
	return out
}
func vpnAdmissionString(v any) string       { s, _ := v.(string); return s }
func vpnAdmissionMap(v any) vpnAdmissionRow { m, _ := v.(map[string]any); return m }
func vpnAdmissionList(v any) []any {
	switch a := v.(type) {
	case []any:
		return a
	case []string:
		out := make([]any, len(a))
		for i, s := range a {
			out[i] = s
		}
		return out
	}
	return nil
}
func vpnAdmissionTrue(v any) bool { b, _ := v.(bool); return b }
func vpnAdmissionText(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return string(x)
	}
	return ""
}
func vpnAdmissionTruthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case json.Number:
		n, err := x.Float64()
		return err == nil && n != 0
	case []any:
		return len(x) > 0
	case []string:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	}
	return false
}
func vpnAdmissionLast(v any) vpnAdmissionRow {
	a := vpnAdmissionList(v)
	if len(a) == 0 {
		return nil
	}
	return vpnAdmissionMap(a[len(a)-1])
}
func vpnAdmissionOr(m vpnAdmissionRow, a, b string) any {
	if v, ok := m[a]; ok {
		return v
	}
	return m[b]
}
func vpnAdmissionSuccess(v any) bool {
	s := vpnAdmissionString(v)
	return s == "ALIVE_RU" || s == "INFRA_EXPECTED"
}
func vpnAdmissionReasons(v any) []string {
	set := map[string]bool{}
	for _, x := range vpnAdmissionList(v) {
		s := vpnAdmissionString(x)
		switch s {
		case "corporate_san_or_seed", "trusted_external_ru_feed", "direct_traffic_candidate", "ru_asn_ip":
			set[s] = true
		}
	}
	out := []string{}
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func vpnAdmissionCredit(p vpnAdmissionRow) bool {
	t, err := time.Parse(time.RFC3339Nano, strings.Replace(vpnAdmissionString(p["last_checked_at"]), " ", "T", 1))
	if err != nil {
		return false
	}
	if c := p["cycle_key"]; vpnAdmissionTruthy(c) && vpnAdmissionString(c) != t.UTC().Format(time.DateOnly) {
		return false
	}
	if !vpnNumeric.MatchString(vpnAdmissionText(p["last_run_id"])) {
		return false
	}
	switch vpnAdmissionString(p["last_status"]) {
	case "ALIVE_RU", "INFRA_EXPECTED", "UNKNOWN", "DEAD", "PARKED", "HTTP_ONLY", "HTTPS_INVALID", "GEO_OR_WAF_BLOCKED", "HTTPS_DOWNGRADE", "INFRASTRUCTURE", "UNREGISTERED":
	default:
		return false
	}
	asns := map[string]bool{}
	for _, a := range vpnAdmissionList(p["last_asns"]) {
		s := vpnAdmissionText(a)
		if !vpnNumeric.MatchString(s) {
			return false
		}
		s = strings.TrimLeft(s, "0")
		if s == "" {
			return false
		}
		asns[s] = true
	}
	minASNs := 2
	if vpnAdmissionString(p["quorum_mode"]) == "single_ru_asn" {
		minASNs = 1
	}
	return len(asns) >= minASNs
}

func vpnAdmissionPriorFacts(p, health vpnAdmissionRow) vpnAdmissionFact {
	f := vpnAdmissionFact{Credited: vpnAdmissionCredit(p), Reasons: []string{}}
	if f.Credited && vpnAdmissionSuccess(p["last_status"]) {
		last := vpnAdmissionLast(p["success_receipts"])
		if last != nil && vpnAdmissionText(last["run_id"]) == vpnAdmissionText(p["last_run_id"]) && reflect.DeepEqual(vpnAdmissionOr(last, "cycle_key", "week_key"), vpnAdmissionOr(p, "cycle_key", "last_week_key")) {
			f.Reasons = vpnAdmissionReasons(last["reasons"])
		}
	}
	var proof vpnAdmissionRow
	found := false
	for _, key := range []string{"failure_receipts", "prohibited_receipts", "success_receipts"} {
		last := vpnAdmissionLast(p[key])
		if last != nil && vpnAdmissionText(last["run_id"]) == vpnAdmissionText(p["last_run_id"]) {
			proof = vpnAdmissionMap(last["asns"])
			found = true
			break
		}
	}
	if !found {
		proof = vpnAdmissionMap(vpnAdmissionMap(p["last_cycle_evidence"])["asns"])
	}
	dns, tls := false, false
	for _, v := range proof {
		row := vpnAdmissionMap(v)
		dns = dns || vpnAdmissionTruthy(row["dns"])
		tls = tls || vpnAdmissionTruthy(row["tls"])
	}
	status := vpnAdmissionString(p["last_status"])
	f.Revived = (vpnAdmissionTrue(health["dns"]) && len(proof) > 0 && !dns) || (vpnAdmissionTrue(health["tls"]) && (status == "DEAD" || status == "HTTPS_INVALID" || (len(proof) > 0 && !tls)))
	code, ok := vpnEvidenceInt(health["http"])
	isFalse := func(v any) bool { b, ok := v.(bool); return ok && !b }
	f.Degraded = isFalse(health["dns"]) || isFalse(health["tls"]) || (ok && (code == 403 || code == 451 || (code >= 500 && code <= 599)))
	return f
}

func vpnAdmissionFacts(domains, health map[string]vpnAdmissionRow) map[string]vpnAdmissionFact {
	out := map[string]vpnAdmissionFact{}
	for h, p := range domains {
		out[h] = vpnAdmissionPriorFacts(p, health[h])
	}
	for h, v := range health {
		if _, ok := out[h]; !ok {
			out[h] = vpnAdmissionPriorFacts(nil, v)
		}
	}
	return out
}

// Research diagnostics may be measured, but never become DIRECT reasons.
func vpnResearchQueueRow(m vpnAdmissionRow) (vpnAdmissionRow, bool) {
	if m == nil {
		return nil, false
	}
	reasons := vpnAdmissionReasons(m["reasons"])
	signals := map[string]bool{}
	for _, v := range vpnAdmissionList(m["signals"]) {
		signals[vpnAdmissionString(v)] = true
	}
	kind := vpnAdmissionString(m["diagnostic_kind"])
	official := signals["OFFICIAL_ENDPOINT"] && vpnAdmissionTruthy(m["official_endpoints"])
	externalImport := signals["external_import"] && vpnAdmissionString(m["first_source"]) == "external_import"
	weak := kind == "seed_dependency" && vpnAdmissionTruthy(m["seeds"]) && corporateWeak(signals) ||
		kind == "external_inventory" && signals["EXTERNAL_INVENTORY"] && m["dns_checked"] == "yes"
	if len(reasons) == 0 && !official && !weak && !externalImport {
		return nil, false
	}
	row := make(vpnAdmissionRow, len(m))
	for k, v := range m {
		row[k] = v
	}
	normalized := make([]any, len(reasons))
	for i, reason := range reasons {
		normalized[i] = reason
	}
	row["reasons"] = normalized
	return row, true
}

// Build the same typed RU, protected and exclusion coverage for all planner phases.
func vpnPlanningCoverage(categories map[string]officialCategory, excluded []string) (ru, protected, banned rules) {
	makeRules := func() rules { return rules{full: map[string]bool{}, roots: map[string]bool{}} }
	ru, protected, banned = makeRules(), makeRules(), makeRules()
	for cat, c := range categories {
		dst := protected
		if cat == "RU" {
			dst = ru
		}
		for _, h := range c.Full {
			dst.full[h] = true
		}
		for _, h := range c.Suffix {
			dst.roots[h] = true
		}
	}
	for _, h := range excluded {
		banned.roots[h] = true
	}
	return
}
func vpnPlanningAllowed(h string, protected, banned rules, reviews map[string]string) bool {
	return vpnValidHost(h) && !compactDiscoveryTarget(h) && !covered(protected, h, false) && !covered(banned, h, false) && reviews[h] != "hold" && reviews[h] != "reject"
}

func vpnAdmitEffective(r vpnAdmissionRequest) (vpnAdmissionResult, error) {
	if _, ok := r.Categories["RU"]; !ok {
		return vpnAdmissionResult{}, fmt.Errorf("missing RU category")
	}
	ru, protected, banned := vpnPlanningCoverage(r.Categories, r.Excluded)
	rejected := rules{roots: map[string]bool{}}
	for h, s := range r.Reviews {
		if s == "reject" {
			rejected.roots[h] = true
		}
	}
	archive, manual, retired, cooldown := vpnAdmissionSet(r.Archive), vpnAdmissionSet(r.ManualHolds), vpnAdmissionSet(r.RetirementNames), vpnAdmissionSet(r.HoldCooldown)
	facts := vpnAdmissionFacts(r.Domains, r.Health)
	isTerminal := func(h string) bool {
		switch vpnAdmissionString(r.Domains[h]["quarantine_status"]) {
		case "promoted", "excluded", "evicted":
			return true
		}
		return false
	}
	policyBlocked := func(h string) bool {
		return !vpnValidHost(h) || compactDiscoveryTarget(h) || covered(banned, h, false) || covered(protected, h, false)
	}
	forbidden := func(h string) bool { return policyBlocked(h) || r.Reviews[h] == "hold" || r.Reviews[h] == "reject" }
	blocked := func(h string) bool { return forbidden(h) || isTerminal(h) }
	holds := map[string]bool{}
	explicit := func(h string, row vpnAdmissionRow) bool {
		if !r.ManualContext || row["cohort"] != "weekly_hold" || (!manual[h] && r.Reviews[h] != "hold") || r.Reviews[h] == "reject" || archive[h] || isTerminal(h) || retired[h] || covered(rejected, h, false) || policyBlocked(h) {
			return false
		}
		return true
	}
	level0, err := officialLevel0(officialPolicy{Categories: r.Categories, Reviews: r.Reviews, Banned: append(append([]string{}, r.Excluded...), r.Retired...), Holds: r.ManualHolds})
	if err != nil {
		return vpnAdmissionResult{}, err
	}
	var plannedAt time.Time
	if r.Daily && r.PlannedAt != "" {
		parsed, parseErr := time.Parse(time.RFC3339Nano, strings.Replace(r.PlannedAt, " ", "T", 1))
		if parseErr != nil {
			return vpnAdmissionResult{}, fmt.Errorf("invalid planned_at timestamp")
		}
		plannedAt = parsed.UTC()
	}
	coreReason := func(h string) bool {
		for _, s := range facts[h].Reasons {
			if s == "ru_asn_ip" {
				return true
			}
		}
		return false
	}
	queue := map[string]vpnAdmissionRow{}
	for h, raw := range r.Queue {
		m, admitted := vpnResearchQueueRow(raw)
		if !admitted {
			continue
		}
		hasReason := vpnAdmissionTruthy(m["reasons"])
		completedDiagnostic := !hasReason && facts[h].Credited && !coreReason(h)
		if !archive[h] && !blocked(h) && !covered(ru, h, false) && !completedDiagnostic && (hasReason || level0(h) == "") {
			queue[h] = m
		}
	}
	if len(queue) > 2000 {
		return vpnAdmissionResult{}, fmt.Errorf("research backlog cap; review before expanding")
	}
	targets := r.Targets
	if targets == nil {
		targets = map[string]vpnAdmissionRow{}
	}
	newTarget := func(h, cohort, kind, source string) vpnAdmissionRow {
		return vpnAdmissionRow{"host": h, "cohort": cohort, "type": kind, "rule": h, "url": "https://" + h + "/", "markers": "", "source": source}
	}
	if r.Daily {
		for h, m := range r.Pending {
			c := vpnAdmissionString(m["cohort"])
			if !archive[h] && (c == "weekly_delta" || c == "weekly_hold" || c == "corporate_audit") && targets[h] == nil {
				targets[h] = newTarget(h, c, vpnAdmissionString(m["type"]), "retry omitted VPN shard")
			}
		}
		for h, p := range r.Domains {
			if archive[h] || !vpnAdmissionTruthy(p["vpn_suspended"]) || !facts[h].Revived || targets[h] != nil {
				continue
			}
			c := ""
			switch p["source"] {
			case "external_candidate":
				c = "weekly_hold"
			case "corporate_audit":
				c = "corporate_audit"
			}
			if c != "" {
				targets[h] = newTarget(h, c, strings.TrimRight(vpnAdmissionString(p["rule_type"]), ":"), "U1/U2 revival")
			}
		}
	}
	if r.ManualContext {
		for h, row := range targets {
			if manual[h] && !archive[h] && row["cohort"] != "weekly_unknown" {
				row["cohort"] = "weekly_hold"
				row["type"] = "domain"
				row["rule"] = h
			}
		}
	}
	published := func(h string, row vpnAdmissionRow) bool {
		if row["type"] == "full" {
			return ru.full[h]
		}
		return ru.roots[h]
	}
	admissible := func(h string, row vpnAdmissionRow) bool {
		hold := explicit(h, row)
		unknown := row["cohort"] == "weekly_unknown"
		p := r.Domains[h]
		_, pending := r.Pending[h]
		if r.ManualContext && manual[h] && !unknown && !hold {
			return false
		}
		if blocked(h) && !hold && !(unknown && p["quarantine_status"] == "evicted" && !forbidden(h)) {
			return false
		}
		if r.Cycle != "" && p["cycle_key"] == r.Cycle && facts[h].Credited {
			return false
		}
		if r.Daily && !plannedAt.IsZero() && facts[h].Credited && vpnAdmissionString(p["cycle_key"]) != "" && vpnAdmissionString(p["cycle_key"]) != r.Cycle {
			if last, err := time.Parse(time.RFC3339Nano, strings.Replace(vpnAdmissionString(p["last_checked_at"]), " ", "T", 1)); err == nil && plannedAt.Sub(last.UTC()) < 20*time.Hour {
				return false
			}
		}
		if unknown {
			return published(h, row)
		}
		if r.Daily {
			if hold && !pending && cooldown[h] {
				return false
			}
			if vpnAdmissionTruthy(p["vpn_suspended"]) && !facts[h].Revived {
				return false
			}
			if due := vpnAdmissionString(p["next_check_after"]); !pending && !vpnAdmissionTruthy(p["vpn_suspended"]) && due != "" && r.Cycle < due {
				return false
			}
		}
		return !covered(ru, h, false)
	}
	for h, row := range targets {
		if !admissible(h, row) {
			delete(targets, h)
		}
	}
	selected := []string{}
	for h, m := range queue {
		if !(r.ManualContext && manual[h]) && admissible(h, vpnAdmissionRow{"cohort": "corporate_audit"}) && (vpnAdmissionTruthy(m["reasons"]) || !facts[h].Credited || coreReason(h)) {
			selected = append(selected, h)
		}
	}
	admissionTier := func(h string) discoverySourceTier {
		m := queue[h]
		best := discoveryTierExternal
		var sigs []string
		for _, raw := range vpnAdmissionList(m["signals"]) {
			if s := vpnAdmissionString(raw); s != "" {
				sigs = append(sigs, s)
			}
		}
		ev := vpnAdmissionString(m["evidence"])
		if ev != "" || len(sigs) > 0 {
			_, tier := discoveryRowPrimarySource(discoveredDomainRow{
				Signals:  strings.Join(sigs, ","),
				Evidence: ev,
			})
			if tier < best {
				best = tier
			}
		}
		if src := vpnAdmissionString(m["first_source"]); src != "" {
			if tier := discoverySourcePriority(src); tier < best {
				best = tier
			}
		}
		return best
	}
	rank := func(h string) (bool, discoverySourceTier, string) {
		p := r.Domains[h]
		n, _ := vpnEvidenceInt(p["consecutive_success_cycles"])
		d := vpnAdmissionString(p["cycle_key"])
		if d == "" {
			d = vpnAdmissionString(p["last_week_key"])
		}
		return n == 1, admissionTier(h), d
	}
	sort.Slice(selected, func(i, j int) bool {
		a, at, ad := rank(selected[i])
		b, bt, bd := rank(selected[j])
		if a != b {
			return a
		}
		if at != bt {
			return at < bt
		}
		if ad != bd {
			return ad < bd
		}
		return selected[i] < selected[j]
	})
	if !r.Daily {
		limit := 40
		if r.Pilot {
			limit = 2
		}
		selected = selected[:min(limit, len(selected))]
	}
	if r.Pilot && len(selected) > 0 {
		keys := []string{}
		for h := range targets {
			keys = append(keys, h)
		}
		sort.Strings(keys)
		for _, h := range keys[min(len(keys), max(0, 4-len(selected))):] {
			delete(targets, h)
		}
	}
	for _, h := range selected {
		m := queue[h]
		row := targets[h]
		if row["cohort"] == "weekly_unknown" {
			continue
		}
		if row != nil && (row["cohort"] == "weekly_delta" || row["cohort"] == "weekly_hold") {
			row["research"] = m
			continue
		}
		if !vpnAdmissionTruthy(m["reasons"]) && row != nil {
			row["research"] = m
			continue
		}
		row = newTarget(h, "corporate_audit", "full", "corporate research queue")
		row["direct_reasons"] = m["reasons"]
		row["research"] = m
		targets[h] = row
	}
	for h, row := range targets {
		row["published_rule"] = row["cohort"] == "weekly_unknown" && published(h, row)
		if explicit(h, row) {
			holds[h] = true
			row["source"] = "manual hold review only"
			row["direct_reasons"] = []string{}
			if m := queue[h]; m != nil {
				row["research"] = m
			}
		} else if row["cohort"] == "weekly_delta" && r.Fresh && row["source"] != "retry omitted VPN shard" {
			row["direct_reasons"] = []string{"trusted_external_ru_feed"}
		} else if _, ok := row["direct_reasons"]; !ok {
			row["direct_reasons"] = []string{}
		}
		_, pending := r.Pending[h]
		if row["cohort"] != "weekly_unknown" && !pending && row["source"] != "U1/U2 revival" && row["source"] != "manual hold review only" && !vpnAdmissionTruthy(row["direct_reasons"]) && facts[h].Credited && !coreReason(h) {
			delete(targets, h)
		}
	}
	return vpnAdmissionResult{Targets: targets, Queue: queue, Facts: facts, Holds: holds}, nil
}
