package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	statePersistRef            = "refs/heads/automation/domain-verification-state"
	statePersistFile           = "data/domain-verification-state.json"
	stateRegistrationTimeout   = 45 * time.Second
	stateRegistrationBudgetSec = 360.0
)

var (
	stateOIDRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
	stateSHARe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func stateEmpty() map[string]any {
	return map[string]any{
		"schema_version": json.Number("1"),
		"domains":        map[string]any{},
	}
}

func statePublicIP(value string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return false
	}
	return addr.IsGlobalUnicast() && !addr.IsPrivate() && !addr.IsLoopback() &&
		!addr.IsLinkLocalUnicast() && !addr.IsLinkLocalMulticast() && !addr.IsMulticast() && !addr.IsUnspecified()
}

func stateReceiptIPs(cycles []any) []string {
	seen := map[string]bool{}
	for _, raw := range cycles {
		cycle := journalObject(raw)
		if cycle == nil {
			continue
		}
		asns := journalObject(cycle["asns"])
		for _, aRaw := range asns {
			a := journalObject(aRaw)
			if a == nil {
				continue
			}
			for _, k := range []string{"exit_ip", "ip"} {
				if ip, ok := a[k].(string); ok && statePublicIP(ip) {
					seen[ip] = true
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

func stateRowIPs(row map[string]any, key string) []string {
	if key == "" {
		key = "success_receipts"
	}
	cycles, _ := row[key].([]any)
	return stateReceiptIPs(cycles)
}

func stateDeepCopy(v map[string]any) (map[string]any, error) {
	raw, err := stateCodecCanonical(v)
	if err != nil {
		return nil, err
	}
	return stateParseRaw(raw)
}

// stateNormalizeRecoveryObservations migrates the pre-canonical recovery key
// while preserving any canonical observation already present for a host.
func stateNormalizeRecoveryObservations(state map[string]any) {
	legacyRaw, exists := state["recovery"]
	if !exists {
		return
	}
	legacy := journalObject(legacyRaw)
	observations := journalObject(state["recovery_observations"])
	if observations == nil {
		observations = map[string]any{}
		state["recovery_observations"] = observations
	}
	for host, record := range legacy {
		if _, exists := observations[host]; !exists {
			observations[host] = record
		}
	}
	delete(state, "recovery")
}

func stateValidateFull(state map[string]any) error {
	return stateValidateFullWithRegistryPath(state, "")
}

func stateValidateFullWithRegistryPath(state map[string]any, registryPath string) error {
	if err := vpnValidateBinding(state); err != nil {
		return err
	}
	if err := vpnLogicalStateValidate(state); err != nil {
		return err
	}
	if err := vpnHistoryValidateState(state); err != nil {
		return err
	}
	// Load at most once and only when parking receipts require validation.
	var registry *parkingRegistry
	// Validate parking receipts and scope on active domains and retirement archive.
	for _, sectionKey := range []string{"domains", "retirement_archive"} {
		sec := journalObject(state[sectionKey])
		for host, rawRow := range sec {
			row := journalObject(rawRow)
			if row == nil {
				continue
			}
			if pr, ok := row["parking_receipts"].([]any); ok && len(pr) > 0 {
				if registry == nil {
					path := registryPath
					if path == "" {
						var err error
						path, err = stateParkingRegistryPath()
						if err != nil {
							return err
						}
					}
					var err error
					registry, err = readParkingRegistry(path)
					if err != nil {
						return fmt.Errorf("load parking registry: %w", err)
					}
				}
				ips := stateReceiptIPs(pr)
				if !journalLifecycleEvidence("evidence-parking", map[string]any{"cycles": pr, "public_ips": toAnySlice(ips), "current": false}, registry) {
					return fmt.Errorf("invalid parking receipts for %s", host)
				}
			}
			if sc := journalObject(row["parking_scope"]); sc != nil {
				scopeHost := host
				if sectionKey == "retirement_archive" {
					scopeHost = journalString(row["domain"])
				}
				if !vpnValidHost(scopeHost) || (sectionKey == "domains" && row["domain"] != host) || !journalParkingScopeEvidence(scopeHost, journalString(row["cycle_key"]), vpnAdmissionText(row["last_run_id"]), sc) {
					return fmt.Errorf("invalid parking scope for %s", host)
				}
			}
		}
	}
	// Validate recovery entries if present.
	if rec := journalObject(state["recovery_observations"]); rec != nil {
		for host, raw := range rec {
			entry := journalObject(raw)
			if entry == nil {
				return fmt.Errorf("invalid recovery entry for %s", host)
			}
			if receipts, ok := entry["receipts"].([]any); ok && len(receipts) > 0 {
				ips := stateReceiptIPs(receipts)
				if !journalLifecycleEvidence("evidence-recovery", map[string]any{"cycles": receipts, "public_ips": toAnySlice(ips), "host": host}, nil) {
					return fmt.Errorf("invalid recovery receipts for %s", host)
				}
			}
		}
	}
	return nil
}

func stateParkingRegistryPath() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		path := filepath.Join(dir, journalParkingReg)
		if _, err := os.Stat(path); err == nil {
			return path, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("cannot locate %s", journalParkingReg)
		}
		dir = parent
	}
}

func toAnySlice(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

func stateParseTimeUTC(value string) (time.Time, error) {
	s := strings.ReplaceAll(value, "Z", "+00:00")
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.999999999-07:00"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid timestamp %q", value)
}

func stateOmittedTargets(report map[string]any) ([]map[string]any, error) {
	inc, ok := report["incomplete_shards"].([]any)
	if !ok || len(inc) == 0 {
		return []map[string]any{}, nil
	}
	out := []map[string]any{}
	seen := map[string]bool{}
	for _, rawShard := range inc {
		shard := journalObject(rawShard)
		if shard == nil {
			continue
		}
		targets, _ := shard["targets"].([]any)
		for _, rawT := range targets {
			t := journalObject(rawT)
			if t == nil {
				continue
			}
			h := journalString(t["host"])
			if h == "" || seen[h] {
				continue
			}
			seen[h] = true
			out = append(out, t)
		}
	}
	return out, nil
}

func statePublished(row map[string]any) bool {
	if row["source"] == "unknown_rotation" {
		return true
	}
	b, _ := row["published_rule"].(bool)
	return b
}

func stateRegistrationKey(row map[string]any) string {
	if statePublished(row) {
		return "registration_pending"
	}
	return "candidate_registration_pending"
}

func stateReclassifyLegacyBatch(domains map[string]any, skip map[string]bool, seeds, traffic map[string]bool) ([]string, error) {
	type cand struct {
		host string
		row  map[string]any
	}
	var cands []cand
	hosts := make([]string, 0, len(domains))
	for h := range domains {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		if skip[h] {
			continue
		}
		row := journalObject(domains[h])
		if row == nil {
			continue
		}
		status := journalString(row["quarantine_status"])
		if status == "promoted" || status == "excluded" || status == "evicted" {
			continue
		}
		isReadyPromo := status == "ready_for_promotion" && journalString(row["cycle_key"]) != ""
		regPending, _ := row["registration_pending"].(bool)
		isUnpub := !statePublished(row) && (regPending || status == "ready_for_unregistered_exclusion")
		if !isReadyPromo && !isUnpub {
			continue
		}
		cands = append(cands, cand{host: h, row: row})
	}
	if len(cands) == 0 {
		return nil, nil
	}
	var seedList, trafficList []string
	if seeds != nil {
		for s := range seeds {
			seedList = append(seedList, s)
		}
		sort.Strings(seedList)
	}
	if traffic != nil {
		for t := range traffic {
			trafficList = append(trafficList, t)
		}
		sort.Strings(trafficList)
	}
	var changed []string
	for _, c := range cands {
		q := map[string]any{
			"row":        c.row,
			"public_ips": toAnySlice(stateRowIPs(c.row, "success_receipts")),
		}
		if seeds != nil {
			q["seeds"] = toAnySlice(seedList)
		}
		if traffic != nil {
			q["traffic"] = toAnySlice(trafficList)
		}
		res := journalAdmissionRequest("evidence-legacy", q)
		updated, ok := res.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid legacy State result for %s", c.host)
		}
		// Normalize numbers via canonical roundtrip before comparing.
		uRaw, err := stateCodecCanonical(updated)
		if err != nil {
			return nil, err
		}
		uNorm, err := stateParseRaw(uRaw)
		if err != nil {
			return nil, err
		}
		oRaw, err := stateCodecCanonical(c.row)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(oRaw, uRaw) {
			domains[c.host] = uNorm
			changed = append(changed, c.host)
		}
	}
	return changed, nil
}

func stateCreditProjection(row map[string]any) map[string]any {
	if len(row) == 0 {
		return nil
	}
	keys := []string{"cycle_key", "last_week_key", "source", "rule_type", "published_rule", "last_run_id",
		"early_rehearsal", "consecutive_success_cycles", "consecutive_failure_cycles", "quarantine_status"}
	res := map[string]any{}
	for _, k := range keys {
		if v, ok := row[k]; ok {
			res[k] = v
		}
	}
	if ts := journalString(row["last_checked_at"]); ts != "" {
		if t, err := stateParseTimeUTC(ts); err == nil {
			res["last_checked_at"] = t.Format(time.RFC3339)
		}
	}
	if prev := journalObject(row["previous_daily_cycle"]); prev != nil {
		res["previous_daily_cycle"] = stateCreditProjection(prev)
	}
	return res
}

func stateParkingScopeHosts(domains map[string]any, missing, pending map[string]bool, day, run string) ([]string, error) {
	rows := map[string]vpnParkingScopeRow{}
	for host, raw := range domains {
		row := journalObject(raw)
		if row == nil || row["parking_shadow_only"] != true {
			continue
		}
		rows[host] = vpnParkingScopeRow{Status: row["quarantine_status"], Rule: row["rule_type"], Cycle: row["cycle_key"], Run: row["last_run_id"], HasScope: journalObject(row["parking_scope"]) != nil}
	}
	var missingHosts, pendingHosts []string
	for host, excluded := range missing {
		if excluded {
			missingHosts = append(missingHosts, host)
		}
	}
	for host, excluded := range pending {
		if excluded {
			pendingHosts = append(pendingHosts, host)
		}
	}
	return vpnParkingScopeSelect(vpnParkingScopeRequest{Day: day, Run: run, Limit: vpnLifecycleCap, Domains: rows, Missing: missingHosts, Pending: pendingHosts})
}

func stateUpdate(
	state map[string]any,
	report map[string]any,
	regBatch func(hosts []string, parkingScope bool, budget float64) map[string]map[string]any,
	retirementRegistry map[string]any,
	seeds, traffic map[string]bool,
	parkingRegistryPath string,
) (map[string]any, []string, error) {
	state, err := stateDeepCopy(state)
	if err != nil {
		return nil, nil, err
	}
	stateNormalizeRecoveryObservations(state)
	if err := stateValidateFullWithRegistryPath(state, parkingRegistryPath); err != nil {
		return nil, nil, err
	}
	missingList, err := stateOmittedTargets(report)
	if err != nil {
		return nil, nil, err
	}
	missingHosts := map[string]bool{}
	for _, m := range missingList {
		missingHosts[journalString(m["host"])] = true
	}
	cycleKey := journalString(report["cycle_key"])
	weekKey := journalString(report["week_key"])
	daily := cycleKey != ""
	domainsIn := journalObject(state["domains"])
	if !daily {
		for _, raw := range domainsIn {
			if row := journalObject(raw); row != nil && journalString(row["cycle_key"]) != "" {
				return nil, nil, fmt.Errorf("legacy report cannot update daily state")
			}
		}
	}
	dayStr := weekKey
	if daily {
		dayStr = cycleKey
	}
	dayTime, err := time.Parse("2006-01-02", dayStr)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid cycle/week date %q", dayStr)
	}
	if !daily && dayTime.Weekday() != time.Monday {
		return nil, nil, fmt.Errorf("week key must be Monday")
	}
	runID := vpnAdmissionText(report["source_run"])
	rawRows, _ := report["rows"].([]any)
	rows := make([]vpnAdmissionRow, 0, len(rawRows))
	for _, rr := range rawRows {
		if m := journalObject(rr); m != nil {
			rows = append(rows, m)
		}
	}
	out, err := stateDeepCopy(state)
	if err != nil {
		return nil, nil, err
	}
	outDomains := journalObject(out["domains"])
	if outDomains == nil {
		outDomains = map[string]any{}
		out["domains"] = outDomains
	}

	missingRows := make([]vpnAdmissionRow, len(missingList))
	for i, m := range missingList {
		missingRows[i] = m
	}
	beginPatch, err := vpnStateBegin(vpnStateBeginRequest{
		Day:     dayStr,
		Daily:   daily,
		Rows:    rows,
		Missing: missingRows,
		State:   out,
		Report:  report,
	})
	if err != nil {
		return nil, nil, err
	}
	for k, v := range beginPatch {
		if v == nil {
			delete(out, k)
		} else {
			out[k] = v
		}
	}
	// Normalize out after beginPatch so numbers are json.Number.
	out, err = stateDeepCopy(out)
	if err != nil {
		return nil, nil, err
	}
	outDomains = journalObject(out["domains"])

	pendingMap := map[string]bool{}
	if daily {
		for h := range journalObject(out["vpn_pending"]) {
			pendingMap[h] = true
		}
	}
	changed := []string{}
	changedSet := map[string]bool{}
	addChanged := func(h string) {
		if !changedSet[h] {
			changedSet[h] = true
			changed = append(changed, h)
		}
	}

	// Reclassify legacy rows before fresh observations when starting a new daily cycle.
	prevDailyCycle := journalString(journalObject(state["daily_plan"])["cycle_key"])
	if daily && prevDailyCycle != dayStr {
		skip := map[string]bool{}
		for h := range missingHosts {
			skip[h] = true
		}
		for h := range pendingMap {
			skip[h] = true
		}
		migrated, err := stateReclassifyLegacyBatch(outDomains, skip, seeds, traffic)
		if err != nil {
			return nil, nil, err
		}
		for _, h := range migrated {
			addChanged(h)
		}
	}

	// Build admission request.
	reportKeys := []string{"schema_version", "event", "full_weekly_run", "errors", "skipped", "targets",
		"utls_complete", "source_run", "source_sha", "cycle_key", "week_key", "evidence_contract", "plan_sha256", "rotation_days"}
	projReport := vpnAdmissionRow{}
	for _, k := range reportKeys {
		if v, ok := report[k]; ok {
			projReport[k] = v
		}
	}
	projReport["source_run"] = runID

	rowKeys := []string{"host", "cohort", "rule_type", "asn_verdicts", "utls_complete", "last_checked_at",
		"published_rule", "contradictory", "retirement_operation_id", "cycle_evidence", "verdict", "direct_reasons", "research", "core_snapshot"}
	projRows := make([]vpnAdmissionRow, len(rows))
	priorMap := map[string]vpnAdmissionRow{}
	for i, r := range rows {
		pr := vpnAdmissionRow{}
		for _, k := range rowKeys {
			if v, ok := r[k]; ok {
				pr[k] = v
			}
		}
		projRows[i] = pr
		h := journalString(r["host"])
		if existing := journalObject(outDomains[h]); existing != nil {
			priorMap[h] = stateCreditProjection(existing)
		} else {
			priorMap[h] = nil
		}
	}

	sourceMap := map[string]string{
		"weekly_unknown":  "unknown_rotation",
		"weekly_delta":    "external_candidate",
		"weekly_hold":     "external_candidate",
		"corporate_audit": "corporate_audit",
		vpnMonitorCohort:  vpnMonitorCohort,
	}

	recoveryReqs := map[string]vpnRecoveryRecordRequest{}
	archiveReqs := map[string]vpnMonitorArchiveRequest{}
	observeReqs := map[string]vpnObserveRequest{}

	var seedList, trafficList any
	if seeds != nil {
		sl := make([]string, 0, len(seeds))
		for s := range seeds {
			sl = append(sl, s)
		}
		sort.Strings(sl)
		seedList = toAnySlice(sl)
	}
	if traffic != nil {
		tl := make([]string, 0, len(traffic))
		for t := range traffic {
			tl = append(tl, t)
		}
		sort.Strings(tl)
		trafficList = toAnySlice(tl)
	}

	for i, r := range rows {
		host := journalString(r["host"])
		cohort := journalString(r["cohort"])
		if cohort == vpnRecoveryCohort {
			if retirementRegistry == nil {
				return nil, nil, fmt.Errorf("recovery requires checked-in registry")
			}
			regDomains := journalObject(retirementRegistry["domains"])
			entry := journalObject(regDomains[host])
			if entry == nil {
				return nil, nil, fmt.Errorf("recovery host missing from retirement registry: %s", host)
			}
			prevRec := journalObject(journalObject(out["recovery_observations"])[host])
			cycles := []any{map[string]any{"asns": r["cycle_evidence"]}}
			if prevRec != nil {
				if pr, ok := prevRec["receipts"].([]any); ok {
					cycles = append(cycles, pr...)
				}
			}
			oid := journalString(entry["operation_id"])
			_, alreadyApplied := journalObject(out["recovery_applied"])[oid]
			var seedStrs, trafficStrs []string
			for s := range seeds {
				seedStrs = append(seedStrs, s)
			}
			sort.Strings(seedStrs)
			for t := range traffic {
				trafficStrs = append(trafficStrs, t)
			}
			sort.Strings(trafficStrs)
			recoveryReqs[host] = vpnRecoveryRecordRequest{
				Host:      host,
				Entry:     entry,
				Domain:    journalObject(outDomains[host]),
				Prior:     prevRec,
				Applied:   alreadyApplied,
				Report:    projReport,
				Row:       projRows[i],
				PublicIPs: stateReceiptIPs(cycles),
				Seeds:     seedStrs,
				Traffic:   trafficStrs,
			}
			continue
		}
		if cohort == vpnMonitorCohort {
			origin := journalObject(outDomains[host])
			if origin != nil {
				qs := journalString(origin["quarantine_status"])
				degraded := false
				for _, v := range journalObject(r["asn_verdicts"]) {
					if v == "VPN_EXIT_DEGRADED" {
						degraded = true
					}
				}
				if (qs == "excluded" || qs == "promoted") && !degraded {
					var regEntry vpnAdmissionRow
					if retirementRegistry != nil {
						regEntry = journalObject(journalObject(retirementRegistry["domains"])[host])
					}
					oid := journalString(origin["retirement_operation_id"])
					var applied vpnAdmissionRow
					if oid != "" {
						applied = journalObject(journalObject(out["recovery_applied"])[oid])
					}
					exists := false
					if qs == "excluded" && oid != "" {
						_, exists = journalObject(out["retirement_archive"])[oid]
					} else if qs == "promoted" {
						if ac := journalString(origin["applied_commit"]); ac != "" {
							_, exists = journalObject(out["promotion_archive"])[ac]
						}
					}
					archiveReqs[host] = vpnMonitorArchiveRequest{
						Host:    host,
						Row:     origin,
						Entry:   regEntry,
						Applied: applied,
						Day:     dayStr,
						Exists:  exists,
					}
				}
			}
		}
		src, ok := sourceMap[cohort]
		if !ok {
			continue
		}
		tsStr := journalString(r["last_checked_at"])
		checkedTime, tsErr := stateParseTimeUTC(tsStr)
		if tsErr != nil {
			continue
		}
		origin := journalObject(outDomains[host])
		var research vpnAdmissionRow
		if rq := journalObject(journalObject(report["research_queue"])[host]); rq != nil {
			research = rq
		} else if rq := journalObject(journalObject(state["research_queue"])[host]); rq != nil {
			research = rq
		} else if rq := journalObject(r["research"]); rq != nil {
			research = rq
		}
		var researchList []vpnAdmissionRow
		if research != nil {
			researchList = append(researchList, research)
		}
		for _, pObj := range []any{journalObject(state["scheduler_first_observation"])[host], journalObject(out["scheduler_first_observation"])[host]} {
			if pm := journalObject(pObj); pm != nil {
				researchList = append(researchList, pm)
			}
		}
		histReq := vpnHistoryRequest{
			Row:      origin,
			Research: researchList,
			Checked:  checkedTime.Format(time.RFC3339),
			Source:   src,
		}
		cycles := []any{map[string]any{"asns": r["cycle_evidence"]}}
		for _, snap := range []map[string]any{origin, journalObject(origin["previous_daily_cycle"])} {
			if snap == nil {
				continue
			}
			for _, k := range []string{"success_receipts", "parking_receipts"} {
				if list, ok := snap[k].([]any); ok {
					cycles = append(cycles, list...)
				}
			}
		}
		obsRow := vpnAdmissionRow{}
		for _, k := range []string{"host", "rule_type", "published_rule", "cohort", "asn_verdicts", "contradictory",
			"cycle_evidence", "direct_reasons", "research", "core_snapshot", "manual_hold"} {
			if v, ok := r[k]; ok {
				obsRow[k] = v
			}
		}
		priorObs := origin
		if priorObs == nil {
			priorObs = vpnAdmissionRow{}
		}
		observeReqs[host] = vpnObserveRequest{
			Row:           obsRow,
			Prior:         priorObs,
			Checked:       checkedTime.Format(time.RFC3339),
			History:       histReq,
			PublicAllowed: stateReceiptIPs(cycles),
			ActiveChild:   parkingHasActiveChild(host, nil, outDomains),
		}
	}

	transitions, err := vpnStateTransitions(vpnStateTransitionsRequest{
		Admission: vpnStateAdmitRequest{
			Report:   projReport,
			Rows:     projRows,
			Missing:  missingRows,
			HasDaily: daily,
			Prior:    priorMap,
		},
		Recovery: recoveryReqs,
		Archive:  archiveReqs,
		Registry: parkingRegistryPath,
		Observe:  observeReqs,
		Seeds:    seedList,
		Traffic:  trafficList,
	})
	if err != nil {
		return nil, nil, err
	}
	if len(transitions) != len(rows) {
		return nil, nil, fmt.Errorf("invalid VPN State admission result")
	}

	credited := false
	vpnPendingObj := journalObject(out["vpn_pending"])
	for i, tr := range transitions {
		host := journalString(rows[i]["host"])
		switch tr.Admission.Action {
		case "recover":
			if tr.Recovery != nil {
				recMap := journalObject(out["recovery_observations"])
				if recMap == nil {
					recMap = map[string]any{}
					out["recovery_observations"] = recMap
				}
				recMap[host] = tr.Recovery
				delete(vpnPendingObj, host)
				delete(pendingMap, host)
				addChanged(host)
			}
		case "skip":
			continue
		case "archive_observe", "observe":
			if tr.Row == nil || journalString(tr.Row["domain"]) != host {
				return nil, nil, fmt.Errorf("invalid VPN observation result for %s", host)
			}
			if tr.Admission.Action == "archive_observe" {
				origin := journalObject(outDomains[host])
				if tr.Archive == "retirement" {
					oid := journalString(origin["retirement_operation_id"])
					arch := journalObject(out["retirement_archive"])
					if arch == nil {
						arch = map[string]any{}
						out["retirement_archive"] = arch
					}
					arch[oid] = origin
				} else if tr.Archive == "promotion" {
					ac := journalString(origin["applied_commit"])
					arch := journalObject(out["promotion_archive"])
					if arch == nil {
						arch = map[string]any{}
						out["promotion_archive"] = arch
					}
					arch[ac] = origin
				} else {
					return nil, nil, fmt.Errorf("monitor cannot reopen incomplete terminal generation")
				}
			}
			outDomains[host] = tr.Row
			delete(vpnPendingObj, host)
			delete(pendingMap, host)
			credited = true
			addChanged(host)
		default:
			return nil, nil, fmt.Errorf("invalid transition action %q", tr.Admission.Action)
		}
	}

	// Normalize out after applying transitions.
	out, err = stateDeepCopy(out)
	if err != nil {
		return nil, nil, err
	}
	outDomains = journalObject(out["domains"])

	if credited {
		skip := map[string]bool{}
		for h := range missingHosts {
			skip[h] = true
		}
		for h := range pendingMap {
			skip[h] = true
		}
		migrated, err := stateReclassifyLegacyBatch(outDomains, skip, seeds, traffic)
		if err != nil {
			return nil, nil, err
		}
		for _, h := range migrated {
			addChanged(h)
		}
	}

	// Registration scheduling.
	regFields := []string{"source", "published_rule", "cycle_key", "last_week_key", "registration_retry",
		"registration_pending", "candidate_registration_pending", "consecutive_failure_cycles", "quarantine_status"}
	schedDomains := map[string]vpnAdmissionRow{}
	if credited {
		for h, raw := range outDomains {
			row := journalObject(raw)
			if row == nil {
				continue
			}
			proj := vpnAdmissionRow{}
			for _, k := range regFields {
				if v, ok := row[k]; ok {
					proj[k] = v
				}
			}
			schedDomains[h] = proj
		}
	}
	missingSorted := make([]string, 0, len(missingHosts))
	for h := range missingHosts {
		missingSorted = append(missingSorted, h)
	}
	sort.Strings(missingSorted)
	pendingSorted := make([]string, 0, len(pendingMap))
	for h := range pendingMap {
		pendingSorted = append(pendingSorted, h)
	}
	sort.Strings(pendingSorted)

	schedRes, err := vpnStateRegistrationSchedule(vpnStateRegistrationPlan{
		Day:       dayStr,
		Daily:     daily,
		Credited:  credited,
		LastCycle: journalString(out["last_registration_cycle"]),
		Domains:   schedDomains,
		Missing:   missingSorted,
		Pending:   pendingSorted,
	})
	if err != nil {
		return nil, nil, err
	}

	applyReg := func(results map[string]map[string]any, scope bool) error {
		if len(results) == 0 {
			return nil
		}
		rowsSub := map[string]vpnAdmissionRow{}
		resSub := map[string]vpnAdmissionRow{}
		for h, res := range results {
			if row := journalObject(outDomains[h]); row != nil {
				rowsSub[h] = row
				resSub[h] = res
			}
		}
		retryMap := map[string]vpnAdmissionRow{}
		if daily {
			for k, m := range schedRes.Retry {
				rm := vpnAdmissionRow{}
				for rk, rv := range m {
					rm[rk] = rv
				}
				retryMap[k] = rm
			}
		}
		patches, err := vpnRegistrationApply(vpnRegistrationApplyRequest{
			Day:     dayStr,
			Run:     runID,
			Daily:   daily,
			Scope:   scope,
			Rows:    rowsSub,
			Results: resSub,
			Retry:   retryMap,
		})
		if err != nil {
			return err
		}
		for host, patch := range patches {
			row := journalObject(outDomains[host])
			if !scope {
				delete(row, "registration_retry")
			}
			for k, v := range patch {
				row[k] = v
			}
			addChanged(host)
		}
		return nil
	}

	start := time.Now()
	budgetDur := time.Duration(stateRegistrationBudgetSec * float64(time.Second))
	if regBatch != nil && len(schedRes.Due) > 0 {
		rem := budgetDur - time.Since(start)
		if rem >= stateRegistrationTimeout+2*time.Second {
			if daily {
				out["last_registration_cycle"] = dayStr
			}
			res := regBatch(schedRes.Due, false, rem.Seconds())
			filtered := map[string]map[string]any{}
			for _, h := range schedRes.Due {
				if v, ok := res[h]; ok {
					filtered[h] = v
				}
			}
			if err := applyReg(filtered, false); err != nil {
				return nil, nil, err
			}
		}
	}
	if daily && regBatch != nil && report["event"] == "schedule" {
		rem := budgetDur - time.Since(start)
		if rem >= stateRegistrationTimeout+2*time.Second {
			scopeHosts, err := stateParkingScopeHosts(outDomains, missingHosts, pendingMap, dayStr, runID)
			if err != nil {
				return nil, nil, fmt.Errorf("select parking scope hosts: %w", err)
			}
			if len(scopeHosts) > 0 {
				res := regBatch(scopeHosts, true, rem.Seconds())
				filtered := map[string]map[string]any{}
				for _, h := range scopeHosts {
					if v, ok := res[h]; ok {
						filtered[h] = v
					}
				}
				if err := applyReg(filtered, true); err != nil {
					return nil, nil, err
				}
			}
		}
	}

	if credited {
		for host, raw := range outDomains {
			row := journalObject(raw)
			if row == nil {
				continue
			}
			if _, ok := row["first_seen_at"]; !ok {
				rq := journalObject(journalObject(out["research_queue"])[host])
				meta := vpnHistoryOrigin(row, rq, "", nil)
				for k, v := range meta {
					row[k] = v
				}
			}
		}
	}

	_, hasReportRQ := report["research_queue"]
	_, hasOutRQ := out["research_queue"]
	dailyPlanChanged := daily && !reflect.DeepEqual(out["daily_plan"], state["daily_plan"])
	updateQueue := (len(changed) > 0 || dailyPlanChanged) && (hasReportRQ || hasOutRQ)

	out, err = stateDeepCopy(out)
	if err != nil {
		return nil, nil, err
	}
	outDomainsFinish := map[string]vpnAdmissionRow{}
	for h, raw := range journalObject(out["domains"]) {
		if m := journalObject(raw); m != nil {
			outDomainsFinish[h] = m
		}
	}
	queueVal, hasQueueVal := report["research_queue"]
	if !hasQueueVal {
		queueVal, hasQueueVal = out["research_queue"]
	}
	firstVal, hasFirstVal := report["scheduler_first_observation"]
	if !hasFirstVal {
		firstVal, hasFirstVal = out["scheduler_first_observation"]
	}
	finishPatch, err := vpnStateFinish(vpnStateFinishRequest{
		Queue:       queueVal,
		HasQueue:    hasQueueVal,
		Domains:     outDomainsFinish,
		First:       firstVal,
		HasFirst:    hasFirstVal,
		Daily:       daily,
		Changed:     len(changed) > 0,
		UpdateQueue: updateQueue,
	})
	if err != nil {
		return nil, nil, err
	}
	for k, v := range finishPatch {
		if v == nil {
			delete(out, k)
		} else {
			out[k] = v
		}
	}
	out, err = stateDeepCopy(out)
	if err != nil {
		return nil, nil, err
	}
	if err := stateValidateFullWithRegistryPath(out, parkingRegistryPath); err != nil {
		return nil, nil, err
	}
	return out, changed, nil
}

func stateQueueSummary(state map[string]any) string {
	return fmt.Sprintf("scheduler_seen: %d / 4000; vpn_pending: %d / 4000", len(journalObject(state["scheduler_seen"])), len(journalObject(state["vpn_pending"])))
}

func stateReportText(state map[string]any, changed []string) string {
	lines := []string{
		"# Daily domain verification quarantine",
		"",
		"Evidence only \u2014 no routing rules or exclusions have been changed.",
		"",
		stateQueueSummary(state),
		"",
		"| Domain | Source | Status | Success cycles | Failure cycles | Decision |",
		"|---|---|---|---:|---:|---|",
	}
	if len(changed) == 0 {
		lines = append(lines, "| \u2014 | \u2014 | No new cycles (idempotent) | \u2014 | \u2014 | \u2014 |")
	}
	domains := journalObject(state["domains"])
	sortedChanged := append([]string(nil), changed...)
	sort.Strings(sortedChanged)
	for _, host := range sortedChanged {
		r := journalObject(domains[host])
		regNote := ""
		if b, _ := r[stateRegistrationKey(r)].(bool); b {
			regNote = " (registration queued)"
		}
		lines = append(lines, fmt.Sprintf("| %s | %s | %s | %v | %v | %s%s |",
			host, journalString(r["source"]), journalString(r["last_status"]),
			r["consecutive_success_cycles"], r["consecutive_failure_cycles"],
			journalString(r["quarantine_status"]), regNote))
	}
	lines = append(lines, "", "## Manual-only removal review")
	manual := []string{}
	for _, host := range sortedChanged {
		r := journalObject(domains[host])
		if b, _ := r["manual_removal_review"].(bool); b {
			manual = append(manual, fmt.Sprintf("- %s: %s (no automatic exclusion)", host, journalString(r["last_status"])))
		}
	}
	if len(manual) == 0 {
		manual = []string{"None"}
	}
	lines = append(lines, manual...)
	deferred := 0
	for _, raw := range domains {
		if r := journalObject(raw); r != nil {
			if b, _ := r[stateRegistrationKey(r)].(bool); b {
				deferred++
			}
		}
	}
	lines = append(lines, "", fmt.Sprintf("Deferred registration checks: %d", deferred))
	return strings.Join(lines, "\n") + "\n"
}

func statePersistReportIdentity(reportPath, mode string, requireCurrent bool) (map[string]any, map[string]any, error) {
	raw, err := os.ReadFile(reportPath)
	if err != nil {
		return nil, nil, err
	}
	report, err := stateParseRaw(raw)
	if err != nil {
		return nil, nil, err
	}
	keys := []string{"event", "full_weekly_run", "source_run", "source_attempt", "source_sha",
		"evidence_contract", "canary_required", "tls_trust_store_required", "targets",
		"batch_count", "state_tip", "cycle_key", "week_key", "plan_sha256", "errors",
		"skipped", "complete", "utls_complete", "incomplete_shards", "status"}
	projected := map[string]any{}
	for _, k := range keys {
		if v, ok := report[k]; ok {
			projected[k] = v
		}
	}
	if inc, ok := report["incomplete_shards"].([]any); ok && len(inc) > 0 {
		if rows, ok := report["rows"].([]any); ok {
			pRows := make([]any, len(rows))
			for i, rr := range rows {
				if m := journalObject(rr); m != nil {
					pRows[i] = map[string]any{"host": m["host"]}
				} else {
					pRows[i] = rr
				}
			}
			projected["rows"] = pRows
		}
	}
	sum := sha256.Sum256(raw)
	id, err := vpnPersistIdentity(projected, hex.EncodeToString(sum[:]), mode, requireCurrent)
	if err != nil {
		return nil, nil, err
	}
	return report, id, nil
}

func statePersistSnapshot(base string, report map[string]any, reservedEvidence bool) (map[string]any, *string, error) {
	_, checkTip := report["state_tip"]
	var expected *string
	if checkTip {
		if reservedEvidence {
			tip := os.Getenv("VPN_RESERVED_STATE_TIP")
			if !stateOIDRe.MatchString(tip) {
				return nil, nil, fmt.Errorf("missing reserved State tip")
			}
			expected = &tip
		} else if s := journalString(report["state_tip"]); s != "" {
			expected = &s
		}
	}
	parent := ""
	if reservedEvidence {
		if s := journalString(report["state_tip"]); s != "" {
			parent = s
		} else {
			parent = base
		}
	}
	snap, err := stateTransactionRead(journalGitCommand, stateTransactionRequest{
		Base:           base,
		Tip:            expected,
		CheckTip:       checkTip,
		ReservedParent: parent,
	})
	if err != nil {
		return nil, nil, err
	}
	if len(snap.Data) == 0 {
		return stateEmpty(), snap.Tip, nil
	}
	st, err := stateReadLogical(snap.Data)
	if err != nil {
		return nil, nil, err
	}
	return st, snap.Tip, nil
}

func statePersistVerifyReservedEvidence(previous, report map[string]any) error {
	missing, err := stateOmittedTargets(report)
	if err != nil {
		return err
	}
	missingAny := make([]any, len(missing))
	for i, m := range missing {
		missingAny[i] = m
	}
	return vpnVerifyBinding(previous, report, missingAny)
}

func readOptionalRetirementRegistry[T any](path string, parse func([]byte) (T, error)) (T, error) {
	var zero T
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return zero, nil
	}
	if err != nil {
		return zero, fmt.Errorf("load retirement registry: %w", err)
	}
	registry, err := parse(raw)
	if err != nil {
		return zero, fmt.Errorf("parse retirement registry: %w", err)
	}
	return registry, nil
}

func statePersistRunRegBatch(hosts []string, parkingScope bool, budgetSec float64) map[string]map[string]any {
	return statePersistRunRegBatchCounted(hosts, parkingScope, budgetSec, nil)
}

func statePersistRunRegBatchCounted(hosts []string, parkingScope bool, budgetSec float64, counters *corpOpCounters) map[string]map[string]any {
	out := map[string]map[string]any{}
	if len(hosts) == 0 {
		return out
	}
	if budgetSec > stateRegistrationBudgetSec {
		budgetSec = stateRegistrationBudgetSec
	}
	if budgetSec < 1 {
		budgetSec = 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(budgetSec*float64(time.Second)))
	defer cancel()
	pslRes, err := registrationPSLResolve(hosts)
	if err != nil {
		for _, h := range hosts {
			out[h] = map[string]any{"status": "inconclusive", "reason": "registration_psl_error"}
		}
		return out
	}
	targets := make([]registrationTarget, 0, len(hosts))
	for _, h := range hosts {
		root := ""
		if rec, ok := pslRes[h]; ok && rec.Root != nil {
			root = *rec.Root
		}
		targets = append(targets, registrationTarget{Host: h, Root: root})
	}
	reg := newRegistrationRegistry()
	rows := reg.run(ctx, "batch", registrationRequest{
		Targets:         targets,
		Budget:          budgetSec,
		DomainTimeout:   45,
		RequireRegistry: parkingScope,
	})
	if counters != nil {
		for key, count := range reg.counts {
			counters.Add(key, int64(count))
		}
	}
	for h, row := range rows {
		out[h] = map[string]any(row)
	}
	return out
}

func statePersistCLICommand(args []string) error {
	if len(args) < 4 {
		return fmt.Errorf("usage: state-persist prepare|push <report> <state> <receipt> [--summary <path>] [--research-only|--reserve|--reserved-evidence]")
	}
	mode := args[0]
	if mode != "prepare" && mode != "push" {
		return fmt.Errorf("state-persist mode must be prepare or push")
	}
	var pos []string
	var summaryPath string
	researchOnly, reserve, reservedEvidence := false, false, false
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--summary":
			if i+1 >= len(args) {
				return fmt.Errorf("--summary requires a path")
			}
			i++
			summaryPath = args[i]
		case "--research-only":
			researchOnly = true
		case "--reserve":
			reserve = true
		case "--reserved-evidence":
			reservedEvidence = true
		default:
			pos = append(pos, args[i])
		}
	}
	if len(pos) != 3 {
		return fmt.Errorf("state-persist requires <report> <state> <receipt>")
	}
	flagCount := 0
	if researchOnly {
		flagCount++
	}
	if reserve {
		flagCount++
	}
	if reservedEvidence {
		flagCount++
	}
	if flagCount > 1 {
		return fmt.Errorf("--research-only, --reserve, and --reserved-evidence are mutually exclusive")
	}
	reportPath, stateOutPath, receiptPath := pos[0], pos[1], pos[2]
	idMode := "report"
	if reserve {
		idMode = "reservation"
	} else if researchOnly {
		idMode = "research"
	}

	report, identity, err := statePersistReportIdentity(reportPath, idMode, true)
	if err != nil {
		return err
	}
	base := journalString(identity["base"])

	if mode == "prepare" {
		if summaryPath == "" {
			return fmt.Errorf("prepare requires --summary")
		}
		previous, tip, err := statePersistSnapshot(base, report, reservedEvidence)
		if err != nil {
			return err
		}
		if reservedEvidence {
			if err := statePersistVerifyReservedEvidence(previous, report); err != nil {
				return err
			}
		}
		if researchOnly || reserve {
			today := any(nil)
			if reserve {
				today = time.Now().UTC()
			}
			nextState, err := vpnResearchBacklog(previous, report, reserve, identity["plan_sha256"], today)
			if err != nil {
				return err
			}
			nextState, err = stateDeepCopy(nextState)
			if err != nil {
				return err
			}
			if err := stateValidateFull(nextState); err != nil {
				return err
			}
			outBytes, err := stateSerializeConfigured(nextState)
			if err != nil {
				return err
			}
			if err := os.WriteFile(stateOutPath, outBytes, 0644); err != nil {
				return err
			}
			summary := "# Research-only backlog\n\nNo VPN evidence or verdicts; current-cycle marker unchanged.\n"
			if reserve {
				summary = "# Durable VPN plan binding and backlog\n\nNo VPN evidence or verdicts; no daily quota.\n"
			}
			summary += "\n" + stateQueueSummary(nextState) + "\n"
			if err := os.WriteFile(summaryPath, []byte(summary), 0644); err != nil {
				return err
			}
			prevCanon, _ := stateCodecCanonical(previous)
			nextCanon, _ := stateCodecCanonical(nextState)
			changedInt := 0
			if !bytes.Equal(prevCanon, nextCanon) {
				changedInt = 1
			}
			outSum := sha256.Sum256(outBytes)
			rcpt := map[string]any{}
			for k, v := range identity {
				rcpt[k] = v
			}
			if reserve {
				rcpt["reserved_at"] = today.(time.Time).Format(time.RFC3339Nano)
			}
			rcpt["tip"] = tip
			rcpt["sha256"] = hex.EncodeToString(outSum[:])
			rcpt["changed"] = changedInt
			rcptBytes, _ := json.Marshal(rcpt)
			return os.WriteFile(receiptPath, append(rcptBytes, '\n'), 0644)
		}

		// Full evidence prepare.
		seeds, err := loadCorporateSeedSet("data/corporate_discovery_seeds.tsv")
		if err != nil {
			return err
		}
		traffic, err := loadTrafficCandidateSet(".")
		if err != nil {
			return err
		}
		retReg, err := readOptionalRetirementRegistry("data/retired-domains.json", stateParseRaw)
		if err != nil {
			return err
		}
		counters := newCorpOpCounters()
		regBatch := func(hosts []string, parkingScope bool, budget float64) map[string]map[string]any {
			return statePersistRunRegBatchCounted(hosts, parkingScope, budget, counters)
		}
		nextState, changed, err := stateUpdate(previous, report, regBatch, retReg, seeds, traffic, "data/parking-fingerprints.json")
		if err != nil {
			return err
		}
		outBytes, err := stateSerializeConfigured(nextState)
		if err != nil {
			return err
		}
		if err := os.WriteFile(stateOutPath, outBytes, 0644); err != nil {
			return err
		}
		if err := os.WriteFile(summaryPath, []byte(stateReportText(nextState, changed)), 0644); err != nil {
			return err
		}
		parsedOut, _ := stateParseRaw(outBytes)
		qReport := map[string]any{
			"schema_version":             1,
			"cycle":                      identity["cycle"],
			"source_run":                 identity["run"],
			"source_attempt":             identity["attempt"],
			"source_sha":                 identity["base"],
			"operation_counts":           counters.Snapshot(),
			"changed_domains":            len(changed),
			"deferred_queue_age_days":    report["deferred_queue_age_days"],
			"deferred_queue_age_missing": report["deferred_queue_age_missing"],
			"state_storage_version":      parsedOut["schema_version"],
			"state_bytes":                len(outBytes),
		}
		qBytes, _ := json.Marshal(qReport)
		qPath := filepath.Join(filepath.Dir(stateOutPath), "weekly-quarantine-report.json")
		if err := os.WriteFile(qPath, append(qBytes, '\n'), 0644); err != nil {
			return err
		}
		prevCanon, _ := stateCodecCanonical(previous)
		nextCanon, _ := stateCodecCanonical(nextState)
		changedInt := 0
		if !bytes.Equal(prevCanon, nextCanon) {
			changedInt = len(changed)
			if changedInt < 1 {
				changedInt = 1
			}
		}
		outSum := sha256.Sum256(outBytes)
		rcpt := map[string]any{}
		for k, v := range identity {
			rcpt[k] = v
		}
		rcpt["tip"] = tip
		rcpt["sha256"] = hex.EncodeToString(outSum[:])
		rcpt["changed"] = changedInt
		rcptBytes, _ := json.Marshal(rcpt)
		if err := os.WriteFile(receiptPath, append(rcptBytes, '\n'), 0644); err != nil {
			return err
		}
		domains := journalObject(nextState["domains"])
		fmt.Printf("Quarantine: %d newly recorded cycles; %d tracked\n", len(changed), len(domains))
		return nil
	}

	// Push mode.
	rawProof, err := os.ReadFile(receiptPath)
	if err != nil {
		return err
	}
	proofSum := sha256.Sum256(rawProof)
	if os.Getenv("STATE_RECEIPT_SHA256") != hex.EncodeToString(proofSum[:]) {
		return fmt.Errorf("prepared state receipt digest mismatch")
	}
	proof, err := stateParseRaw(rawProof)
	if err != nil {
		return err
	}
	rawData, err := os.ReadFile(stateOutPath)
	if err != nil {
		return err
	}
	candidate, err := stateReadLogical(rawData)
	if err != nil {
		return err
	}
	parsedData, err := stateParseRaw(rawData)
	if err != nil {
		return err
	}
	cfgVer, err := stateConfiguredStorage(candidate)
	if err != nil {
		return err
	}
	if parsedData["schema_version"] != json.Number(fmt.Sprint(cfgVer)) {
		return fmt.Errorf("prepared State storage configuration changed")
	}
	dataSum := sha256.Sum256(rawData)
	dataSHA := hex.EncodeToString(dataSum[:])
	var reservedAt time.Time
	if reserve {
		stamp, ok := proof["reserved_at"].(string)
		reservedAt, err = time.Parse(time.RFC3339Nano, stamp)
		if !ok || err != nil {
			return fmt.Errorf("invalid reservation timestamp")
		}
		delete(proof, "reserved_at")
	}
	if err := vpnPersistProof(proof, identity, dataSHA); err != nil {
		return err
	}
	previous, tip, err := statePersistSnapshot(base, report, reservedEvidence)
	if err != nil {
		return err
	}
	var proofTip *string
	if s := journalString(proof["tip"]); s != "" {
		proofTip = &s
	}
	if !stateSameTip(proofTip, tip) {
		return fmt.Errorf("state changed before push")
	}
	if reservedEvidence {
		if err := statePersistVerifyReservedEvidence(previous, report); err != nil {
			return err
		}
	}
	candCanon, _ := stateCodecCanonical(candidate)
	prevCanon, _ := stateCodecCanonical(previous)
	if reserve {
		exp, err := vpnResearchBacklog(previous, report, true, identity["plan_sha256"], reservedAt)
		if err != nil {
			return err
		}
		expCanon, _ := stateCodecCanonical(exp)
		if !bytes.Equal(candCanon, expCanon) {
			return fmt.Errorf("reserved State changed outside bound plan and backlog")
		}
	}
	if researchOnly {
		exp, err := vpnResearchBacklog(previous, report, false, nil, nil)
		if err != nil {
			return err
		}
		expCanon, _ := stateCodecCanonical(exp)
		if !bytes.Equal(candCanon, expCanon) {
			return fmt.Errorf("research-only State changed outside the bound backlog")
		}
	}
	proofChanged := vpnPersistTruthy(proof["changed"])
	if proofChanged != (!bytes.Equal(candCanon, prevCanon)) {
		return fmt.Errorf("state receipt change flag mismatch")
	}
	commitPtr, err := stateTransactionPush(journalGitCommand, stateTransactionRequest{
		Base:    base,
		Tip:     tip,
		Changed: proofChanged,
		SHA:     dataSHA,
		Data:    rawData,
	})
	if err != nil {
		return err
	}
	commit := ""
	if commitPtr != nil {
		commit = *commitPtr
	}
	if proofChanged {
		fmt.Println("Persisted quarantine commit " + commit)
	}
	if reserve {
		if !stateOIDRe.MatchString(commit) {
			return fmt.Errorf("reservation did not produce a durable State tip")
		}
		if ghOut := os.Getenv("GITHUB_OUTPUT"); ghOut != "" {
			f, err := os.OpenFile(ghOut, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
			if err != nil {
				return err
			}
			_, wErr := fmt.Fprintf(f, "state_tip=%s\n", commit)
			cErr := f.Close()
			if wErr != nil {
				return wErr
			}
			if cErr != nil {
				return cErr
			}
		}
	}
	return nil
}

func loadCorporateSeedSet(path string) (map[string]bool, error) {
	rows, err := corpLoadSeeds(path)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, r := range rows {
		out[r[1]] = true
	}
	return out, nil
}

func loadTrafficCandidateSet(root string) (map[string]bool, error) {
	candidates, err := vpnTrafficCandidates(filepath.Join(root, "data", "auto-direct-traffic-candidates.tsv"))
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(candidates))
	for host := range candidates {
		out[host] = true
	}
	return out, nil
}

// p03StateReplayCommand replays the complete pinned schema-2 snapshot in an isolated mirror.
func p03StateReplayCommand(args []string) error {
	if len(args) != 3 {
		return fmt.Errorf("usage: p03-state-replay <work-dir> <base-sha> <state-tip>")
	}
	work, base, tip := args[0], args[1], args[2]
	rawState, err := journalGitCommand(nil, nil, stateCodecMax, "show", tip+":"+statePersistFile)
	if err != nil {
		return err
	}
	state, err := stateReadLogical(rawState)
	if err != nil {
		return err
	}
	if err := stateValidateFull(state); err != nil {
		return err
	}
	domains := journalObject(state["domains"])
	if state["schema_version"] != json.Number("2") || len(domains) != 250 {
		return fmt.Errorf("expected schema_version 2 and 250 domains, got %v / %d", state["schema_version"], len(domains))
	}
	ready := map[string]bool{}
	for h, raw := range domains {
		row := journalObject(raw)
		if row["quarantine_status"] == "ready_for_promotion" {
			ready[h] = true
			for _, rcRaw := range vpnAdmissionList(row["success_receipts"]) {
				if rc := journalObject(rcRaw); rc != nil {
					if reasons := vpnAdmissionList(rc["reasons"]); len(reasons) > 0 {
						return fmt.Errorf("expected empty reasons for ready host %s", h)
					}
				}
			}
		}
	}
	if len(ready) != 9 {
		return fmt.Errorf("expected 9 ready_for_promotion domains, got %d", len(ready))
	}
	if journalString(journalObject(domains["gosuslugi.app"])["quarantine_status"]) != "ready_for_unregistered_exclusion" {
		return fmt.Errorf("expected gosuslugi.app ready_for_unregistered_exclusion")
	}
	usage, err := autoPromotionReconcileReceipts(base, state)
	if err != nil {
		return err
	}
	dryRaw, err := os.ReadFile(filepath.Join(work, "dry-run", "auto-promotion.json"))
	if err != nil {
		return err
	}
	dry, err := stateParseRaw(dryRaw)
	if err != nil {
		return err
	}
	if dry["dry_run"] != true || journalString(dry["base_main"]) != base || journalString(dry["state_tip"]) != tip {
		return fmt.Errorf("unexpected dry-run identity")
	}
	if len(vpnAdmissionList(dry["promotions"])) != 0 || len(vpnAdmissionList(dry["exclusions"])) != 0 {
		return fmt.Errorf("expected empty promotions and exclusions in dry-run")
	}
	cycle := "2026-12-10"
	report := map[string]any{
		"schema_version": json.Number("2"),
		"event":          "schedule",
		"errors":         []any{},
		"skipped":        []any{},
		"utls_complete":  json.Number("1"),
		"targets":        json.Number("1"),
		"source_run":     "999999999999",
		"source_sha":     base,
		"cycle_key":      cycle,
		"rows": []any{
			map[string]any{
				"host":            "gosuslugi.app",
				"cohort":          "weekly_delta",
				"rule_type":       "full",
				"utls_complete":   true,
				"asn_verdicts":    map[string]any{"12389": "UNKNOWN", "8359": "UNKNOWN"},
				"last_checked_at": cycle + "T01:00:00Z",
			},
		},
	}
	seeds, err := loadCorporateSeedSet("data/corporate_discovery_seeds.tsv")
	if err != nil {
		return err
	}
	traffic, err := loadTrafficCandidateSet(".")
	if err != nil {
		return err
	}
	regCalled := false
	noReg := func(hosts []string, parkingScope bool, budget float64) map[string]map[string]any {
		regCalled = true
		return nil
	}
	newState, changed, err := stateUpdate(state, report, noReg, nil, seeds, traffic, "data/parking-fingerprints.json")
	if err != nil {
		return err
	}
	if regCalled {
		return fmt.Errorf("legacy evicted candidate must not be rechecked")
	}
	newDomains := journalObject(newState["domains"])
	if len(newDomains) != 250 {
		return fmt.Errorf("expected 250 domains after replay, got %d", len(newDomains))
	}
	expectedChanged := map[string]bool{"gosuslugi.app": true}
	for h := range ready {
		expectedChanged[h] = true
	}
	changedMap := map[string]bool{}
	for _, h := range changed {
		changedMap[h] = true
	}
	if !reflect.DeepEqual(changedMap, expectedChanged) {
		return fmt.Errorf("unexpected changed set: %v vs %v", changedMap, expectedChanged)
	}
	for h := range ready {
		r := journalObject(newDomains[h])
		if r["quarantine_status"] != "active" || r["eligibility_reason"] != "verified_no_direct_reason" {
			return fmt.Errorf("expected %s active/verified_no_direct_reason", h)
		}
	}
	if journalObject(newDomains["gosuslugi.app"])["quarantine_status"] != "evicted" {
		return fmt.Errorf("expected gosuslugi.app evicted")
	}
	usageAfter, err := autoPromotionReconcileReceipts(base, newState)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(usage, usageAfter) {
		return fmt.Errorf("receipt usage changed after replay")
	}
	for h, oldRow := range domains {
		if !changedMap[h] {
			a, _ := stateCodecCanonical(oldRow)
			b, _ := stateCodecCanonical(newDomains[h])
			if !bytes.Equal(a, b) {
				return fmt.Errorf("unchanged domain %s mutated", h)
			}
		}
	}
	cats, err := decode(filepath.Join(work, "rolling.dat"))
	if err != nil {
		return err
	}
	reviews, err := loadReviewDecisions("data/v11-external-domain-review.tsv")
	if err != nil {
		return err
	}
	banned, err := loadExcludedNames(".")
	if err != nil {
		return err
	}
	assertions, err := loadRoutingAssertionsFile("tests/routing_assertions.yaml")
	if err != nil {
		return err
	}
	pslHosts := map[string]bool{}
	for h := range newDomains {
		pslHosts[h] = true
	}
	for h := range cats["RU"].full {
		pslHosts[h] = true
	}
	pslList := make([]string, 0, len(pslHosts))
	for h := range pslHosts {
		pslList = append(pslList, h)
	}
	psl, err := registrationPSLResolveAll(pslList)
	if err != nil {
		return err
	}
	planRes, err := autoPromotionPlan(newState, cats, reviews, banned, seeds, traffic, cycle, func(h string) string {
		if psl[h].Root != nil {
			return *psl[h].Root
		}
		return ""
	}, assertions.MustMatchRU, true)
	if err != nil {
		return err
	}
	if len(vpnAdmissionList(planRes["promotions"])) != 0 || len(vpnAdmissionList(planRes["exclusions"])) != 0 {
		return fmt.Errorf("expected 0 promotions and 0 exclusions after replay")
	}
	summary := map[string]any{
		"schema":        2,
		"tracked":       250,
		"reclassified":  len(ready),
		"evicted":       1,
		"unchanged":     240,
		"receipt_usage": usage,
		"dry_run":       true,
		"promotions":    0,
		"exclusions":    0,
	}
	summaryBytes, _ := json.Marshal(summary)
	fmt.Printf("P03_FULL_STATE_REPLAY %s\n", summaryBytes)
	return nil
}
