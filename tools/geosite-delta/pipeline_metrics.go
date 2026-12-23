package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const metricsNotInstrumented = "NOT_INSTRUMENTED"

var (
	telemetryRequestFields = []string{"dns", "tcp", "tls", "http", "ct", "shodan", "rdap", "whois", "canary"}
	telemetryAllFields     = []string{"dns", "tcp", "tls", "http", "ct", "shodan", "rdap", "whois", "canary", "cache_hits", "cache_lookups"}
	pipelineMetricNames    = []string{
		"Unique discovery yield",
		"Useful discovery yield",
		"Discovery-to-promotion conversion",
		"Time-to-discovery",
		"Time-to-promotion",
		"Parking precision",
		"False retirement rate",
		"False promotion rate",
		"Verification cost",
		"Useful domains per runner-minute",
		"Requests per verified domain",
		"VPN verification yield",
		"Cache hit rate",
		"Queue age",
		"Repeated work ratio",
		"Automation coverage",
		"Coverage gain",
	}
)

func metricsNonNegInt(v any) (int64, bool) {
	n, ok := scheduleJSONInt64(v)
	return n, ok && n >= 0
}

func telemetryCombine(reports []any) map[string]any {
	vals := make(map[string]int64, len(telemetryAllFields))
	missing := make(map[string]bool)
	for _, r := range reports {
		rm, ok := r.(map[string]any)
		for _, k := range telemetryAllFields {
			if !ok {
				missing[k] = true
				continue
			}
			if n, valid := metricsNonNegInt(rm[k]); valid {
				vals[k] += n
			} else {
				missing[k] = true
			}
		}
	}
	out := make(map[string]any, len(telemetryAllFields))
	for _, k := range telemetryAllFields {
		if missing[k] {
			out[k] = metricsNotInstrumented
		} else {
			out[k] = vals[k]
		}
	}
	return out
}

func metricsEntry(value any, reason string, details map[string]any) map[string]any {
	out := map[string]any{
		"value": value,
	}
	if value != nil {
		out["status"] = "measured"
	} else {
		out["status"] = metricsNotInstrumented
		if reason == "" {
			reason = "missing evidence or zero denominator"
		}
		out["reason"] = reason
	}
	for k, v := range details {
		out[k] = v
	}
	return out
}

func metricsRatio(numRaw, denRaw any, details map[string]any) map[string]any {
	n, nOK := metricsNonNegInt(numRaw)
	d, dOK := metricsNonNegInt(denRaw)
	det := map[string]any{}
	for k, v := range details {
		det[k] = v
	}
	if nOK {
		det["numerator"] = n
	} else {
		det["numerator"] = nil
	}
	if dOK {
		det["denominator"] = d
	} else {
		det["denominator"] = nil
	}
	if nOK && dOK && d > 0 {
		return metricsEntry(float64(n)/float64(d), "", det)
	}
	return metricsEntry(nil, "", det)
}

func metricsWilson(success, total int64) []float64 {
	if success < 0 || total <= 0 || success > total {
		return nil
	}
	const z = 1.959963984540054
	p := float64(success) / float64(total)
	t := float64(total)
	a := 1 + z*z/t
	center := (p + z*z/(2*t)) / a
	half := z * math.Sqrt(p*(1-p)/t+z*z/(4*t*t)) / a
	return []float64{math.Max(0, center-half), math.Min(1, center+half)}
}

func metricsPercentile(values []float64, q float64) float64 {
	xs := append([]float64(nil), values...)
	sort.Float64s(xs)
	pos := float64(len(xs)-1) * q
	i := int(pos)
	next := i + 1
	if next >= len(xs) {
		next = len(xs) - 1
	}
	return xs[i] + (xs[next]-xs[i])*(pos-float64(i))
}

func metricsMedian(values []float64) float64 {
	xs := append([]float64(nil), values...)
	sort.Float64s(xs)
	n := len(xs)
	if n%2 == 1 {
		return xs[n/2]
	}
	return (xs[n/2-1] + xs[n/2]) / 2
}

func metricsDistribution(values []float64, missing int64, details map[string]any) (map[string]any, error) {
	maxVal := 0.0
	for _, x := range values {
		if math.IsNaN(x) || math.IsInf(x, 0) || x < 0 {
			return nil, fmt.Errorf("invalid nonnegative observation")
		}
		if x > maxVal {
			maxVal = x
		}
	}
	det := map[string]any{
		"n":       len(values),
		"missing": missing,
	}
	for k, v := range details {
		det[k] = v
	}
	if len(values) == 0 {
		return metricsEntry(nil, "", det), nil
	}
	val := map[string]any{
		"p50": metricsMedian(values),
		"p95": metricsPercentile(values, 0.95),
		"max": maxVal,
	}
	return metricsEntry(val, "", det), nil
}

func metricsInstant(v any) (time.Time, bool) {
	s, ok := v.(string)
	if !ok || s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func metricsCohort(cohortRaw any, state map[string]any, asOf time.Time, horizon time.Duration) (map[string]map[string]any, error) {
	if cohortRaw == nil {
		out := map[string]map[string]any{}
		for _, k := range pipelineMetricNames[1:5] {
			out[k] = metricsEntry(nil, "complete inception cohort not supplied", nil)
		}
		return out, nil
	}
	cohort, ok := cohortRaw.([]any)
	if !ok {
		return nil, fmt.Errorf("cohort must be a list")
	}
	domains, _ := state["domains"].(map[string]any)
	archive, _ := state["promotion_archive"].(map[string]any)
	seen := map[string]bool{}
	var eligible, promoted, useful, censored, unknownFirst int64
	var pubMissing, promMissing, maturePromMissing int64
	var detection, latency []float64
	for _, raw := range cohort {
		item, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid cohort item")
		}
		h, _ := item["host"].(string)
		if seen[h] {
			return nil, fmt.Errorf("duplicate cohort host")
		}
		seen[h] = true
		row, _ := domains[h].(map[string]any)
		archived, _ := archive[h].(map[string]any)
		first, firstOK := metricsInstant(item["first_seen_at"])
		qual, _ := item["first_seen_quality"].(string)
		if !firstOK || qual != "observed" || first.After(asOf) {
			unknownFirst++
			continue
		}
		if pub, ok := metricsInstant(item["published_at"]); ok && !pub.After(first) {
			detection = append(detection, first.Sub(pub).Seconds()/86400)
		} else {
			pubMissing++
		}
		var candCount int
		var earliest time.Time
		hasApplied := false
		for _, r := range []map[string]any{row, archived} {
			if r == nil {
				continue
			}
			if qs, _ := r["quarantine_status"].(string); qs == "promoted" {
				if ac, _ := r["applied_commit"].(string); ac != "" {
					candCount++
					if t, ok := metricsInstant(r["applied_at"]); ok && !t.Before(first) && !t.After(asOf) {
						if !hasApplied || t.Before(earliest) {
							earliest = t
							hasApplied = true
						}
					}
				}
			}
		}
		if hasApplied {
			latency = append(latency, earliest.Sub(first).Seconds()/86400)
		} else if candCount > 0 {
			promMissing++
		}
		if asOf.Sub(first) < horizon {
			censored++
			continue
		}
		eligible++
		if candCount > 0 && !hasApplied {
			maturePromMissing++
		}
		if hasApplied && earliest.Sub(first) <= horizon {
			promoted++
		}
		usefulAt, usefulOK := metricsInstant(item["useful_at"])
		limit := first.Add(horizon)
		if asOf.Before(limit) {
			limit = asOf
		}
		if (hasApplied && earliest.Sub(first) <= horizon) || (usefulOK && !usefulAt.Before(first) && !usefulAt.After(limit)) {
			useful++
		}
	}
	details := map[string]any{
		"cohort_size":        len(cohort),
		"right_censored":     censored,
		"unknown_first_seen": unknownFirst,
		"horizon_days":       int64(horizon / (24 * time.Hour)),
	}
	incomplete := map[string]any{
		"cohort_size":               len(cohort),
		"right_censored":            censored,
		"unknown_first_seen":        unknownFirst,
		"horizon_days":              int64(horizon / (24 * time.Hour)),
		"mature_missing_applied_at": maturePromMissing,
	}
	var usefulMetric, convMetric map[string]any
	if maturePromMissing == 0 {
		usefulMetric = metricsRatio(useful, eligible, incomplete)
		convMetric = metricsRatio(promoted, eligible, incomplete)
	} else {
		usefulMetric = metricsEntry(nil, "mature applied operation time missing", incomplete)
		convMetric = metricsEntry(nil, "mature applied operation time missing", incomplete)
	}
	ttd, err := metricsDistribution(detection, pubMissing+unknownFirst, map[string]any{
		"unit":        "days",
		"scope":       "only independently dated publications",
		"cohort_size": len(cohort),
	})
	if err != nil {
		return nil, err
	}
	ttpDet := map[string]any{
		"unit":         "days",
		"scope":        "conditional on observed applied promotion",
		"not_observed": len(cohort) - len(latency),
	}
	for k, v := range details {
		ttpDet[k] = v
	}
	ttp, err := metricsDistribution(latency, promMissing+unknownFirst, ttpDet)
	if err != nil {
		return nil, err
	}
	return map[string]map[string]any{
		"Useful discovery yield":            usefulMetric,
		"Discovery-to-promotion conversion": convMetric,
		"Time-to-discovery":                 ttd,
		"Time-to-promotion":                 ttp,
	}, nil
}

func metricsParkingCalibration(fixture map[string]any, registryPath string) (map[string]any, error) {
	registry, err := readParkingRegistry(registryPath)
	if err != nil {
		return nil, err
	}
	cases, ok := fixture["cases"].([]any)
	if !ok {
		return nil, fmt.Errorf("invalid calibration fixture")
	}
	var tp, fp, fn, tn int64
	ids := map[string]bool{}
	for _, raw := range cases {
		c, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid calibration case")
		}
		id, _ := c["id"].(string)
		if ids[id] {
			return nil, fmt.Errorf("duplicate calibration id")
		}
		ids[id] = true
		expected := c["expected"] == "confirmed_parked"
		ctx, _ := c["context"].(map[string]any)
		in := vpnClassificationInput{
			Evidence: c["evidence"],
		}
		if ctx != nil {
			if reg, ok := ctx["registration"].(map[string]any); ok {
				in.Registration = reg
			}
			if rs, ok := ctx["reviewed_state"].(string); ok {
				in.Reviewed = rs
			}
		}
		predicted := vpnClassify(registry.annotate(in)).Code == "confirmed_parked"
		switch {
		case expected && predicted:
			tp++
		case predicted:
			fp++
		case expected:
			fn++
		default:
			tn++
		}
	}
	var recall any
	if tp+fn > 0 {
		recall = float64(tp) / float64(tp+fn)
	}
	return metricsRatio(tp, tp+fp, map[string]any{
		"ci95_wilson": metricsWilson(tp, tp+fp),
		"tp":          tp,
		"fp":          fp,
		"fn":          fn,
		"tn":          tn,
		"recall":      recall,
		"scope":       "fixed calibration; not live precision",
	}), nil
}

func metricsErrorRate(reviewsRaw any, kind string) (map[string]any, error) {
	if reviewsRaw == nil {
		return metricsEntry(nil, "independent follow-up labels missing", nil), nil
	}
	reviews, ok := reviewsRaw.([]any)
	if !ok {
		return nil, fmt.Errorf("invalid operation review cohort")
	}
	seen := map[string]bool{}
	var errorsCount, judged, total int64
	for _, raw := range reviews {
		r, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid operation review cohort")
		}
		if k, _ := r["kind"].(string); k != kind {
			continue
		}
		total++
		opID, _ := r["operation_id"].(string)
		if seen[opID] {
			return nil, fmt.Errorf("invalid operation review cohort")
		}
		seen[opID] = true
		j, _ := r["judgment"].(string)
		switch j {
		case "false":
			errorsCount++
			judged++
		case "correct":
			judged++
		case "unresolved":
		default:
			return nil, fmt.Errorf("invalid operation review cohort")
		}
	}
	return metricsRatio(errorsCount, judged, map[string]any{
		"unresolved":  total - judged,
		"cohort_size": total,
		"scope":       "independently adjudicated applied operations",
	}), nil
}

func metricsRunnerMinutes(actions map[string]any) (float64, bool) {
	if actions == nil {
		return 0, false
	}
	jobsRaw, ok := actions["jobs"].([]any)
	if !ok {
		return 0, false
	}
	var jobs []map[string]any
	complete, _ := actions["complete"].(bool)
	if !complete {
		tc, tcOK := scheduleJSONInt64(actions["total_count"])
		if !tcOK || int(tc) != len(jobsRaw) {
			return 0, false
		}
		allowed := []string{
			"corporate-audit", "weekly-vpn-plan", "weekly-vpn-reserve",
			"weekly-vpn-kit", "weekly-vpn-measure", "weekly-vpn-collect",
			"weekly-vpn-quarantine", "auto-promotion",
		}
		for _, raw := range jobsRaw {
			jm, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			name, _ := jm["name"].(string)
			for _, a := range allowed {
				if name == a || strings.HasPrefix(name, a+" (") {
					jobs = append(jobs, jm)
					break
				}
			}
		}
	} else {
		for _, raw := range jobsRaw {
			if jm, ok := raw.(map[string]any); ok {
				jobs = append(jobs, jm)
			}
		}
	}
	if len(jobs) == 0 {
		return 0, false
	}
	seen := map[int64]bool{}
	total := 0.0
	for _, j := range jobs {
		id, ok := scheduleJSONInt64(j["id"])
		if !ok || seen[id] {
			return 0, false
		}
		seen[id] = true
		if conc, _ := j["conclusion"].(string); conc == "skipped" {
			continue
		}
		start, sOK := metricsInstant(j["started_at"])
		end, eOK := metricsInstant(j["completed_at"])
		if !sOK || !eOK || end.Before(start) {
			return 0, false
		}
		total += end.Sub(start).Seconds() / 60
	}
	return total, true
}

func metricsHostMatchesRules(host string, rulesMap map[string]any) bool {
	if exact, ok := rulesMap["domain"].([]any); ok {
		for _, e := range exact {
			if s, ok := e.(string); ok && s == host {
				return true
			}
		}
	}
	if suffix, ok := rulesMap["domain_suffix"].([]any); ok {
		for _, s := range suffix {
			if root, ok := s.(string); ok && (host == root || strings.HasSuffix(host, "."+root)) {
				return true
			}
		}
	}
	return false
}

type pipelineMetricsInput struct {
	State        map[string]any
	Plan         map[string]any
	Discovery    map[string]any
	VPN          map[string]any
	Quarantine   map[string]any
	Promotion    map[string]any
	Actions      map[string]any
	Calibration  map[string]any
	Cohort       any
	Reviews      any
	Coverage     map[string]any
	AsOf         time.Time
	HorizonDays  int
	RegistryPath string
}

func evaluatePipelineMetrics(in pipelineMetricsInput) (map[string]any, error) {
	if in.HorizonDays < 1 {
		return nil, fmt.Errorf("positive horizon and timezone required")
	}
	out := make(map[string]map[string]any, len(pipelineMetricNames))
	for _, k := range pipelineMetricNames {
		out[k] = metricsEntry(nil, "", nil)
	}
	d, p, v, q := in.Discovery, in.Plan, in.VPN, in.Quarantine
	if d != nil && d["collection_state"] == "complete" {
		out[pipelineMetricNames[0]] = metricsRatio(d["unique_eligible_candidates"], d["candidate_observations"], map[string]any{
			"scope": "normalized discovery observations before policy/deduplication",
		})
	} else {
		out[pipelineMetricNames[0]] = metricsRatio(nil, nil, map[string]any{
			"scope": "normalized discovery observations before policy/deduplication",
		})
	}
	for _, key := range []string{"source_run", "source_sha", "source_attempt"} {
		vals := map[string]bool{}
		for _, src := range []map[string]any{d, p, v, q} {
			if src != nil && src[key] != nil {
				vals[fmt.Sprint(src[key])] = true
			}
		}
		if len(vals) > 1 {
			return nil, fmt.Errorf("mixed cycle artifacts")
		}
	}
	cohortSource := in.Cohort
	if cohortSource == nil && p != nil {
		cohortSource = p["discovery_cohort"]
	}
	cm, err := metricsCohort(cohortSource, in.State, in.AsOf.UTC(), time.Duration(in.HorizonDays)*24*time.Hour)
	if err != nil {
		return nil, err
	}
	for k, val := range cm {
		out[k] = val
	}
	if in.Calibration != nil {
		regPath := in.RegistryPath
		if regPath == "" {
			regPath = "data/parking-fingerprints.json"
		}
		pc, err := metricsParkingCalibration(in.Calibration, regPath)
		if err != nil {
			return nil, err
		}
		out["Parking precision"] = pc
	}
	fr, err := metricsErrorRate(in.Reviews, "retirement")
	if err != nil {
		return nil, err
	}
	out["False retirement rate"] = fr
	fp, err := metricsErrorRate(in.Reviews, "promotion")
	if err != nil {
		return nil, err
	}
	out["False promotion rate"] = fp

	var verifiedPtr, usefulPtr *int64
	vpnComplete := false
	if v != nil {
		rows, rowsOK := v["rows"].([]any)
		errs, errsOK := v["errors"].([]any)
		inc, incOK := v["incomplete_shards"].([]any)
		targets, targetsOK := metricsNonNegInt(v["targets"])
		if rowsOK && v["status"] == "complete" && errsOK && len(errs) == 0 && incOK && len(inc) == 0 && targetsOK && int64(len(rows)) == targets {
			seenHosts := map[string]bool{}
			unique := true
			for _, r := range rows {
				rm, ok := r.(map[string]any)
				if !ok {
					unique = false
					break
				}
				h, _ := rm["host"].(string)
				if seenHosts[h] {
					unique = false
					break
				}
				seenHosts[h] = true
			}
			if unique {
				vpnComplete = true
				var ver, use int64
				for _, r := range rows {
					rm := r.(map[string]any)
					if uc, _ := rm["utls_complete"].(bool); uc {
						ver++
						contr, contrOK := rm["contradictory"].(bool)
						pub, pubOK := rm["published_rule"].(bool)
						dr, _ := rm["direct_reasons"].([]any)
						if contrOK && !contr && pubOK && !pub && len(dr) > 0 {
							use++
						}
					}
				}
				verifiedPtr = &ver
				usefulPtr = &use
			}
		}
	}
	mins, minsOK := metricsRunnerMinutes(in.Actions)
	var minsAny any
	if minsOK {
		minsAny = mins
	}
	var verAny, useAny any
	if verifiedPtr != nil {
		verAny = *verifiedPtr
	}
	if usefulPtr != nil {
		useAny = *usefulPtr
	}
	var costVal any
	if minsOK && verifiedPtr != nil && *verifiedPtr > 0 {
		costVal = mins / float64(*verifiedPtr)
	}
	out["Verification cost"] = metricsEntry(costVal, "", map[string]any{
		"unit":           "runner-minutes per verified domain",
		"runner_minutes": minsAny,
		"verified":       verAny,
	})
	var udrmVal any
	if minsOK && mins > 0 && usefulPtr != nil {
		udrmVal = float64(*usefulPtr) / mins
	}
	out["Useful domains per runner-minute"] = metricsEntry(udrmVal, "", map[string]any{
		"useful":         useAny,
		"runner_minutes": minsAny,
	})
	var opSources []any
	for _, src := range []map[string]any{in.Discovery, in.Plan, in.VPN, in.Quarantine, in.Promotion} {
		if src != nil {
			opSources = append(opSources, src["operation_counts"])
		} else {
			opSources = append(opSources, nil)
		}
	}
	counters := telemetryCombine(opSources)
	allReqKnown := true
	var totalReq int64
	for _, k := range telemetryRequestFields {
		if k == "canary" {
			continue
		}
		if n, ok := metricsNonNegInt(counters[k]); ok {
			totalReq += n
		} else {
			allReqKnown = false
			break
		}
	}
	var totalReqAny any
	if allReqKnown {
		totalReqAny = totalReq
	}
	out["Requests per verified domain"] = metricsRatio(totalReqAny, verAny, map[string]any{
		"scope": "logical attempted operations, not packets",
	})
	var vTargets any
	if v != nil {
		vTargets = v["targets"]
	}
	out["VPN verification yield"] = metricsRatio(useAny, vTargets, map[string]any{
		"verified": verAny,
		"scope":    "useful complete consistent unpublished results / planned VPN hosts",
	})
	out["Cache hit rate"] = metricsRatio(counters["cache_hits"], counters["cache_lookups"], nil)
	if p != nil {
		if agesRaw, ok := p["deferred_queue_age_days"].([]any); ok {
			if miss, mOK := metricsNonNegInt(p["deferred_queue_age_missing"]); mOK {
				ages := make([]float64, 0, len(agesRaw))
				for _, x := range agesRaw {
					switch n := x.(type) {
					case json.Number:
						f, err := n.Float64()
						if err != nil {
							return nil, fmt.Errorf("invalid nonnegative observation")
						}
						ages = append(ages, f)
					case float64:
						ages = append(ages, n)
					case int64:
						ages = append(ages, float64(n))
					case int:
						ages = append(ages, float64(n))
					default:
						return nil, fmt.Errorf("invalid nonnegative observation")
					}
				}
				qa, err := metricsDistribution(ages, miss, map[string]any{
					"unit":  "days",
					"scope": "deferred eligible targets",
				})
				if err != nil {
					return nil, err
				}
				out["Queue age"] = qa
			}
		}
	}
	if vpnComplete && verifiedPtr != nil {
		rw, rwOK := metricsNonNegInt(v["repeated_work"])
		wi, wiOK := metricsNonNegInt(v["work_items"])
		if rwOK && wiOK && rw <= wi && wi == *verifiedPtr {
			out["Repeated work ratio"] = metricsRatio(rw, wi, map[string]any{
				"scope": "duplicate same host/cycle verification; not required confirmation",
			})
		}
	}
	allHosts := map[string]bool{}
	automated := map[string]bool{}
	manual := map[string]bool{}
	for _, field := range []string{"domains", "research_queue", "vpn_pending", "scheduler_seen"} {
		if m, ok := in.State[field].(map[string]any); ok {
			for h := range m {
				allHosts[h] = true
			}
		}
	}
	if domains, ok := in.State["domains"].(map[string]any); ok {
		for h, raw := range domains {
			row, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			status, _ := row["quarantine_status"].(string)
			if mrr, _ := row["manual_removal_review"].(bool); mrr {
				manual[h] = true
			} else if ((status == "promoted" || status == "excluded") && fmt.Sprint(row["applied_commit"]) != "" && row["applied_commit"] != nil) || status == "evicted" {
				automated[h] = true
			}
		}
	}
	if in.Promotion != nil {
		if holds, ok := in.Promotion["holds"].([]any); ok {
			for _, raw := range holds {
				if hm, ok := raw.(map[string]any); ok {
					if h, ok := hm["host"].(string); ok {
						allHosts[h] = true
					}
				}
			}
		}
		if props, ok := in.Promotion["suffix_proposals"].([]any); ok {
			for _, raw := range props {
				if pm, ok := raw.(map[string]any); ok {
					if fh, ok := pm["full_hosts"].([]any); ok {
						for _, hRaw := range fh {
							if h, ok := hRaw.(string); ok {
								allHosts[h] = true
								manual[h] = true
							}
						}
					}
				}
			}
		}
	}
	for h := range manual {
		delete(automated, h)
	}
	unresolved := 0
	for h := range allHosts {
		if !automated[h] && !manual[h] {
			unresolved++
		}
	}
	out["Automation coverage"] = metricsRatio(int64(len(automated)), int64(len(allHosts)), map[string]any{
		"manual_review": len(manual),
		"unresolved":    unresolved,
		"scope":         "tracked domain snapshot; not lifetime coverage",
	})
	if in.Coverage != nil {
		before, _ := in.Coverage["before"].(map[string]any)
		after, _ := in.Coverage["after"].(map[string]any)
		hostsRaw, _ := in.Coverage["hosts"].([]any)
		seen := map[string]bool{}
		var gains, losses int64
		for _, hRaw := range hostsRaw {
			h, _ := hRaw.(string)
			if seen[h] {
				return nil, fmt.Errorf("duplicate fixed coverage universe")
			}
			seen[h] = true
			bMatch := metricsHostMatchesRules(h, before)
			aMatch := metricsHostMatchesRules(h, after)
			if !bMatch && aMatch {
				gains++
			} else if bMatch && !aMatch {
				losses++
			}
		}
		var cgVal any
		if len(hostsRaw) > 0 {
			cgVal = float64(gains-losses) / float64(len(hostsRaw))
		}
		out["Coverage gain"] = metricsEntry(cgVal, "", map[string]any{
			"gains":       gains,
			"losses":      losses,
			"denominator": len(hostsRaw),
			"scope":       "fixed explicit hostname universe; effective suffix/full match",
		})
	}
	metricsMap := make(map[string]any, len(out))
	for k, v := range out {
		metricsMap[k] = v
	}
	return map[string]any{
		"schema_version":   1,
		"as_of":            scheduleFormatISO(in.AsOf),
		"operation_counts": counters,
		"metrics":          metricsMap,
		"authorization":    false,
	}, nil
}

func renderPipelineMetricsMarkdown(report map[string]any) (string, error) {
	var sb strings.Builder
	sb.WriteString("# Pipeline effectiveness audit\n\n")
	fmt.Fprintf(&sb, "As of %s (UTC); research only, no authorization.\n\n", report["as_of"].(string))
	sb.WriteString("| Metric | Value | Status |\n")
	sb.WriteString("|---|---|---|\n")
	metrics := report["metrics"].(map[string]any)
	for _, name := range pipelineMetricNames {
		item := metrics[name].(map[string]any)
		valStr := "—"
		if item["value"] != nil {
			b, err := json.Marshal(item["value"])
			if err != nil {
				return "", err
			}
			valStr = string(b)
		}
		fmt.Fprintf(&sb, "| %s | %s | %s |\n", name, valStr, item["status"].(string))
	}
	sb.WriteString("\n## Denominators, missingness and scope\n")
	for _, name := range pipelineMetricNames {
		item := metrics[name].(map[string]any)
		extra := map[string]any{}
		for k, v := range item {
			if k != "value" && k != "status" {
				extra[k] = v
			}
		}
		b, err := json.Marshal(extra)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&sb, "- **%s**: %s\n", name, string(b))
	}
	sb.WriteString("\n## Operation counts\n")
	b, err := json.Marshal(report["operation_counts"])
	if err != nil {
		return "", err
	}
	sb.Write(b)
	sb.WriteByte('\n')
	return sb.String(), nil
}

func readLogicalStateBytes(raw []byte) (map[string]any, error) {
	if len(raw) == 0 || len(raw) > stateCodecMax {
		return nil, fmt.Errorf("state bytes exceed limit")
	}
	v, err := scheduleDecodeJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid state document")
	}
	m, ok := v.(map[string]any)
	if !ok || m == nil {
		return nil, fmt.Errorf("invalid state document")
	}
	if sv, ok := scheduleJSONInt64(m["schema_version"]); ok && sv == 3 {
		parsed, err := stateCodecParse(raw)
		if err != nil {
			return nil, err
		}
		return stateCodecDecode(parsed)
	}
	return m, nil
}

func writeExclusiveCompactJSON(path string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(raw); err != nil {
		return err
	}
	_, err = f.Write([]byte("\n"))
	return err
}

func writeExclusiveText(path, text string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(text)
	return err
}

func loadOptionalJSONMap(path string) (map[string]any, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	val, err := scheduleDecodeJSON(raw)
	if err != nil {
		return nil, err
	}
	m, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("expected JSON object in %s", path)
	}
	return m, nil
}

func loadOptionalJSONAny(path string) (any, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return scheduleDecodeJSON(raw)
}

func pipelineMetricsCommand(args []string) error {
	fs := flag.NewFlagSet("pipeline-metrics", flag.ContinueOnError)
	statePath := fs.String("state", "", "state JSON path")
	planPath := fs.String("plan", "", "plan JSON path")
	discoveryPath := fs.String("discovery", "", "discovery JSON path")
	vpnPath := fs.String("vpn", "", "vpn JSON path")
	quarantinePath := fs.String("quarantine", "", "quarantine JSON path")
	promotionPath := fs.String("promotion", "", "promotion JSON path")
	actionsPath := fs.String("actions", "", "actions JSON path")
	calibrationPath := fs.String("calibration", "", "calibration JSON path")
	cohortPath := fs.String("cohort", "", "cohort JSON path")
	reviewsPath := fs.String("reviews", "", "reviews JSON path")
	coveragePath := fs.String("coverage", "", "coverage JSON path")
	asOfStr := fs.String("as-of", "", "explicit timezone-aware ISO timestamp")
	horizonDays := fs.Int("horizon-days", 30, "cohort horizon days")
	jsonOut := fs.String("json", "", "output JSON path")
	mdOut := fs.String("markdown", "", "output markdown path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *statePath == "" || *asOfStr == "" || *jsonOut == "" || *mdOut == "" {
		return fmt.Errorf("pipeline-metrics requires --state, --as-of, --json, --markdown")
	}
	asOf, ok := metricsInstant(*asOfStr)
	if !ok {
		return fmt.Errorf("--as-of requires a timezone")
	}
	stateRaw, err := os.ReadFile(*statePath)
	if err != nil {
		return err
	}
	state, err := readLogicalStateBytes(stateRaw)
	if err != nil {
		return err
	}
	in := pipelineMetricsInput{State: state, AsOf: asOf, HorizonDays: *horizonDays}
	if in.Plan, err = loadOptionalJSONMap(*planPath); err != nil {
		return err
	}
	if in.Discovery, err = loadOptionalJSONMap(*discoveryPath); err != nil {
		return err
	}
	if in.VPN, err = loadOptionalJSONMap(*vpnPath); err != nil {
		return err
	}
	if in.Quarantine, err = loadOptionalJSONMap(*quarantinePath); err != nil {
		return err
	}
	if in.Promotion, err = loadOptionalJSONMap(*promotionPath); err != nil {
		return err
	}
	if in.Actions, err = loadOptionalJSONMap(*actionsPath); err != nil {
		return err
	}
	if in.Calibration, err = loadOptionalJSONMap(*calibrationPath); err != nil {
		return err
	}
	if in.Cohort, err = loadOptionalJSONAny(*cohortPath); err != nil {
		return err
	}
	if in.Reviews, err = loadOptionalJSONAny(*reviewsPath); err != nil {
		return err
	}
	if in.Coverage, err = loadOptionalJSONMap(*coveragePath); err != nil {
		return err
	}
	report, err := evaluatePipelineMetrics(in)
	if err != nil {
		return err
	}
	md, err := renderPipelineMetricsMarkdown(report)
	if err != nil {
		return err
	}
	if err := writeExclusiveCompactJSON(*jsonOut, report); err != nil {
		return err
	}
	return writeExclusiveText(*mdOut, md)
}

func cycleCheckedInputs(root string, identity map[string]string) (map[string]map[string]any, map[string]string, error) {
	paths := map[string]string{
		"discovery":  "discovery/geosite_RU_discovery_status.json",
		"plan":       "plan/manifest.json",
		"vpn":        "vpn/weekly-vpn-report.json",
		"quarantine": "quarantine/weekly-quarantine-report.json",
		"promotion":  "promotion/auto-promotion.json",
	}
	inputs := make(map[string]map[string]any, len(paths))
	hashes := make(map[string]string, len(paths))
	for key, rel := range paths {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			return nil, nil, err
		}
		val, err := scheduleDecodeJSON(raw)
		if err != nil {
			return nil, nil, err
		}
		data, ok := val.(map[string]any)
		if !ok {
			return nil, nil, fmt.Errorf("%s: expected JSON object", key)
		}
		if key == "promotion" {
			if bm, _ := data["base_main"].(string); bm != identity["source_sha"] {
				return nil, nil, fmt.Errorf("promotion source mismatch")
			}
		}
		for ik, iv := range identity {
			if fmt.Sprint(data[ik]) != iv {
				return nil, nil, fmt.Errorf("%s: run/commit/attempt mismatch", key)
			}
		}
		inputs[key] = data
		sum := sha256.Sum256(raw)
		hashes[key] = hex.EncodeToString(sum[:])
	}
	return inputs, hashes, nil
}

func cycleJobsExport(pages []any) (map[string]any, error) {
	if len(pages) == 0 {
		return nil, fmt.Errorf("empty jobs pagination")
	}
	var jobs []any
	seen := map[int64]bool{}
	for _, pRaw := range pages {
		pm, ok := pRaw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid jobs page")
		}
		pJobs, ok := pm["jobs"].([]any)
		if !ok {
			return nil, fmt.Errorf("invalid jobs page")
		}
		for _, j := range pJobs {
			jm, ok := j.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("invalid job entry")
			}
			id, ok := scheduleJSONInt64(jm["id"])
			if !ok || seen[id] {
				return nil, fmt.Errorf("duplicate job")
			}
			seen[id] = true
			jobs = append(jobs, jm)
		}
	}
	for _, pRaw := range pages {
		pm := pRaw.(map[string]any)
		tc, ok := scheduleJSONInt64(pm["total_count"])
		if !ok || int(tc) != len(jobs) {
			return nil, fmt.Errorf("incomplete jobs pagination")
		}
	}
	return map[string]any{"total_count": len(jobs), "jobs": jobs}, nil
}

func runCycleMetricsReport(root, output string, identity map[string]string, asOf time.Time, calibrationPath, registryPath string) (map[string]any, error) {
	inputs, hashes, err := cycleCheckedInputs(root, identity)
	if err != nil {
		return nil, err
	}
	stateRaw, err := os.ReadFile(filepath.Join(root, "state.json"))
	if err != nil {
		return nil, err
	}
	tipRaw, err := os.ReadFile(filepath.Join(root, "state-tip.txt"))
	if err != nil {
		return nil, err
	}
	stateTip := strings.TrimSpace(string(tipRaw))
	if !scheduleSHARe.MatchString(stateTip) {
		return nil, fmt.Errorf("invalid state tip")
	}
	state, err := readLogicalStateBytes(stateRaw)
	if err != nil {
		return nil, err
	}
	promotion := inputs["promotion"]
	if pub, _ := promotion["publication"].(string); pub == "verified" {
		if asc, _ := promotion["applied_state_commit"].(string); asc != stateTip {
			return nil, fmt.Errorf("applied State does not match committed State")
		}
	} else {
		if (promotion["applied_commit"] != nil && fmt.Sprint(promotion["applied_commit"]) != "") || pub == "pending" {
			return nil, fmt.Errorf("unverified promotion transaction")
		}
		prepRaw, err := os.ReadFile(filepath.Join(root, "quarantine", "state.json"))
		if err != nil {
			return nil, err
		}
		prepared, err := readLogicalStateBytes(prepRaw)
		if err != nil {
			return nil, err
		}
		a, err1 := stateCodecCanonical(prepared)
		b, err2 := stateCodecCanonical(state)
		if err1 != nil || err2 != nil || !bytes.Equal(a, b) {
			return nil, fmt.Errorf("committed State differs from quarantine snapshot")
		}
	}
	jobsRaw, err := os.ReadFile(filepath.Join(root, "jobs-pages.json"))
	if err != nil {
		return nil, err
	}
	pagesVal, err := scheduleDecodeJSON(jobsRaw)
	if err != nil {
		return nil, err
	}
	pages, ok := pagesVal.([]any)
	if !ok {
		return nil, fmt.Errorf("empty jobs pagination")
	}
	actions, err := cycleJobsExport(pages)
	if err != nil {
		return nil, err
	}
	jSum := sha256.Sum256(jobsRaw)
	hashes["actions"] = hex.EncodeToString(jSum[:])
	if calibrationPath == "" {
		calibrationPath = "tests/fixtures/parking-calibration-set.json"
	}
	cal, err := loadOptionalJSONMap(calibrationPath)
	if err != nil {
		return nil, err
	}
	result, err := evaluatePipelineMetrics(pipelineMetricsInput{
		State:        state,
		Plan:         inputs["plan"],
		Discovery:    inputs["discovery"],
		VPN:          inputs["vpn"],
		Quarantine:   inputs["quarantine"],
		Promotion:    inputs["promotion"],
		Actions:      actions,
		Calibration:  cal,
		AsOf:         asOf,
		HorizonDays:  30,
		RegistryPath: registryPath,
	})
	if err != nil {
		return nil, err
	}
	sSum := sha256.Sum256(stateRaw)
	prov := map[string]any{
		"source_run":       identity["source_run"],
		"source_sha":       identity["source_sha"],
		"source_attempt":   identity["source_attempt"],
		"state_tip":        stateTip,
		"state_raw_sha256": hex.EncodeToString(sSum[:]),
		"artifact_sha256":  hashes,
		"cohort_scope":     "single cycle only",
	}
	result["provenance"] = prov
	md, err := renderPipelineMetricsMarkdown(result)
	if err != nil {
		return nil, err
	}
	if err := writeExclusiveCompactJSON(filepath.Join(output, "metrics.json"), result); err != nil {
		return nil, err
	}
	if err := writeExclusiveText(filepath.Join(output, "metrics.md"), md); err != nil {
		return nil, err
	}
	return result, nil
}

func cycleMetricsCommand(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: geosite-delta cycle-metrics INPUT OUTPUT")
	}
	identity := map[string]string{
		"source_run":     os.Getenv("GITHUB_RUN_ID"),
		"source_sha":     os.Getenv("GITHUB_SHA"),
		"source_attempt": os.Getenv("GITHUB_RUN_ATTEMPT"),
	}
	_, err := runCycleMetricsReport(args[0], args[1], identity, time.Now().UTC(), "", "")
	return err
}
