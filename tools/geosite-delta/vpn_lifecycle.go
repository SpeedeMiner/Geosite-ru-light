package main

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

const vpnRecoveryCohort = "retired_recovery"
const vpnMonitorCohort = "published_parking"
const vpnLifecycleCap = 10
const vpnMonitorAuditDays = 7

// These are advisory scheduling fields, not State receipts or authorization.
// The caller independently validates the complete retirement registry and State.
type vpnLifecycleEntry struct {
	Status    string `json:"status"`
	Rule      string `json:"rule"`
	Operation string `json:"operation_id"`
	Review    string `json:"next_review_on"`
	Restored  string `json:"restored_on"`
}
type vpnLifecycleObservation struct {
	Operation string `json:"operation_id"`
	Status    string `json:"status"`
	Next      string `json:"next_check_on"`
}
type vpnLifecycleRequest struct {
	Day          string                             `json:"day"`
	Limit        int                                `json:"limit"`
	Entries      map[string]vpnLifecycleEntry       `json:"entries"`
	Domains      map[string]vpnAdmissionRow         `json:"domains"`
	Observations map[string]vpnLifecycleObservation `json:"observations"`
	Applied      []string                           `json:"applied"`
	Exact        []string                           `json:"exact"`
	Roots        []string                           `json:"roots"`
	Archive      []string                           `json:"archive"`
	Allowed      []string                           `json:"allowed"`
	Categories   map[string]officialCategory        `json:"categories"`
	Reviews      map[string]string                  `json:"reviews"`
	Excluded     []string                           `json:"excluded"`
	Targets      map[string]vpnAdmissionRow         `json:"targets"`
	New          map[string]vpnAdmissionRow         `json:"new"`
	Health       map[string]vpnAdmissionRow         `json:"health"`
	Facts        map[string]vpnAdmissionFact        `json:"facts"`
	Pending      []string                           `json:"pending"`
}
type vpnLifecycleDue struct {
	host     string
	day      time.Time
	priority int
}

type vpnParkingScopeRow struct {
	Status   any  `json:"quarantine_status"`
	Rule     any  `json:"rule_type"`
	Cycle    any  `json:"cycle_key"`
	Run      any  `json:"last_run_id"`
	HasScope bool `json:"has_scope"`
}
type vpnParkingScopeRequest struct {
	Day     string                        `json:"day"`
	Run     string                        `json:"run_id"`
	Limit   int                           `json:"limit"`
	Domains map[string]vpnParkingScopeRow `json:"domains"`
	Missing []string                      `json:"missing"`
	Pending []string                      `json:"pending"`
}

// vpnParkingScopeSelect owns the deterministic registration-scope shortlist.
// It is advisory only: all returned registration evidence is validated again
// by journalParkingScopeEvidence before being retained or used by a planner.
func vpnParkingScopeSelect(r vpnParkingScopeRequest) ([]string, error) {
	if _, err := time.Parse(vpnDayLayout, r.Day); err != nil || r.Run == "" || r.Limit < 0 || r.Limit > vpnLifecycleCap {
		return nil, fmt.Errorf("invalid parking scope selection request")
	}
	missing, pending := vpnAdmissionSet(r.Missing), vpnAdmissionSet(r.Pending)
	hosts := make([]string, 0, len(r.Domains))
	for host, row := range r.Domains {
		if missing[host] || pending[host] || vpnAdmissionString(row.Status) != "ready_for_parked_exclusion" ||
			vpnAdmissionString(row.Rule) != "full:" || vpnAdmissionString(row.Cycle) != r.Day ||
			vpnAdmissionString(row.Run) != r.Run || row.HasScope || !vpnValidHost(host) || compactDiscoveryTarget(host) {
			continue
		}
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	if len(hosts) > r.Limit {
		hosts = hosts[:r.Limit]
	}
	return hosts, nil
}

func vpnLifecycleOrder(rows []vpnLifecycleDue, limit int) []string {
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.priority != b.priority {
			return a.priority < b.priority
		}
		if !a.day.Equal(b.day) {
			return a.day.Before(b.day)
		}
		return a.host < b.host
	})
	out := []string{}
	for _, r := range rows[:min(limit, len(rows))] {
		out = append(out, r.host)
	}
	return out
}
func vpnLifecycleDay(r vpnLifecycleRequest) (time.Time, error) {
	if r.Limit < 0 || r.Limit > vpnLifecycleCap {
		return time.Time{}, fmt.Errorf("invalid lifecycle scheduling cap")
	}
	return time.Parse(vpnDayLayout, r.Day)
}
func vpnRecoveryDue(r vpnLifecycleRequest) ([]string, error) {
	today, err := vpnLifecycleDay(r)
	if err != nil {
		return nil, err
	}
	applied := vpnAdmissionSet(r.Applied)
	rows := []vpnLifecycleDue{}
	for h, e := range r.Entries {
		prior := r.Domains[h]
		if e.Status != "retired" || e.Rule != "full:"+h || prior["quarantine_status"] != "excluded" || prior["parking_shadow_only"] != false || prior["retirement_operation_id"] != e.Operation || applied[e.Operation] {
			continue
		}
		o, ok := r.Observations[h]
		next, priority := e.Review, 1
		if ok {
			if o.Operation != e.Operation {
				return nil, fmt.Errorf("recovery operation changed")
			}
			next = o.Next
			if o.Status == "recovery_quarantine" {
				priority = 0
			}
		}
		due, err := time.Parse(vpnDayLayout, next)
		if err != nil {
			return nil, err
		}
		if !today.Before(due) {
			rows = append(rows, vpnLifecycleDue{h, due, priority})
		}
	}
	return vpnLifecycleOrder(rows, r.Limit), nil
}

var vpnLifecycleOID = regexp.MustCompile(`^[0-9a-f]{40}$`)

func vpnPromotionDue(row vpnAdmissionRow, today time.Time) (time.Time, bool) {
	if row["quarantine_status"] != "promoted" || row["rule_type"] != "full:" || !vpnLifecycleOID.MatchString(vpnAdmissionString(row["applied_commit"])) {
		return time.Time{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, strings.Replace(vpnAdmissionString(row["applied_at"]), " ", "T", 1))
	if err != nil {
		return time.Time{}, false
	}
	due := at.UTC().Truncate(24*time.Hour).AddDate(0, 0, 1)
	return due, !today.Before(due)
}
func vpnMonitorDue(r vpnLifecycleRequest, allowed func(string) bool) ([]string, error) {
	today, err := vpnLifecycleDay(r)
	if err != nil {
		return nil, err
	}
	roots := rules{roots: vpnAdmissionSet(r.Roots)}
	archive, applied := vpnAdmissionSet(r.Archive), vpnAdmissionSet(r.Applied)
	rows := []vpnLifecycleDue{}
	for h := range vpnAdmissionSet(r.Exact) {
		if !vpnValidHost(h) || compactDiscoveryTarget(h) || !allowed(h) || covered(roots, h, false) {
			continue
		}
		prior, e := r.Domains[h], r.Entries[h]
		if e.Status == "retired" {
			continue
		}
		restored := e.Status == "restored"
		promotionDay, promoted := vpnPromotionDue(prior, today)
		parking := vpnAdmissionTruthy(prior["parking_receipts"])
		monitored := prior["source"] == vpnMonitorCohort || (prior["source"] == "unknown_rotation" && parking)
		if archive[h] && !restored && !monitored && !promoted {
			continue
		}
		due := time.Time{}
		switch {
		case restored && prior["quarantine_status"] == "excluded":
			if prior["retirement_operation_id"] != e.Operation || !applied[e.Operation] {
				continue
			}
			due, err = time.Parse(vpnDayLayout, e.Restored)
			due = due.AddDate(0, 0, 1)
		case promoted:
			due = promotionDay
		case monitored:
			days := vpnMonitorAuditDays
			if parking {
				days = 9
			}
			due, err = time.Parse(vpnDayLayout, vpnAdmissionString(prior["cycle_key"]))
			due = due.AddDate(0, 0, days)
			if err == nil && !parking && vpnAdmissionTruthy(prior["next_check_after"]) {
				due, err = time.Parse(vpnDayLayout, vpnAdmissionString(prior["next_check_after"]))
			}
		case len(prior) == 0:
			// Python date.min, not the current date: unmeasured rules sort first.
			due = time.Time{}
		default:
			continue
		}
		if err != nil {
			return nil, err
		}
		if !today.Before(due) {
			priority := 2
			if parking && monitored {
				priority = 0
			} else if restored {
				priority = 1
			}
			rows = append(rows, vpnLifecycleDue{h, due, priority})
		}
	}
	return vpnLifecycleOrder(rows, r.Limit), nil
}

type vpnLifecycleResult struct {
	Targets  map[string]vpnAdmissionRow `json:"targets"`
	Recovery []string                   `json:"recovery"`
	Monitor  []string                   `json:"monitor"`
}

// Assemble both generation-bound lanes together, retaining the original order:
// recovery cap before policy filtering, critical monitor before degradation,
// archive suppression before admission, and the shared per-run resource bound.
func vpnLifecycleTargets(r vpnLifecycleRequest) (vpnLifecycleResult, error) {
	out := vpnLifecycleResult{Targets: r.Targets, Recovery: []string{}, Monitor: []string{}}
	if out.Targets == nil {
		out.Targets = map[string]vpnAdmissionRow{}
	}
	if _, ok := r.Categories["RU"]; !ok {
		return out, fmt.Errorf("missing RU category")
	}
	ru, protected, banned := vpnPlanningCoverage(r.Categories, r.Excluded)
	allowed := func(h string) bool { return vpnPlanningAllowed(h, protected, banned, r.Reviews) }
	newTarget := func(h, cohort, source string, published bool) vpnAdmissionRow {
		return vpnAdmissionRow{"host": h, "cohort": cohort, "type": "full", "rule": h, "url": "https://" + h + "/", "markers": "", "source": source, "published_rule": published, "direct_reasons": []string{}}
	}
	recovery, err := vpnRecoveryDue(r)
	if err != nil {
		return out, err
	}
	for _, h := range recovery {
		if !allowed(h) || covered(ru, h, false) || out.Targets[h] != nil {
			continue
		}
		e := r.Entries[h]
		m := r.New[h]
		if m == nil {
			m = vpnAdmissionRow{}
		}
		row := newTarget(h, vpnRecoveryCohort, "retired operation "+e.Operation, false)
		row["retirement_operation_id"] = e.Operation
		row["research"] = m
		if reasons, ok := m["reasons"]; ok {
			row["direct_reasons"] = reasons
		}
		out.Targets[h] = row
		out.Recovery = append(out.Recovery, h)
	}
	restored := map[string]bool{}
	for h, e := range r.Entries {
		if e.Status == "restored" {
			restored[h] = true
			delete(out.Targets, h)
		}
	}
	admittedRecovery := vpnAdmissionSet(out.Recovery)
	for h, p := range r.Domains {
		// Suppress historical UNKNOWN/monitor targets, not a new, admitted
		// recovery of the same retired exact rule. A parking retirement
		// can itself originate in the published monitor cohort.
		if p["source"] == vpnMonitorCohort && !admittedRecovery[h] {
			delete(out.Targets, h)
		}
	}
	r.Exact = r.Categories["RU"].Full
	r.Roots = r.Categories["RU"].Suffix
	due, err := vpnMonitorDue(r, allowed)
	if err != nil {
		return out, err
	}
	archive, pending := vpnAdmissionSet(r.Archive), vpnAdmissionSet(r.Pending)
	triggered := []string{}
	for h := range r.Health {
		p := r.Domains[h]
		retired := r.Entries[h].Status == "retired"
		if !r.Facts[h].Degraded || !ru.full[h] || archive[h] || retired || !allowed(h) || covered(rules{roots: ru.roots}, h, false) {
			continue
		}
		if len(p) > 0 && ((p["source"] != vpnMonitorCohort && p["source"] != "unknown_rotation") || vpnAdmissionTruthy(p["parking_receipts"]) || p["quarantine_status"] == "excluded" || p["quarantine_status"] == "promoted" || p["quarantine_status"] == "evicted") {
			continue
		}
		next := r.Day
		if v, ok := p["next_check_after"]; ok {
			next = vpnAdmissionString(v)
		}
		if !pending[h] && next > r.Day || p["cycle_key"] == r.Day && r.Facts[h].Credited {
			continue
		}
		triggered = append(triggered, h)
	}
	sort.Strings(triggered)
	triggeredSet := vpnAdmissionSet(triggered)
	critical := []string{}
	for _, h := range due {
		p := r.Domains[h]
		if vpnAdmissionTruthy(p["parking_receipts"]) || restored[h] || p["quarantine_status"] == "promoted" {
			critical = append(critical, h)
		}
	}
	archivedCount := 0
	for _, target := range out.Targets {
		if target["cohort"] == "weekly_unknown" {
			archivedCount++
		}
	}
	seen := map[string]bool{}
	admit := func(h string) {
		seen[h] = true
		parkingRotation := r.Domains[h]["source"] == "unknown_rotation" && vpnAdmissionTruthy(r.Domains[h]["parking_receipts"])
		if out.Targets[h] != nil && !(parkingRotation && out.Targets[h]["cohort"] == "weekly_unknown") {
			return
		}
		wasArchived := out.Targets[h] != nil && out.Targets[h]["cohort"] == "weekly_unknown"
		cohort, source := vpnMonitorCohort, "published exact parking monitor"
		if r.Domains[h]["source"] == "unknown_rotation" && !parkingRotation && (wasArchived || archivedCount < vpnPlanRunCap) {
			cohort, source = "weekly_unknown", "published rotation degradation"
			if !wasArchived {
				archivedCount++
			}
		} else if wasArchived {
			archivedCount--
		}
		row := newTarget(h, cohort, source, true)
		row["scheduler_degradation"] = triggeredSet[h]
		out.Targets[h] = row
		out.Monitor = append(out.Monitor, h)
	}
	if r.Limit > 0 {
		for _, h := range critical {
			if seen[h] {
				continue
			}
			if len(seen) == r.Limit {
				break
			}
			admit(h)
		}
		for _, h := range triggered {
			if seen[h] {
				continue
			}
			if len(seen) >= vpnPlanRunCap {
				break
			}
			admit(h)
		}
		for _, h := range due {
			if seen[h] {
				continue
			}
			if len(seen) >= r.Limit {
				break
			}
			admit(h)
		}
	}
	return out, nil
}
