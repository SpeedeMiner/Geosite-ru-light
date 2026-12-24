package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

// The planner stores pending origins only. Full historical State receipt
// normalization and authorization stay with the independent State reader.
type vpnPlanOrigin struct {
	Meta  vpnAdmissionRow `json:"meta"`
	Stamp string          `json:"stamp"`
}

// Match scheduling_stamp in the legacy planner. A missing or invalid
// timestamp cannot establish an observation date.
func vpnFinalizeOrigins(queue map[string]vpnAdmissionRow, state map[string]any) (map[string]vpnPlanOrigin, map[string]vpnPlanOrigin) {
	current, prior := map[string]vpnPlanOrigin{}, map[string]vpnPlanOrigin{}
	origin := func(meta vpnAdmissionRow) vpnPlanOrigin {
		stamp := ""
		if at, err := time.Parse(time.RFC3339Nano, vpnAdmissionString(meta["first_seen_at"])); err == nil {
			stamp = at.UTC().Format(time.RFC3339Nano)
		}
		return vpnPlanOrigin{Meta: meta, Stamp: stamp}
	}
	for h, meta := range queue {
		current[h] = origin(meta)
	}
	for h, raw := range journalObject(state["scheduler_first_observation"]) {
		if m := journalObject(raw); m != nil {
			prior[h] = origin(m)
		}
	}
	return current, prior
}

type vpnFinalizeRequest struct {
	Day        string                      `json:"day"`
	Planned    string                      `json:"planned"`
	Categories map[string]officialCategory `json:"categories"`
	Reviews    map[string]string           `json:"reviews"`
	Excluded   []string                    `json:"excluded"`
	Targets    map[string]vpnAdmissionRow  `json:"targets"`
	Domains    map[string]vpnAdmissionRow  `json:"domains"`
	Queue      map[string]vpnPlanOrigin    `json:"queue"`
	PriorMeta  map[string]vpnPlanOrigin    `json:"prior_meta"`
	PriorQueue []string                    `json:"prior_queue"`
	Seen       map[string]string           `json:"seen"`
	Pending    map[string]struct {
		Since string `json:"since"`
	} `json:"pending"`
	Facts    map[string]vpnAdmissionFact `json:"facts"`
	Holds    map[string]bool             `json:"holds"`
	Recovery []string                    `json:"recovery"`
	Monitor  []string                    `json:"monitor"`
}
type vpnFinalizeResult struct {
	Targets      map[string]vpnAdmissionRow `json:"targets"`
	Seen         map[string]string          `json:"seen"`
	FirstPending map[string]vpnAdmissionRow `json:"first_pending"`
	Discovery    []vpnAdmissionRow          `json:"discovery_cohort"`
	Schedule     vpnSchedulerResult         `json:"schedule"`
}

func vpnPendingOrigin(prior, research vpnPlanOrigin, planned, source, legacy string, hasPrior bool) vpnAdmissionRow {
	type candidate struct {
		at      time.Time
		label   string
		quality string
	}
	candidates := []candidate{}
	fallback := vpnAdmissionString(prior.Meta["first_source"])
	if fallback == "" {
		fallback = vpnAdmissionString(prior.Meta["source"])
	}
	if fallback == "" {
		fallback = source
	}
	add := func(stamp, label, quality string) {
		at, err := time.Parse(time.RFC3339Nano, stamp)
		if err != nil {
			return
		}
		if label == "" {
			label = fallback
		}
		candidates = append(candidates, candidate{at.UTC(), label, quality})
	}
	origin := func(o vpnPlanOrigin) string {
		if q, ok := o.Meta["first_seen_quality"]; ok {
			return vpnAdmissionString(q)
		}
		return "retained_only"
	}
	add(prior.Stamp, vpnAdmissionString(prior.Meta["first_source"]), origin(prior))
	quality := origin(research)
	raw := vpnAdmissionString(research.Meta["first_seen_at"])
	if legacy != "" && !hasPrior && raw[:min(10, len(raw))] > legacy {
		quality = "retained_only"
	}
	add(research.Stamp, vpnAdmissionString(research.Meta["first_source"]), quality)
	if legacy == "" {
		quality = "observed"
		if len(prior.Meta) > 0 {
			quality = "retained_only"
		}
		add(planned, source, quality)
	}
	if len(candidates) == 0 {
		return nil
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if !a.at.Equal(b.at) {
			return a.at.Before(b.at)
		}
		if (a.quality == "observed") != (b.quality == "observed") {
			return a.quality == "observed"
		}
		return a.label < b.label
	})
	c := candidates[0]
	layout := "2006-01-02T15:04:05+00:00"
	if c.at.Nanosecond() != 0 {
		layout = "2006-01-02T15:04:05.000000+00:00"
	}
	return vpnAdmissionRow{"first_seen_at": c.at.Format(layout), "first_source": c.label, "first_seen_quality": c.quality}
}

// Finish the entire deterministic daily scheduling phase in one call. All
// dates, seen-map pruning and lanes are computed before the retained output is
// exposed, including deferred candidates. No evidence is awarded here.
func vpnFinalizeDaily(r vpnFinalizeRequest) (vpnFinalizeResult, error) {
	out := vpnFinalizeResult{Targets: map[string]vpnAdmissionRow{}, Seen: map[string]string{}, FirstPending: map[string]vpnAdmissionRow{}, Discovery: []vpnAdmissionRow{}}
	day, err := time.Parse(vpnDayLayout, r.Day)
	if err != nil {
		return out, err
	}
	if _, ok := r.Categories["RU"]; !ok {
		return out, fmt.Errorf("missing RU category")
	}
	ru, protected, banned := vpnPlanningCoverage(r.Categories, r.Excluded)
	recovery, monitor, previousQueue := vpnAdmissionSet(r.Recovery), vpnAdmissionSet(r.Monitor), vpnAdmissionSet(r.PriorQueue)
	archived := []string{}
	candidates := map[string]bool{}
	for h, t := range r.Targets {
		if t["cohort"] == "weekly_unknown" {
			archived = append(archived, h)
		} else {
			candidates[h] = true
		}
	}
	if len(archived) > vpnPlanRunCap {
		return out, fmt.Errorf("archive rotation exceeds per-run shard limit")
	}
	// Reuse the existing scheduler's typed request, oldest/due computation and
	// lanes rather than maintaining a second ranking implementation.
	s := vpnSchedulerRequest{Targets: map[string]vpnSchedulerTarget{}, Domains: map[string]vpnSchedulerPrior{}, Pending: r.Pending, Seen: r.Seen, Day: r.Day, Archived: archived, Recovery: r.Recovery, Monitor: r.Monitor, Cap: vpnPlanRunCap - len(archived)}
	raw, err := json.Marshal(r.Targets)
	if err != nil {
		return out, err
	}
	if err = json.Unmarshal(raw, &s.Targets); err != nil {
		return out, err
	}
	for h, p := range r.Domains {
		prior := vpnSchedulerPrior{Cycle: vpnAdmissionString(p["cycle_key"]), Week: vpnAdmissionString(p["last_week_key"]), NextCheck: vpnAdmissionString(p["next_check_after"]), LastChecked: vpnAdmissionString(p["last_checked_at"])}
		if vpnAdmissionTruthy(p["parking_receipts"]) {
			prior.ParkingReceipts = []json.RawMessage{json.RawMessage("true")}
		}
		s.Domains[h] = prior
	}
	yesterday := day.AddDate(0, 0, -1).Format(vpnDayLayout)
	for h := range candidates {
		p, t := r.Domains[h], r.Targets[h]
		count, ok := vpnEvidenceInt(p["consecutive_success_cycles"])
		if !monitor[h] && !recovery[h] && p["cycle_key"] == yesterday && ok && count == 1 {
			reasons := vpnAdmissionSet(s.Targets[h].DirectReasons)
			reasons["ru_asn_ip"] = true
			confirm := t["source"] == "manual hold review only"
			for _, reason := range r.Facts[h].Reasons {
				confirm = confirm || reasons[reason]
			}
			if confirm {
				s.Confirm = append(s.Confirm, h)
			}
		}
	}
	for h, v := range r.Seen {
		_, queued := r.Queue[h]
		_, tracked := r.Domains[h]
		_, pending := r.Pending[h]
		terminal := false
		switch r.Domains[h]["quarantine_status"] {
		case "promoted", "excluded", "evicted":
			terminal = true
		}
		allowed := vpnPlanningAllowed(h, protected, banned, r.Reviews) && !terminal
		if (allowed || candidates[h] && r.Holds[h]) && !covered(ru, h, false) && (queued || tracked || pending || candidates[h]) {
			out.Seen[h] = v
		}
	}
	names := []string{}
	for h := range candidates {
		first, e := s.oldest(h, day)
		if e != nil {
			return out, e
		}
		out.Seen[h] = first.Format(vpnDayLayout)
		names = append(names, h)
	}
	if len(out.Seen) > 4000 {
		return out, fmt.Errorf("VPN scheduler backlog exceeds cap")
	}
	for h, m := range r.PriorMeta {
		_, seen := out.Seen[h]
		_, tracked := r.Domains[h]
		if seen && !tracked {
			out.FirstPending[h] = m.Meta
		}
	}
	sort.Strings(names)
	for _, h := range names {
		if _, tracked := r.Domains[h]; tracked {
			continue
		}
		prior, hasPrior := r.PriorMeta[h]
		research, queued := r.Queue[h]
		source := vpnAdmissionString(r.Targets[h]["cohort"])
		switch source {
		case "weekly_delta", "weekly_hold":
			source = "external_candidate"
		case "weekly_unknown":
			source = "unknown_rotation"
		}
		meta := vpnPendingOrigin(prior, research, r.Planned, source, r.Seen[h], hasPrior)
		if meta == nil {
			continue
		}
		if hasPrior || !queued {
			out.FirstPending[h] = meta
		}
		if vpnAdmissionTruthy(r.Targets[h]["published_rule"]) || recovery[h] || monitor[h] {
			continue
		}
		_, legacy := r.Seen[h]
		if !hasPrior && !previousQueue[h] && !legacy && meta["first_seen_quality"] == "observed" {
			row := vpnAdmissionRow{"host": h}
			for k, v := range meta {
				row[k] = v
			}
			out.Discovery = append(out.Discovery, row)
		}
	}
	s.Seen = out.Seen
	out.Schedule, err = vpnSelectCandidates(s)
	if err != nil {
		return out, err
	}
	for _, h := range out.Schedule.Keep {
		out.Targets[h] = r.Targets[h]
	}
	return out, nil
}
