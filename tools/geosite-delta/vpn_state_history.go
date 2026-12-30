package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strings"
	"time"
)

// Advisory scheduling metadata only: no evidence credit or rule authorization.
type vpnHistoryRequest struct {
	Row       vpnAdmissionRow            `json:"row"`
	Current   vpnAdmissionRow            `json:"current"`
	Previous  vpnAdmissionRow            `json:"previous"`
	Research  []vpnAdmissionRow          `json:"research"`
	Checked   string                     `json:"checked"`
	Source    any                        `json:"source"`
	Day       string                     `json:"day"`
	Proof     map[string]vpnAdmissionRow `json:"proof"`
	Published bool                       `json:"published"`
	Backoff   bool                       `json:"backoff"`
}

var vpnHistoryReceipts = []string{"success_receipts", "failure_receipts", "prohibited_receipts", "parking_receipts", "last_cycle_evidence"}

func vpnHistoryOrigin(row, research vpnAdmissionRow, checked string, source any) vpnAdmissionRow {
	fallback := row["first_source"]
	if !vpnAdmissionTruthy(fallback) {
		fallback = row["source"]
	}
	if !vpnAdmissionTruthy(fallback) {
		fallback = source
	}
	var best time.Time
	var label, quality any
	found := false
	add := func(stamp, candidateLabel, candidateQuality any) {
		at, err := time.Parse(time.RFC3339Nano, vpnAdmissionString(stamp))
		if err != nil {
			return
		}
		if !vpnAdmissionTruthy(candidateLabel) {
			candidateLabel = fallback
		}
		prefer := false
		if found && at.Equal(best) {
			a, b := candidateQuality == "observed", quality == "observed"
			if a != b {
				prefer = a
			} else if (candidateLabel == nil) != (label == nil) {
				prefer = candidateLabel != nil
			} else {
				prefer = fmt.Sprint(candidateLabel) < fmt.Sprint(label)
			}
		}
		if !found || at.Before(best) || prefer {
			best, label, quality, found = at.UTC(), candidateLabel, candidateQuality, true
		}
	}
	first := func(r vpnAdmissionRow) {
		q, ok := r["first_seen_quality"]
		if !ok {
			q = "retained_only"
		}
		add(r["first_seen_at"], r["first_source"], q)
	}
	visit := func(r vpnAdmissionRow, nested bool) {
		first(r)
		add(r["last_checked_at"], r["source"], "retained_only")
		for _, key := range vpnHistoryReceipts {
			if nested && key == "last_cycle_evidence" {
				continue
			}
			records := vpnAdmissionList(r[key])
			if !nested && vpnAdmissionMap(r[key]) != nil {
				records = []any{r[key]}
			}
			for _, rec := range records {
				add(vpnAdmissionMap(rec)["checked_at"], r["source"], "retained_only")
			}
		}
	}
	visit(row, false)
	for _, k := range []string{"legacy_weekly", "previous_daily_cycle"} {
		visit(vpnAdmissionMap(row[k]), true)
	}
	first(research)
	q := "observed"
	if len(row) > 0 {
		q = "retained_only"
	}
	add(checked, source, q)
	if !found {
		return vpnAdmissionRow{}
	}
	layout := "2006-01-02T15:04:05+00:00"
	if best.Nanosecond() != 0 {
		layout = "2006-01-02T15:04:05.000000+00:00"
	}
	return vpnAdmissionRow{"first_seen_at": best.Format(layout), "first_source": label, "first_seen_quality": quality}
}
func vpnHistoryDelay(kind string, count int) int {
	if kind == "temporary" {
		return []int{2, 4}[min(count-1, 1)]
	}
	return []int{3, 7, 14, 30, 60}[count-1]
}
func vpnHistoryBackoff(r vpnHistoryRequest) (vpnAdmissionRow, error) {
	row, old := r.Current, r.Previous
	kind := "stable"
	status := vpnAdmissionString(row["last_status"])
	switch status {
	case "UNKNOWN", "DEAD", "HTTPS_INVALID", "GEO_OR_WAF_BLOCKED", "PARKED", "HTTP_ONLY", "HTTPS_DOWNGRADE":
	default:
		return vpnAdmissionRow{}, nil
	}
	if status != "PARKED" && status != "HTTP_ONLY" && status != "HTTPS_DOWNGRADE" {
		for _, p := range r.Proof {
			n, ok := vpnEvidenceInt(p["http"])
			msg := p["error"]
			if !vpnAdmissionTruthy(msg) {
				msg = p["reason"]
			}
			if (ok && n >= 500 && n <= 599) || strings.Contains(fmt.Sprint(msg), "timeout") {
				kind = "temporary"
				break
			}
		}
	}
	count := 1
	if reflect.DeepEqual(old["last_status"], row["last_status"]) && vpnAdmissionString(old["vpn_failure_kind"]) == kind && reflect.DeepEqual(old["source"], row["source"]) && reflect.DeepEqual(old["rule_type"], row["rule_type"]) {
		if v, exists := old["vpn_stability"]; exists {
			n, ok := vpnEvidenceInt(v)
			if !ok || n < 0 {
				return nil, fmt.Errorf("invalid previous VPN stability")
			}
			count = int(min(n, 4) + 1)
		}
	}
	if count < 1 {
		return nil, fmt.Errorf("invalid VPN backoff")
	}
	day, err := time.Parse(vpnDayLayout, r.Day)
	if err != nil {
		return nil, err
	}
	out := vpnAdmissionRow{"vpn_failure_kind": kind, "vpn_stability": count, "next_check_after": day.AddDate(0, 0, vpnHistoryDelay(kind, count)).Format(vpnDayLayout)}
	if kind == "stable" && count >= 3 && !r.Published {
		out["vpn_suspended"] = true
	}
	return out, nil
}
func vpnHistoryCommand(raw []byte) error {
	var requests []vpnHistoryRequest
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	d.DisallowUnknownFields()
	if err := d.Decode(&requests); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF || requests == nil || len(requests) > 512 {
		return fmt.Errorf("invalid VPN history batch")
	}
	out := make([]vpnAdmissionRow, 0, len(requests))
	for _, r := range requests {
		meta := vpnAdmissionRow{}
		if len(r.Research) > 0 {
			meta = vpnHistoryOrigin(r.Row, r.Research[0], r.Checked, r.Source)
			for _, m := range r.Research[1:] {
				meta = vpnHistoryOrigin(meta, m, "", r.Source)
			}
		}
		if r.Backoff {
			b, err := vpnHistoryBackoff(r)
			if err != nil {
				return err
			}
			for k, v := range b {
				meta[k] = v
			}
		}
		out = append(out, meta)
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}

// Registry scheduling remains separate from registry proof and exclusion
// authority. Rows have already passed State's independent eligibility checks.
type vpnRegistrationScheduleRow struct {
	Published bool              `json:"published"`
	Cycle     string            `json:"cycle"`
	Retry     map[string]string `json:"retry"`
}
type vpnRegistrationScheduleRequest struct {
	Day   string                                `json:"day"`
	Daily bool                                  `json:"daily"`
	Rows  map[string]vpnRegistrationScheduleRow `json:"rows"`
}
type vpnRegistrationScheduleResult struct {
	Due   []string                     `json:"due"`
	Retry map[string]map[string]string `json:"retry"`
}

func vpnRegistryRetry(day time.Time, status string) (map[string]string, bool) {
	var days int
	switch status {
	case "registered":
		days = 7
	case "inconclusive":
		days = 3
	default:
		return nil, false
	}
	return map[string]string{"status": status, "checked_cycle": day.Format(vpnDayLayout), "next_cycle": day.AddDate(0, 0, days).Format(vpnDayLayout)}, true
}
func vpnRegistrationSchedule(r vpnRegistrationScheduleRequest) (vpnRegistrationScheduleResult, error) {
	out := vpnRegistrationScheduleResult{Due: []string{}, Retry: map[string]map[string]string{}}
	day, err := time.Parse(vpnDayLayout, r.Day)
	if err != nil || len(r.Rows) > 20000 {
		return out, fmt.Errorf("invalid registration schedule")
	}
	for host, row := range r.Rows {
		if r.Daily && row.Retry != nil {
			checked, err := time.Parse(vpnDayLayout, row.Retry["checked_cycle"])
			hint, ok := vpnRegistryRetry(checked, row.Retry["status"])
			if err != nil || !ok || !reflect.DeepEqual(hint, row.Retry) {
				return out, fmt.Errorf("invalid registration retry interval")
			}
			if checked.After(day) {
				return out, fmt.Errorf("registration retry hint from future cycle")
			}
			if hint["next_cycle"] > r.Day {
				continue
			}
		}
		out.Due = append(out.Due, host)
	}
	sort.Slice(out.Due, func(i, j int) bool {
		a, b := out.Due[i], out.Due[j]
		x, y := r.Rows[a], r.Rows[b]
		if x.Published != y.Published {
			return x.Published
		}
		if x.Cycle != y.Cycle {
			return x.Cycle < y.Cycle
		}
		return a < b
	})
	out.Due = out.Due[:min(len(out.Due), 40)]
	if r.Daily {
		for _, s := range []string{"registered", "inconclusive"} {
			out.Retry[s], _ = vpnRegistryRetry(day, s)
		}
	}
	return out, nil
}
func vpnRegistrationScheduleCommand(raw []byte) error {
	var r vpnRegistrationScheduleRequest
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF || r.Rows == nil {
		return fmt.Errorf("invalid registration schedule request")
	}
	out, err := vpnRegistrationSchedule(r)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}

// Read-side validation for the scheduler-owned State metadata. This is kept
// separate from evidence and publication authority: it validates only the
// bounded history/backoff hints and never changes State.
func vpnHistoryDate(value any) (time.Time, bool) {
	stamp, ok := value.(string)
	if !ok {
		return time.Time{}, false
	}
	day, err := time.Parse(vpnDayLayout, stamp)
	return day, err == nil && day.Format(vpnDayLayout) == stamp
}

func vpnHistoryValidateBackoff(row map[string]any) error {
	found := false
	for _, key := range []string{"next_check_after", "vpn_stability", "vpn_failure_kind", "vpn_suspended"} {
		if _, ok := row[key]; ok {
			found = true
			break
		}
	}
	if !found {
		return nil
	}
	if _, nextPresent := row["next_check_after"]; nextPresent {
		_, kindPresent := row["vpn_failure_kind"]
		_, stabilityPresent := row["vpn_stability"]
		_, suspendedPresent := row["vpn_suspended"]
		if !kindPresent && !stabilityPresent && !suspendedPresent {
			if row["eligibility_reason"] != "verified_no_direct_reason" ||
				row["quarantine_status"] != "active" || vpnAdmissionTruthy(row["published_rule"]) {
				return fmt.Errorf("invalid VPN backoff")
			}
			day, dayOK := vpnHistoryDate(row["cycle_key"])
			next, nextOK := vpnHistoryDate(row["next_check_after"])
			if !dayOK || !nextOK || !day.AddDate(0, 0, 21).Equal(next) {
				return fmt.Errorf("invalid VPN backoff date")
			}
			return nil
		}
	}
	kind, ok := row["vpn_failure_kind"].(string)
	countRaw, countOK := vpnEvidenceInt(row["vpn_stability"])
	if !ok || (kind != "temporary" && kind != "stable") || !countOK || countRaw < 1 || countRaw > 5 {
		return fmt.Errorf("invalid VPN backoff")
	}
	day, dayOK := vpnHistoryDate(row["cycle_key"])
	next, nextOK := vpnHistoryDate(row["next_check_after"])
	if !dayOK || !nextOK || !day.AddDate(0, 0, vpnHistoryDelay(kind, int(countRaw))).Equal(next) {
		return fmt.Errorf("invalid VPN backoff date")
	}
	if _, present := row["vpn_suspended"]; present &&
		(row["vpn_suspended"] != true || kind != "stable" || countRaw < 3 ||
			vpnAdmissionTruthy(row["published_rule"]) || row["source"] == "unknown_rotation") {
		return fmt.Errorf("invalid VPN suspension")
	}
	return nil
}

func vpnHistoryValidateRetry(row map[string]any) error {
	raw, exists := row["registration_retry"]
	if !exists {
		return nil
	}
	hint := journalObject(raw)
	if hint == nil || len(hint) != 3 {
		return fmt.Errorf("invalid registration retry hint")
	}
	status, ok := hint["status"].(string)
	checked, checkedOK := vpnHistoryDate(hint["checked_cycle"])
	next, nextOK := vpnHistoryDate(hint["next_cycle"])
	days := 0
	switch status {
	case "inconclusive":
		days = 3
	case "registered":
		days = 7
	}
	if !ok || days == 0 || !checkedOK || !nextOK || !checked.AddDate(0, 0, days).Equal(next) {
		return fmt.Errorf("invalid registration retry interval")
	}
	cycle, cycleOK := vpnHistoryDate(row["cycle_key"])
	failures, failuresOK := vpnEvidenceInt(row["consecutive_failure_cycles"])
	if !cycleOK || cycle.IsZero() || row["quarantine_status"] != "quarantined" || !failuresOK || failures < 3 {
		return fmt.Errorf("registration retry hint outside daily negative streak")
	}
	return nil
}

func vpnHistoryValidateState(q map[string]any) error {
	domains := journalObject(q["domains"])
	if domains == nil || len(domains) > 20000 {
		return fmt.Errorf("invalid scheduler State domains")
	}
	for host, raw := range domains {
		row := journalObject(raw)
		if row == nil {
			return fmt.Errorf("invalid scheduler State row")
		}
		if err := vpnHistoryValidateBackoff(row); err != nil {
			return fmt.Errorf("%s: %w", host, err)
		}
		if err := vpnHistoryValidateRetry(row); err != nil {
			return fmt.Errorf("%s: %w", host, err)
		}
	}
	seenRaw, seenExists := q["scheduler_seen"]
	seen := journalObject(seenRaw)
	if !seenExists {
		seen = map[string]any{}
	} else if seen == nil {
		return fmt.Errorf("invalid scheduler state")
	}
	if len(seen) > 4000 {
		return fmt.Errorf("invalid scheduler state")
	}
	for host, raw := range seen {
		day, ok := vpnHistoryDate(raw)
		if !vpnValidHost(host) || compactDiscoveryTarget(host) || !ok || day.IsZero() {
			return fmt.Errorf("invalid scheduler seen entry")
		}
	}
	pendingRaw, pendingExists := q["vpn_pending"]
	pending := journalObject(pendingRaw)
	if !pendingExists {
		pending = map[string]any{}
	} else if pending == nil {
		return fmt.Errorf("invalid pending scheduler state")
	}
	if len(pending) > 4000 {
		return fmt.Errorf("invalid pending scheduler state")
	}
	cohorts := map[string]bool{
		"weekly_unknown": true, "weekly_delta": true, "weekly_hold": true,
		"corporate_audit": true, vpnMonitorCohort: true,
		vpnRecoveryCohort: true,
	}
	for host, raw := range pending {
		meta := journalObject(raw)
		if !vpnValidHost(host) || compactDiscoveryTarget(host) || meta == nil || len(meta) != 3 ||
			!cohorts[journalString(meta["cohort"])] ||
			(meta["type"] != "full" && meta["type"] != "domain") {
			return fmt.Errorf("invalid pending VPN target")
		}
		if _, ok := vpnHistoryDate(meta["since"]); !ok {
			return fmt.Errorf("invalid pending VPN date")
		}
	}
	firstRaw, firstExists := q["scheduler_first_observation"]
	first := journalObject(firstRaw)
	if !firstExists {
		first = map[string]any{}
	} else if first == nil {
		return fmt.Errorf("invalid scheduler provenance")
	}
	if len(first) > 4000 {
		return fmt.Errorf("invalid scheduler provenance")
	}
	for host, raw := range first {
		meta := journalObject(raw)
		quality := journalString(meta["first_seen_quality"])
		if !seenHost(seen, host) || meta == nil || len(meta) != 3 ||
			(quality != "observed" && quality != "retained_only") {
			return fmt.Errorf("invalid pending first observation")
		}
		if _, ok := meta["first_source"].(string); !ok {
			return fmt.Errorf("invalid pending first observation")
		}
		stamp := journalString(meta["first_seen_at"])
		if _, err := time.Parse(time.RFC3339Nano, stamp); err != nil {
			return fmt.Errorf("invalid pending first observation time")
		}
	}
	return nil
}

func seenHost(seen map[string]any, host string) bool {
	_, ok := seen[host]
	return ok
}

func vpnHistoryValidateCommand(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var request map[string]any
	if err := decoder.Decode(&request); err != nil || request == nil || decoder.Decode(new(any)) != io.EOF {
		return fmt.Errorf("invalid VPN State validation request")
	}
	if err := vpnHistoryValidateState(request); err != nil {
		return err
	}
	_, err := os.Stdout.Write([]byte("{}\n"))
	return err
}
