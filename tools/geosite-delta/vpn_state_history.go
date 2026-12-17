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
	switch vpnAdmissionString(row["last_status"]) {
	case "UNKNOWN", "DEAD", "HTTPS_INVALID", "GEO_OR_WAF_BLOCKED":
	default:
		return vpnAdmissionRow{}, nil
	}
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
