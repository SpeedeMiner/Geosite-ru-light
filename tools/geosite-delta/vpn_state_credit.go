package main

import (
	"fmt"
	"time"
)

// Credit decisions use only the prior cycle and the current observation.
// Receipt validation and publication authority remain in the State validator.
type creditCycle struct {
	Cycle     string       `json:"cycle_key"`
	Week      string       `json:"last_week_key"`
	Checked   string       `json:"last_checked_at"`
	Source    string       `json:"source"`
	Rule      string       `json:"rule_type"`
	Published bool         `json:"published_rule"`
	Run       string       `json:"last_run_id"`
	Early     bool         `json:"early_rehearsal"`
	Good      int          `json:"consecutive_success_cycles"`
	Bad       int          `json:"consecutive_failure_cycles"`
	Previous  *creditCycle `json:"previous_daily_cycle"`
}

type creditRequest struct {
	Host                string       `json:"host"`
	Source              string       `json:"source"`
	Rule                string       `json:"rule"`
	Published           bool         `json:"published"`
	Checked             string       `json:"checked"`
	Day                 string       `json:"day"`
	Run                 string       `json:"run"`
	Daily               bool         `json:"daily"`
	Scheduled           bool         `json:"scheduled"`
	EarlyAllowed        bool         `json:"early_allowed"`
	Prior               *creditCycle `json:"prior"`
	Values              []string     `json:"values"`
	Contradictory       bool         `json:"contradictory"`
	SingleRUUnconfirmed bool         `json:"single_ru_unconfirmed,omitempty"`
	RotationDays        int          `json:"rotation_days,omitempty"`
}

type creditResult struct {
	Skip       bool   `json:"skip"`
	SameDay    bool   `json:"same_day"`
	Continuous bool   `json:"continuous"`
	Early      bool   `json:"early"`
	Good       int    `json:"good"`
	Bad        int    `json:"bad"`
	Status     string `json:"status"`
	Verdict    string `json:"verdict"`
}

func creditPublished(c *creditCycle) bool {
	return c != nil && (c.Source == "unknown_rotation" || c.Published)
}

func creditDay(s string) (time.Time, error) { return time.Parse("2006-01-02", s) }

func decideCredit(r creditRequest) (creditResult, error) {
	var out creditResult
	day, err := creditDay(r.Day)
	if err != nil {
		return out, fmt.Errorf("invalid credit day")
	}
	checked, err := time.Parse(time.RFC3339Nano, r.Checked)
	if err != nil {
		return out, fmt.Errorf("invalid credit timestamp")
	}
	prior := r.Prior
	var previous *creditCycle
	if r.Daily {
		checked = checked.UTC()
		if checked.Format("2006-01-02") != r.Day {
			return out, fmt.Errorf("observation outside UTC cycle")
		}
		if prior != nil && prior.Cycle != "" {
			last, err := time.Parse(time.RFC3339Nano, prior.Checked)
			old, dayErr := creditDay(prior.Cycle)
			if err != nil || dayErr != nil {
				return out, fmt.Errorf("invalid prior daily cycle")
			}
			if !checked.After(last) || day.Before(old) {
				out.Skip = true
				return out, nil
			}
			previous = prior
			if day.Equal(old) {
				out.SameDay = true
				previous = prior.Previous
			} else if checked.Sub(last) < 20*time.Hour {
				out.Skip = true
				return out, nil
			}
		}
		if previous != nil {
			old, err := creditDay(previous.Cycle)
			last, e := time.Parse(time.RFC3339Nano, previous.Checked)
			if err != nil || e != nil {
				return out, fmt.Errorf("invalid credit baseline")
			}
			interval := 24 * time.Hour
			continuousTime := day.Sub(old) == interval
			if r.Published {
				period := 9
				if r.Source == "unknown_rotation" && r.RotationDays > 0 {
					period = r.RotationDays
				}
				if period > 25000 {
					return out, fmt.Errorf("invalid rotation period")
				}
				elapsed := day.Sub(old)
				continuousTime = elapsed >= time.Duration(max(1, period-1))*24*time.Hour && elapsed <= time.Duration(period+1)*24*time.Hour
			}
			out.Continuous = previous.Source == r.Source && creditPublished(previous) == r.Published &&
				previous.Rule == r.Rule+":" && continuousTime && checked.Sub(last) >= 20*time.Hour
		}
	} else {
		observed := time.Date(checked.Year(), checked.Month(), checked.Day(), 0, 0, 0, 0, time.UTC)
		anchor := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
		out.Early = r.EarlyAllowed && day.Equal(anchor) && !observed.Before(anchor.AddDate(0, 0, -2)) && observed.Before(anchor)
		if !out.Early && (observed.Before(day) || !observed.Before(day.AddDate(0, 0, 7))) {
			return out, fmt.Errorf("observation outside scheduled week")
		}
		previous = prior
		if prior != nil {
			old, err := creditDay(prior.Week)
			if err != nil {
				return out, fmt.Errorf("invalid prior weekly cycle")
			}
			replace := prior.Early && !out.Early && r.Scheduled && prior.Week == r.Day
			if prior.Run == r.Run || (!old.Before(day) && !replace) {
				out.Skip = true
				return out, nil
			}
			interval := 7 * 24 * time.Hour
			if r.Published {
				interval = 63 * 24 * time.Hour
			}
			out.Continuous = prior.Source == r.Source && creditPublished(prior) == r.Published &&
				prior.Rule == r.Rule+":" && day.Sub(old) == interval
		}
	}
	if out.Continuous && previous != nil {
		out.Good = previous.Good
		out.Bad = previous.Bad
	}
	values := map[string]bool{}
	for _, v := range r.Values {
		values[v] = true
	}
	prohibited := []string{"PARKED", "HTTPS_INVALID", "HTTP_ONLY", "HTTPS_DOWNGRADE", "GEO_OR_WAF_BLOCKED"}
	hasProhibited := false
	out.Verdict = "UNKNOWN"
	for _, v := range prohibited {
		if values[v] {
			hasProhibited = true
			out.Verdict = v
			break
		}
	}
	if len(values) > 1 || hasProhibited || r.Contradictory {
		out.Good = 0
		out.Bad = 0
		out.Status = "quarantined"
	} else if values["ALIVE_RU"] || values["INFRA_EXPECTED"] {
		for v := range values {
			out.Verdict = v
		}
		out.Good++
		out.Bad = 0
		out.Status = "active"
	} else if values["UNKNOWN"] || values["DEAD"] {
		for v := range values {
			out.Verdict = v
		}
		out.Good = 0
		if r.SingleRUUnconfirmed {
			out.Bad = 0
		} else {
			out.Bad++
		}
		out.Status = "quarantined"
	} else {
		out.Good = 0
		out.Bad = 0
		out.Status = "quarantined"
	}
	return out, nil
}
