package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"time"
)

// Assemble a credited observation. Evidence admission and terminal archive
// checks occur before this operation. The caller validates the resulting State.
type vpnAssemblyRequest struct {
	Host              string                     `json:"host"`
	Source            string                     `json:"source"`
	Rule              string                     `json:"rule"`
	Run               string                     `json:"run"`
	Day               string                     `json:"day"`
	Checked           string                     `json:"checked"`
	ASNs              []string                   `json:"asns"`
	Daily             bool                       `json:"daily"`
	Published         bool                       `json:"published"`
	ExplicitPublished bool                       `json:"explicit_published"`
	ManualReview      bool                       `json:"manual_review"`
	Previous          vpnAdmissionRow            `json:"previous"`
	Prior             vpnAdmissionRow            `json:"prior"`
	Credit            creditResult               `json:"credit"`
	Cycle             vpnAdmissionRow            `json:"cycle"`
	Prohibited        bool                       `json:"prohibited"`
	History           vpnHistoryRequest          `json:"history"`
	Backoff           bool                       `json:"backoff"`
	Proof             map[string]vpnAdmissionRow `json:"proof"`
	PublicIPs         []string                   `json:"public_ips"`
	Seeds             any                        `json:"seeds"`
	Traffic           any                        `json:"traffic"`
}

func vpnAssemble(r vpnAssemblyRequest) (vpnAdmissionRow, error) {
	singleRU := len(r.ASNs) == 1 && vpnAdmissionString(r.Cycle["quorum_mode"]) == "single_ru_asn"
	if !vpnValidHost(r.Host) || compactDiscoveryTarget(r.Host) || r.Credit.Skip ||
		(r.Rule != "full" && r.Rule != "domain") || !vpnStateSources[r.Source] ||
		(len(r.ASNs) < 2 && !singleRU) || r.Cycle == nil || r.Credit.Good < 0 || r.Credit.Bad < 0 {
		return nil, fmt.Errorf("invalid credited VPN observation")
	}
	c := r.Credit
	asns := make([]any, len(r.ASNs))
	for i, asn := range r.ASNs {
		asns[i] = asn
	}
	row := vpnAdmissionRow{"domain": r.Host, "rule_type": r.Rule + ":", "source": r.Source,
		"consecutive_success_cycles": json.Number(strconv.Itoa(c.Good)), "consecutive_failure_cycles": json.Number(strconv.Itoa(c.Bad)),
		"last_run_id": r.Run, "last_status": c.Verdict, "last_asns": asns,
		"last_checked_at": r.Checked, "quarantine_status": c.Status}
	if singleRU {
		row["quorum_mode"] = "single_ru_asn"
	}
	if r.ExplicitPublished {
		row["published_rule"] = true
	}
	if r.Daily {
		row["cycle_key"] = r.Day
		row["previous_daily_cycle"] = r.Previous
		if legacy, ok := r.Prior["legacy_weekly"]; ok {
			row["legacy_weekly"] = legacy
		} else if len(r.Prior) > 0 && !vpnAdmissionTruthy(r.Prior["cycle_key"]) {
			row["legacy_weekly"] = r.Prior
		}
	} else {
		row["last_week_key"] = r.Day
	}
	if c.Early {
		row["early_rehearsal"] = true
	}
	if r.ManualReview {
		row["manual_removal_review"] = true
	}
	r.Cycle["reasons"] = journalCycleReasons(r.Cycle)
	patch := vpnReceiptPatch(vpnReceiptRequest{Previous: r.Previous, Prior: r.Prior, Cycle: r.Cycle,
		Daily: r.Daily, Continuous: c.Continuous, Day: r.Day, Published: r.Published,
		Prohibited: r.Prohibited, Good: c.Good, Bad: c.Bad})
	for k, v := range patch {
		row[k] = v
	}
	h := r.History
	meta := vpnAdmissionRow{}
	if len(h.Research) > 0 {
		meta = vpnHistoryOrigin(h.Row, h.Research[0], h.Checked, h.Source)
		for _, m := range h.Research[1:] {
			meta = vpnHistoryOrigin(meta, m, "", h.Source)
		}
	}
	if r.Backoff {
		h.Current = row
		h.Previous = r.Previous
		h.Day = r.Day
		h.Proof = r.Proof
		h.Published = r.Published
		b, err := vpnHistoryBackoff(h)
		if err != nil {
			return nil, err
		}
		for k, v := range b {
			meta[k] = v
		}
	}
	for k, v := range meta {
		row[k] = v
	}
	if c.Good >= 2 && !r.Published {
		public := map[string]bool{}
		for _, ip := range r.PublicIPs {
			public[ip] = true
		}
		if reason := journalPromotionEligibility(row, public, r.Seeds, r.Traffic); reason != "" {
			row["eligibility_reason"] = reason
			if r.Daily && reason == "verified_no_direct_reason" && !vpnCycleAllRUCore(r.Cycle) {
				day, err := time.Parse(vpnDayLayout, r.Day)
				if err != nil {
					return nil, err
				}
				row["next_check_after"] = day.AddDate(0, 0, 21).Format(vpnDayLayout)
			}
		} else {
			row["quarantine_status"] = "ready_for_promotion"
		}
	}
	return row, nil
}

func vpnCycleAllRUCore(cycle vpnAdmissionRow) bool {
	asns := vpnAdmissionMap(cycle["asns"])
	if len(asns) == 0 {
		return false
	}
	for _, raw := range asns {
		if vpnAdmissionMap(raw)["ru_core"] != true {
			return false
		}
	}
	return true
}
