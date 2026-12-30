package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"regexp"
	"time"
)

const vpnBindingKey = "vpn_plan_binding"
const vpnLegacyBudgetKey = "vpn_daily_budget"

var vpnBindingNumber = regexp.MustCompile(`^[1-9][0-9]*$`)

func vpnBindingDay(v any) (time.Time, bool) {
	s, ok := v.(string)
	if !ok {
		return time.Time{}, false
	}
	d, err := time.Parse(vpnDayLayout, s)
	return d, err == nil && d.Format(vpnDayLayout) == s
}

func vpnBindingMatches(v any, pattern *regexp.Regexp) bool {
	s, ok := v.(string)
	return ok && pattern.MatchString(s)
}

func vpnBindingKeys(row map[string]any, keys ...string) bool {
	if row == nil || len(row) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, ok := row[key]; !ok {
			return false
		}
	}
	return true
}

func vpnBindingRow(row map[string]any, legacy bool) bool {
	keys := []string{"run", "attempt", "base", "plan_sha256", "prior_tip", "hosts", "candidates", "batches"}
	if !legacy {
		keys = append(keys, "cycle_key")
		if _, exists := row["rotation_days"]; exists {
			keys = append(keys, "rotation_days")
			period, ok := vpnEvidenceInt(row["rotation_days"])
			if !ok || period < 1 || period > 25000 {
				return false
			}
		}
	}
	if !vpnBindingKeys(row, keys...) || !vpnBindingMatches(row["run"], vpnBindingNumber) ||
		!vpnBindingMatches(row["attempt"], vpnBindingNumber) || !vpnBindingMatches(row["base"], vpnCommitID) ||
		!vpnBindingMatches(row["plan_sha256"], vpnStateSHA) ||
		(row["prior_tip"] != nil && !vpnBindingMatches(row["prior_tip"], vpnCommitID)) {
		return false
	}
	hosts, h := vpnEvidenceInt(row["hosts"])
	candidates, c := vpnEvidenceInt(row["candidates"])
	batches, b := vpnEvidenceInt(row["batches"])
	cap := int64(vpnPlanRunCap)
	minHosts := int64(0)
	if legacy {
		cap = 80
		minHosts = 1
	}
	if !h || !c || !b || hosts < minHosts || hosts > cap || candidates < 0 || candidates > hosts ||
		!vpnValidBatchCount(int(hosts), int(batches)) {
		return false
	}
	if legacy {
		return candidates <= 40
	}
	_, valid := vpnBindingDay(row["cycle_key"])
	return valid
}

// Legacy reservations are validated for compatibility and never consulted as a quota.
func vpnValidateBinding(state map[string]any) error {
	if raw, exists := state[vpnLegacyBudgetKey]; exists {
		ledger := journalObject(raw)
		if !vpnBindingKeys(ledger, "cycle_key", "bootstrap_blocked", "reservations") {
			return fmt.Errorf("invalid daily VPN budget ledger")
		}
		_, dayOK := vpnBindingDay(ledger["cycle_key"])
		blocked, ok := ledger["bootstrap_blocked"].(bool)
		rows, listOK := ledger["reservations"].([]any)
		if !dayOK || !ok || !listOK || len(rows) > 4 || (blocked && len(rows) > 0) {
			return fmt.Errorf("invalid daily VPN budget ledger")
		}
		seen := map[[2]string]bool{}
		var hosts, candidates, batches int64
		for _, rawRow := range rows {
			row := journalObject(rawRow)
			if !vpnBindingRow(row, true) {
				return fmt.Errorf("invalid daily VPN reservation")
			}
			id := [2]string{row["run"].(string), row["attempt"].(string)}
			if seen[id] {
				return fmt.Errorf("invalid daily VPN reservation")
			}
			seen[id] = true
			h, _ := vpnEvidenceInt(row["hosts"])
			c, _ := vpnEvidenceInt(row["candidates"])
			b, _ := vpnEvidenceInt(row["batches"])
			hosts += h
			candidates += c
			batches += b
		}
		if hosts > 80 || candidates > 40 || batches > 4 {
			return fmt.Errorf("daily VPN reservations exceed budget")
		}
	}
	if raw, exists := state[vpnBindingKey]; exists && !vpnBindingRow(journalObject(raw), false) {
		return fmt.Errorf("invalid current VPN plan binding")
	}
	return nil
}

func vpnBindingPlan(plan map[string]any, digest any) (map[string]any, error) {
	rows, ok := plan["targets"].([]any)
	if !ok || len(rows) > vpnPlanRunCap {
		return nil, fmt.Errorf("invalid per-run VPN targets")
	}
	seen := map[string]bool{}
	candidates := 0
	for _, raw := range rows {
		row := journalObject(raw)
		host, ok := row["host"].(string)
		if !ok || !vpnValidHost(host) || compactDiscoveryTarget(host) || seen[host] {
			return nil, fmt.Errorf("invalid VPN target membership")
		}
		seen[host] = true
		if _, ok := row["cohort"].(string); !ok {
			return nil, fmt.Errorf("invalid VPN target cohort")
		}
		if row["cohort"] != "weekly_unknown" {
			candidates++
		}
	}
	count, ok := vpnEvidenceInt(plan["batch_count"])
	if !ok || !vpnValidBatchCount(len(rows), int(count)) {
		return nil, fmt.Errorf("invalid VPN partition")
	}
	batches := int(count)
	if _, ok := plan["state_tip"]; !ok {
		return nil, fmt.Errorf("invalid plan state tip")
	}
	row := map[string]any{"cycle_key": plan["cycle_key"], "run": plan["source_run"], "attempt": plan["source_attempt"],
		"base": plan["source_sha"], "plan_sha256": digest, "prior_tip": plan["state_tip"],
		"hosts": json.Number(fmt.Sprint(len(rows))), "candidates": json.Number(fmt.Sprint(candidates)), "batches": json.Number(fmt.Sprint(batches))}
	if rotation := journalObject(plan["rotation"]); rotation != nil {
		size, sizeOK := vpnEvidenceInt(rotation["snapshot_size"])
		period, periodOK := vpnEvidenceInt(rotation["partitions"])
		if !sizeOK || !periodOK || size < 1 || size > 1000000 || period != (size+vpnRotationMax-1)/vpnRotationMax {
			return nil, fmt.Errorf("invalid VPN rotation period")
		}
		row["rotation_days"] = rotation["partitions"]
	}
	if !vpnBindingRow(row, false) {
		return nil, fmt.Errorf("invalid current VPN plan binding")
	}
	return row, nil
}

func vpnReserveBinding(state, plan map[string]any, digest, today any) (map[string]any, error) {
	if err := vpnValidateBinding(state); err != nil {
		return nil, err
	}
	day, ok := vpnBindingDay(plan["cycle_key"])
	now, valid := vpnBindingDay(today)
	if !ok || !valid || !day.Equal(now) {
		return nil, fmt.Errorf("plan binding outside current UTC day")
	}
	row, err := vpnBindingPlan(plan, digest)
	if err != nil {
		return nil, err
	}
	if prior := journalObject(state[vpnBindingKey]); prior != nil {
		old, _ := vpnBindingDay(prior["cycle_key"])
		if old.After(day) {
			return nil, fmt.Errorf("stale VPN plan cycle")
		}
		if prior["run"] == row["run"] && prior["attempt"] == row["attempt"] {
			return nil, fmt.Errorf("VPN attempt already bound; never replay its measurement")
		}
	}
	return row, nil
}

// Apply only scheduler metadata and the optional durable plan binding. No
// observations, daily credit, or routing authority are created by a reservation.
func vpnResearchBacklog(state, plan map[string]any, reserve bool, digest, today any) (map[string]any, error) {
	day, ok := vpnBindingDay(plan["cycle_key"])
	if !ok {
		return nil, fmt.Errorf("invalid research cycle")
	}
	if lock := journalObject(state["daily_plan"]); lock != nil {
		old, ok := vpnBindingDay(lock["cycle_key"])
		if !ok || old.After(day) {
			return nil, fmt.Errorf("stale research plan")
		}
	}
	queue := journalObject(plan["research_queue"])
	if queue == nil || len(queue) > 2000 {
		return nil, fmt.Errorf("invalid durable research queue")
	}
	domains := journalObject(state["domains"])
	if domains == nil {
		return nil, fmt.Errorf("invalid quarantine schema")
	}
	kept := map[string]any{}
	for h, m := range queue {
		if !vpnValidHost(h) || compactDiscoveryTarget(h) || journalObject(m) == nil {
			return nil, fmt.Errorf("invalid durable research queue")
		}
		if journalObject(domains[h])["quarantine_status"] != "evicted" {
			kept[h] = m
		}
	}
	seen := journalObject(plan["scheduler_seen"])
	first := journalObject(plan["scheduler_first_observation"])
	if seen == nil || first == nil {
		return nil, fmt.Errorf("missing research scheduler metadata")
	}
	filtered := map[string]any{}
	for h, m := range first {
		if _, exists := domains[h]; !exists {
			filtered[h] = m
		}
	}
	out := map[string]any{}
	for k, v := range state {
		out[k] = v
	}
	out["research_queue"] = kept
	out["scheduler_seen"] = seen
	out["scheduler_first_observation"] = filtered
	if !reflect.DeepEqual(out, state) {
		out["schema_version"] = json.Number("2")
	}
	if reserve {
		binding, err := vpnReserveBinding(state, plan, digest, today)
		if err != nil {
			return nil, err
		}
		targets := plan["targets"].([]any)
		if len(targets) > 0 {
			out[vpnBindingKey] = binding
			delete(out, vpnLegacyBudgetKey)
		}
		pending := map[string]any{}
		prior := journalObject(state["vpn_pending"])
		for h, v := range prior {
			pending[h] = v
		}
		for _, raw := range targets {
			row := journalObject(raw)
			host := row["host"].(string)
			switch row["cohort"] {
			case "weekly_delta", "weekly_hold", "corporate_audit":
				if _, exists := domains[host]; exists {
					continue
				}
				if _, exists := pending[host]; !exists {
					pending[host] = map[string]any{"cohort": row["cohort"], "type": row["type"], "since": plan["cycle_key"]}
				}
			}
		}
		_, had := state["vpn_pending"]
		if len(pending) > 0 || had {
			out["vpn_pending"] = pending
		}
		out["schema_version"] = json.Number("2")
	}
	return out, nil
}

func vpnVerifyBinding(state, report map[string]any, missing []any) error {
	if err := vpnValidateBinding(state); err != nil {
		return err
	}
	rows, ok := report["rows"].([]any)
	if !ok {
		return fmt.Errorf("VPN evidence does not match durable plan binding")
	}
	candidates := 0
	for _, set := range [][]any{rows, missing} {
		for _, raw := range set {
			row := journalObject(raw)
			if _, ok := row["cohort"].(string); !ok {
				return fmt.Errorf("VPN evidence does not match durable plan binding")
			}
			if row["cohort"] != "weekly_unknown" {
				candidates++
			}
		}
	}
	expected := map[string]any{"cycle_key": report["cycle_key"], "run": report["source_run"], "attempt": report["source_attempt"],
		"base": report["source_sha"], "plan_sha256": report["plan_sha256"], "prior_tip": report["state_tip"],
		"hosts": report["targets"], "candidates": json.Number(fmt.Sprint(candidates)), "batches": report["batch_count"]}
	if _, exists := journalObject(state[vpnBindingKey])["rotation_days"]; exists {
		expected["rotation_days"] = report["rotation_days"]
	} else if _, exists := report["rotation_days"]; exists {
		return fmt.Errorf("VPN evidence does not match durable plan binding")
	}
	if !reflect.DeepEqual(expected, state[vpnBindingKey]) {
		return fmt.Errorf("VPN evidence does not match durable plan binding")
	}
	return nil
}

func vpnStateBindingCommand(mode string, raw []byte) error {
	var request map[string]any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&request); err != nil || d.Decode(new(any)) != io.EOF {
		return fmt.Errorf("invalid State binding request")
	}
	state := journalObject(request["state"])
	var result any
	var err error
	switch mode {
	case "state-persist-proof":
		err = vpnPersistProof(journalObject(request["proof"]), journalObject(request["identity"]), request["sha"])
		result = true
	case "state-persist-identity":
		current, _ := request["current"].(bool)
		mode, _ := request["mode"].(string)
		result, err = vpnPersistIdentity(journalObject(request["report"]), request["sha"], mode, current)
	case "state-binding-validate":
		err = vpnValidateBinding(state)
		result = true
	case "state-binding-plan":
		result, err = vpnBindingPlan(journalObject(request["plan"]), request["digest"])
	case "state-binding-reserve":
		result, err = vpnReserveBinding(state, journalObject(request["plan"]), request["digest"], request["today"])
	case "state-binding-verify":
		missing, _ := request["missing"].([]any)
		report := journalObject(request["report"])
		report["rows"] = request["rows"]
		err = vpnVerifyBinding(state, report, missing)
		result = true
	case "state-research":
		reserve, _ := request["reserve"].(bool)
		result, err = vpnResearchBacklog(state, journalObject(request["plan"]), reserve, request["digest"], request["today"])
	default:
		return fmt.Errorf("invalid State binding mode")
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
