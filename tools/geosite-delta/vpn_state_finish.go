package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"time"
)

type vpnStateBeginRequest struct {
	Day     string            `json:"day"`
	Daily   bool              `json:"daily"`
	Rows    []vpnAdmissionRow `json:"rows"`
	Missing []vpnAdmissionRow `json:"missing"`
	State   vpnAdmissionRow   `json:"state"`
	Report  vpnAdmissionRow   `json:"report"`
}

// Stage the current plan without awarding evidence credit. Existing pending
// entries retain their original since date until a credited observation.
func vpnStateBegin(r vpnStateBeginRequest) (map[string]any, error) {
	out := map[string]any{}
	if !r.Daily {
		return out, nil
	}
	day, err := time.Parse(vpnDayLayout, r.Day)
	if err != nil || len(r.Rows)+len(r.Missing) > vpnPlanRunCap {
		return nil, fmt.Errorf("invalid daily State plan")
	}
	if marker := vpnAdmissionMap(r.State["daily_plan"]); len(marker) > 0 {
		old, err := time.Parse(vpnDayLayout, vpnAdmissionString(marker["cycle_key"]))
		if err != nil || old.After(day) {
			return nil, fmt.Errorf("stale daily report")
		}
	}
	candidates := []string{}
	for _, rows := range [][]vpnAdmissionRow{r.Rows, r.Missing} {
		for _, row := range rows {
			if row["cohort"] != "weekly_unknown" {
				candidates = append(candidates, vpnAdmissionString(row["host"]))
			}
		}
	}
	sort.Strings(candidates)
	out["daily_plan"] = map[string]any{"cycle_key": r.Day, "candidates": candidates}
	out["schema_version"] = 2
	pending := vpnAdmissionMap(r.State["vpn_pending"])
	if pending == nil {
		pending = map[string]any{}
	}
	for _, row := range r.Missing {
		switch row["cohort"] {
		case "weekly_delta", "weekly_hold", "corporate_audit":
		default:
			continue
		}
		host := vpnAdmissionString(row["host"])
		if _, exists := pending[host]; !exists {
			pending[host] = map[string]any{"cohort": row["cohort"], "type": row["type"], "since": r.Day}
		}
	}
	_, hadPending := r.State["vpn_pending"]
	if len(pending) > 0 || hadPending {
		out["vpn_pending"] = pending
	}
	if seen, exists := r.Report["scheduler_seen"]; exists {
		if vpnAdmissionMap(seen) == nil {
			return nil, fmt.Errorf("invalid scheduler seen map")
		}
		out["scheduler_seen"] = seen
	}
	if first, exists := r.Report["scheduler_first_observation"]; exists {
		out["scheduler_first_observation"] = first
	}
	return out, nil
}

func vpnStateBeginCommand(raw []byte) error {
	var request vpnStateBeginRequest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF {
		return fmt.Errorf("invalid VPN State begin request")
	}
	result, err := vpnStateBegin(request)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

// Finish only scheduler-owned fields. Evidence and routing authority remain
// with the State validator and the protected publication path.
type vpnStateFinishRequest struct {
	Queue       any                        `json:"queue"`
	HasQueue    bool                       `json:"has_queue"`
	Domains     map[string]vpnAdmissionRow `json:"domains"`
	First       any                        `json:"first"`
	HasFirst    bool                       `json:"has_first"`
	Daily       bool                       `json:"daily"`
	Changed     bool                       `json:"changed"`
	UpdateQueue bool                       `json:"update_queue"`
}

func vpnStateFinish(r vpnStateFinishRequest) (map[string]any, error) {
	out := map[string]any{}
	if r.UpdateQueue && r.HasQueue {
		queue := vpnAdmissionMap(r.Queue)
		if queue == nil || len(queue) > 2000 {
			return nil, fmt.Errorf("invalid durable research queue")
		}
		kept := map[string]any{}
		for host, meta := range queue {
			if !vpnValidHost(host) || compactDiscoveryTarget(host) {
				return nil, fmt.Errorf("invalid durable research queue")
			}
			if r.Domains[host]["quarantine_status"] != "evicted" {
				kept[host] = meta
			}
		}
		out["research_queue"] = kept
	}
	if r.HasFirst {
		first := vpnAdmissionMap(r.First)
		if first == nil {
			return nil, fmt.Errorf("invalid scheduler first observation")
		}
		kept := map[string]any{}
		for host, meta := range first {
			if _, exists := r.Domains[host]; !exists {
				kept[host] = meta
			}
		}
		out["scheduler_first_observation"] = kept
	}
	if r.Daily && r.Changed {
		out["schema_version"] = 2
	}
	return out, nil
}

func vpnStateFinishCommand(raw []byte) error {
	var request vpnStateFinishRequest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF {
		return fmt.Errorf("invalid VPN State finish request")
	}
	result, err := vpnStateFinish(request)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
