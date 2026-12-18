package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

var vpnStateDecimal = regexp.MustCompile("^[0-9]+$")
var vpnStateSHA = regexp.MustCompile("^[0-9a-f]{64}$")
var vpnStateTimezone = regexp.MustCompile("[+-][0-9]{2}:[0-9]{2}$")

var vpnStateSources = map[string]bool{
	"unknown_rotation":   true,
	"external_candidate": true,
	"corporate_audit":    true,
	"published_parking":  true,
}
var vpnStateStatuses = map[string]bool{
	"active":                           true,
	"quarantined":                      true,
	"ready_for_promotion":              true,
	"ready_for_unregistered_exclusion": true,
	"promoted":                         true,
	"excluded":                         true,
	"evicted":                          true,
	"parking_quarantine":               true,
	"ready_for_parked_exclusion":       true,
}
var vpnStateVerdicts = map[string]bool{
	"ALIVE_RU": true, "INFRA_EXPECTED": true,
	"UNKNOWN": true, "DEAD": true,
	"PARKED": true, "HTTP_ONLY": true, "HTTPS_INVALID": true,
	"GEO_OR_WAF_BLOCKED": true, "HTTPS_DOWNGRADE": true,
	"VPN_EXIT_DEGRADED": true, "INFRASTRUCTURE": true, "UNREGISTERED": true,
}

func vpnStateText(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func vpnStateDateTime(value any, timezoneRequired bool) bool {
	s, ok := value.(string)
	if !ok || s == "" {
		return false
	}
	hasTimezone := strings.HasSuffix(s, "Z") || vpnStateTimezone.MatchString(s)
	if timezoneRequired && !hasTimezone {
		return false
	}
	layouts := []string{
		time.RFC3339Nano,
		"2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02T15:04:05.999999999",
		"2006-01-02 15:04:05.999999999",
	}
	for _, layout := range layouts {
		if _, err := time.Parse(layout, s); err == nil {
			return true
		}
	}
	return false
}

// vpnLogicalStateValidate checks the structural, non-evidence portion of the
// logical quarantine State. Receipts and observation bodies are intentionally
// absent from this projection; parking/recovery proof remains independently
// checked by their existing validators.
func vpnLogicalStateValidate(q map[string]any) error {
	if q == nil {
		return fmt.Errorf("invalid quarantine schema")
	}
	version, ok := vpnEvidenceInt(q["schema_version"])
	if !ok || (version != 1 && version != 2) {
		return fmt.Errorf("invalid quarantine schema")
	}
	domains := journalObject(q["domains"])
	if domains == nil {
		return fmt.Errorf("invalid quarantine schema")
	}
	if len(domains) > 20000 {
		return fmt.Errorf("quarantine state size limit")
	}

	// The same bounded read-side checks introduced in S09.12 remain in this
	// process and share the projected rows without exposing receipt bodies.
	if err := vpnHistoryValidateState(q); err != nil {
		return err
	}

	if raw, exists := q["daily_plan"]; exists && raw != nil {
		plan := journalObject(raw)
		candidates, ok := plan["candidates"].([]any)
		if plan == nil || !ok {
			return fmt.Errorf("invalid daily plan marker")
		}
		if _, ok := vpnHistoryDate(plan["cycle_key"]); !ok {
			return fmt.Errorf("invalid daily plan marker")
		}
		if len(candidates) > vpnPlanRunCap {
			return fmt.Errorf("invalid daily candidate membership")
		}
		seen := map[string]bool{}
		for _, item := range candidates {
			host, ok := item.(string)
			if !ok || !vpnValidHost(host) || compactDiscoveryTarget(host) || seen[host] {
				return fmt.Errorf("invalid daily candidate membership")
			}
			seen[host] = true
		}
	}

	for host, raw := range domains {
		row := journalObject(raw)
		if row == nil {
			return fmt.Errorf("invalid quarantine row: %s", host)
		}
		if !vpnValidHost(host) || compactDiscoveryTarget(host) || row["domain"] != host ||
			(row["rule_type"] != "full:" && row["rule_type"] != "domain:") ||
			!vpnStateSources[journalString(row["source"])] ||
			!vpnStateStatuses[journalString(row["quarantine_status"])] ||
			!vpnStateVerdicts[journalString(row["last_status"])] ||
			!vpnStateDecimal.MatchString(vpnStateText(row["last_run_id"])) {
			return fmt.Errorf("invalid quarantine row: %s", host)
		}
		asns, ok := row["last_asns"].([]any)
		if !ok {
			return fmt.Errorf("invalid quarantine row: %s", host)
		}
		unique := map[string]bool{}
		for _, rawASN := range asns {
			value := vpnStateText(rawASN)
			if !vpnStateDecimal.MatchString(value) || strings.Trim(value, "0") == "" {
				return fmt.Errorf("invalid quarantine row: %s", host)
			}
			unique[fmt.Sprintf("%T:%v", rawASN, rawASN)] = true
		}
		if len(unique) < 2 {
			return fmt.Errorf("invalid quarantine row: %s", host)
		}
		for _, key := range []string{"consecutive_success_cycles", "consecutive_failure_cycles"} {
			n, ok := vpnEvidenceInt(row[key])
			if !ok || n < 0 || n > 10000 {
				return fmt.Errorf("invalid quarantine row: %s", host)
			}
		}
		if raw, exists := row["consecutive_prohibited_cycles"]; exists {
			n, ok := vpnEvidenceInt(raw)
			if !ok || n < 0 || n > 10000 {
				return fmt.Errorf("invalid prohibited streak")
			}
		}
		if raw, exists := row["prohibited_receipts"]; exists {
			receipts, ok := raw.([]any)
			if !ok || len(receipts) > 3 {
				return fmt.Errorf("invalid prohibited history")
			}
		}
		cycle := row["cycle_key"]
		if cycle == nil || cycle == "" {
			cycle = row["last_week_key"]
		}
		if _, ok := vpnHistoryDate(cycle); !ok || !vpnStateDateTime(row["last_checked_at"], false) {
			return fmt.Errorf("invalid quarantine row: %s", host)
		}
	}

	archiveRaw, archiveExists := q["retirement_archive"]
	archive := map[string]any{}
	if archiveExists {
		archive = journalObject(archiveRaw)
		if archive == nil {
			return fmt.Errorf("invalid retirement archive")
		}
	}
	promotionsRaw, promotionsExists := q["promotion_archive"]
	promotions := map[string]any{}
	if promotionsExists {
		promotions = journalObject(promotionsRaw)
		if promotions == nil {
			return fmt.Errorf("invalid retirement archive")
		}
	}
	appliedRaw, appliedExists := q["recovery_applied"]
	applied := map[string]any{}
	if appliedExists {
		applied = journalObject(appliedRaw)
		if applied == nil {
			return fmt.Errorf("invalid retirement archive")
		}
	}
	if len(archive)+len(promotions)+len(domains) > 20000 || len(applied) > 20000 {
		return fmt.Errorf("invalid retirement archive")
	}
	for oid, raw := range archive {
		row := journalObject(raw)
		if row == nil || !vpnStateSHA.MatchString(oid) || row["retirement_operation_id"] != oid ||
			row["quarantine_status"] != "excluded" || row["parking_shadow_only"] != false {
			return fmt.Errorf("invalid archived retirement")
		}
		host, ok := row["domain"].(string)
		current := journalObject(domains[host])
		if !ok || host == "" || current == nil || current["retirement_operation_id"] == oid {
			return fmt.Errorf("invalid archived retirement")
		}
		if _, ok := applied[oid]; !ok {
			return fmt.Errorf("invalid archived retirement")
		}
	}
	for host, raw := range promotions {
		row := journalObject(raw)
		current := journalObject(domains[host])
		if row == nil || current == nil || row["domain"] != host || !vpnValidHost(host) || compactDiscoveryTarget(host) ||
			row["quarantine_status"] != "promoted" || row["rule_type"] != "full:" ||
			!officialOID.MatchString(vpnStateText(row["applied_commit"])) || current["quarantine_status"] == "promoted" ||
			!vpnStateDateTime(row["applied_at"], true) {
			return fmt.Errorf("invalid archived ordinary promotion")
		}
	}
	return nil
}

func vpnLogicalStateValidateCommand(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var request map[string]any
	if err := decoder.Decode(&request); err != nil || request == nil || decoder.Decode(new(any)) != io.EOF {
		return fmt.Errorf("invalid logical State validation request")
	}
	if err := vpnLogicalStateValidate(request); err != nil {
		return err
	}
	_, err := os.Stdout.Write([]byte("{}\n"))
	return err
}
