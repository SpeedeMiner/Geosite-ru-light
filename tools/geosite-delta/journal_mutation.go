package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"

	retirement "github.com/SpeedeMiner/Geosite-ru-light/data"
)

const journalLocal = "local/ru.txt"
const journalApproved = "data/v11-approved-effective-ru.txt"
const journalUnregistered = "internal/ruunregistered/domains.go"
const journalFullLosses = "internal/ruunregistered/full_losses.go"
const journalRegistry = "data/retired-domains.json"

// Python's historical text reader normalizes CRLF/CR, then splitlines also
// recognizes the Unicode line separators. Replay must preserve the old bytes.
func journalLines(s string) []string {
	s = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\v", "\n", "\f", "\n", "\x1c", "\n", "\x1d", "\n", "\x1e", "\n", "\u0085", "\n", "\u2028", "\n", "\u2029", "\n").Replace(s)
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}
func journalRuleLine(line string) string {
	value, _, _ := strings.Cut(line, "#")
	return strings.ToLower(vpnTrim(value))
}
func journalLineHost(line string) string {
	value := journalRuleLine(line)
	for _, prefix := range []string{"domain:", "full:", "domain-suffix,", "domain-full,"} {
		if strings.HasPrefix(value, prefix) {
			return vpnTrim(strings.TrimPrefix(value, prefix))
		}
	}
	return value
}
func journalEditList(text string, names map[string]bool, additions []string) string {
	lines := []string{}
	for _, line := range journalLines(text) {
		if !names[journalLineHost(line)] {
			lines = append(lines, line)
		}
	}
	if len(additions) > 0 {
		lines = append(lines, "", "# Verified automatic exact additions")
		lines = append(lines, additions...)
	}
	return strings.TrimRightFunc(strings.Join(lines, "\n"), vpnPythonSpace) + "\n"
}

var journalRegistryLine = regexp.MustCompile(`^"([^"]+)",$`)

func journalAppendNames(text, anchor string, names []string) (string, error) {
	before, body, ok := strings.Cut(text, anchor)
	entries, after, end := strings.Cut(body, "}\n")
	if !ok || !end {
		return "", fmt.Errorf("unexpected exclusion registry format")
	}
	values := map[string]bool{}
	for _, line := range journalLines(entries) {
		if vpnTrim(line) == "" {
			continue
		}
		match := journalRegistryLine.FindStringSubmatch(vpnTrim(line))
		if match == nil {
			return "", fmt.Errorf("unexpected exclusion registry format")
		}
		values[match[1]] = true
	}
	for _, name := range names {
		values[name] = true
	}
	sorted := make([]string, 0, len(values))
	for name := range values {
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)
	var out strings.Builder
	out.WriteString(before)
	out.WriteString(anchor)
	for _, name := range sorted {
		fmt.Fprintf(&out, "\t\"%s\",\n", name)
	}
	out.WriteString("}\n")
	out.WriteString(after)
	return out.String(), nil
}
func journalMutationRegistry(reg map[string]any) error {
	raw, e := fingerprintJSON(reg)
	if e != nil {
		return e
	}
	_, e = retirement.Parse(raw)
	return e
}
func journalMutationConflicts(reg map[string]any, host string) []string {
	var conflicts []string
	for h, v := range journalObject(reg["domains"]) {
		row := journalObject(v)
		if row["status"] == "retired" && (h == host || (strings.HasPrefix(journalString(row["rule"]), "domain:") && strings.HasSuffix(host, "."+h))) {
			conflicts = append(conflicts, h)
		}
	}
	return conflicts
}
func journalMutationSources(files map[string]any, host string) ([]any, bool) {
	sources := []any{}
	for _, path := range []string{journalApproved, journalLocal} {
		found := false
		for _, line := range journalLines(journalString(files[path])) {
			switch journalRuleLine(line) {
			case "domain:" + host, "domain-suffix," + host:
				return nil, false
			case "full:" + host, "domain-full," + host, host:
				found = true
			}
		}
		if found {
			sources = append(sources, path)
		}
	}
	return sources, len(sources) > 0 && sources[0] == journalApproved
}
func journalRetire(reg, files, op map[string]any, cycle string) error {
	host := journalString(op["host"])
	entry := journalObject(op["registry_entry"])
	sources, ok := journalMutationSources(files, host)
	rs, rok := op["cycles"].([]any)
	day, e := time.Parse("2006-01-02", cycle)
	if !ok || !rok || len(rs) == 0 || e != nil || day.Year() < 1 || len(journalMutationConflicts(reg, host)) > 0 {
		return fmt.Errorf("retirement registry or original source conflict")
	}
	evidence, e := journalLogicalDigest(map[string]any{"cycles": rs, "scope": op["scope"]})
	if e != nil {
		return e
	}
	rule := "full:" + host
	id, e := journalLogicalDigest(map[string]any{"host": host, "rule": rule, "excluded_on": cycle, "evidence_sha256": evidence})
	if e != nil {
		return e
	}
	reason := "confirmed_parked"
	if journalObject(rs[len(rs)-1])["verdict"] == "UNKNOWN" {
		reason = "confirmed_service_closed"
	}
	expected := map[string]any{"rule": rule, "reason": reason, "status": "retired", "excluded_on": cycle, "next_review_on": day.AddDate(0, 0, 14).Format("2006-01-02"), "evidence_sha256": evidence, "operation_id": id, "original_sources": sources, "history": []any{}}
	if !reflect.DeepEqual(entry, expected) || op["rule"] != rule {
		return fmt.Errorf("retirement registry or original source conflict")
	}
	domains := journalObject(reg["domains"])
	if prior := journalObject(domains[host]); prior != nil {
		history, _ := prior["history"].([]any)
		if prior["status"] != "restored" || len(history) != 1 {
			return fmt.Errorf("active retirement conflict")
		}
		restored := journalString(journalObject(history[0])["restored_on"])
		if journalString(journalObject(rs[0])["cycle_key"]) <= restored || cycle <= restored {
			return fmt.Errorf("pre-recovery evidence cannot retire restored host")
		}
		completed := journalObject(reg["completed"])
		if completed == nil {
			completed = map[string]any{}
			reg["completed"] = completed
		}
		rows, _ := completed[host].([]any)
		completed[host] = append(rows, prior)
	}
	domains[host] = entry
	return journalMutationRegistry(reg)
}
func journalRestoreRegistry(reg, files, op map[string]any, cycle string) error {
	host := journalString(op["host"])
	entry := journalObject(journalObject(reg["domains"])[host])
	rule := "full:" + host
	hash, e := journalLogicalDigest(entry)
	if e != nil {
		return e
	}
	conflicts := journalMutationConflicts(reg, host)
	if entry["status"] != "retired" || entry["rule"] != rule || op["rule"] != rule || entry["operation_id"] != op["operation_id"] || op["registry_entry_sha256"] != hash || len(conflicts) != 1 || conflicts[0] != host {
		return fmt.Errorf("recovery registry identity or scope mismatch")
	}
	evidence, e := journalLogicalDigest(map[string]any{"cycles": op["cycles"], "reasons": op["reasons"]})
	if e != nil {
		return e
	}
	event := map[string]any{"operation_id": entry["operation_id"], "restored_on": cycle, "evidence_sha256": evidence}
	id, e := journalLogicalDigest(event)
	if e != nil {
		return e
	}
	event["recovery_id"] = id
	if !reflect.DeepEqual(event, op["recovery_event"]) {
		return fmt.Errorf("recovery registry identity or scope mismatch")
	}
	for _, path := range []string{journalLocal, journalApproved} {
		for _, line := range journalLines(journalString(files[path])) {
			switch journalRuleLine(line) {
			case host, "full:" + host, "domain:" + host, "domain-full," + host, "domain-suffix," + host:
				return fmt.Errorf("recovery source already present")
			}
		}
	}
	entry["status"] = "restored"
	entry["history"] = []any{event}
	return journalMutationRegistry(reg)
}

// Pure transformation of the independently admitted files and receipt. No
// filesystem or ref writes. The caller retains independent State/receipt
// authorization, exact path inventory, registry validation and replay checks.
func journalReceiptMutation(q map[string]any) (any, error) {
	receipt, files := journalObject(q["receipt"]), journalObject(q["files"])
	if receipt["blocked_by_cap"] != false || files == nil {
		return nil, fmt.Errorf("safety cap exceeded or missing mutation files")
	}
	names := map[string]bool{}
	additions, unregistered, fullLosses := []string{}, []string{}, []string{}
	parking, recoveries := []map[string]any{}, []map[string]any{}
	paths := []string{journalLocal, journalApproved}
	for _, key := range []string{"promotions", "exclusions"} {
		ops, ok := receipt[key].([]any)
		if !ok || (key == "promotions" && len(ops) > 50) || (key == "exclusions" && len(ops) > 20) {
			return nil, fmt.Errorf("invalid mutation operations or cap exceeded")
		}
		for _, v := range ops {
			op := journalObject(v)
			host, rule := journalString(op["host"]), journalString(op["rule"])
			if !vpnValidHost(host) || names[host] || (rule != "full:"+host && (key != "exclusions" || rule != "domain:"+host)) {
				return nil, fmt.Errorf("invalid or duplicate transaction operations")
			}
			names[host] = true
			special, field := "parking_recovery", "recovery_event"
			if key == "exclusions" {
				special, field = "parking_retirement", "registry_entry"
			}
			kind, hasKind := op["kind"]
			_, hasSpecial := op[field]
			_, hasDecision := op["decision"]
			if kind != special && (hasKind || hasSpecial || hasDecision) {
				return nil, fmt.Errorf("unrecognized or shadow-only mutation operation")
			}
			if key == "promotions" {
				additions = append(additions, rule)
				if kind == special {
					recoveries = append(recoveries, op)
				}
			} else if kind == special {
				parking = append(parking, op)
			} else {
				unregistered = append(unregistered, host)
				if strings.HasPrefix(rule, "full:") {
					fullLosses = append(fullLosses, host)
				}
			}
		}
	}
	if len(unregistered) > 0 {
		paths = append(paths, journalUnregistered, journalFullLosses)
	}
	if len(parking)+len(recoveries) > 0 {
		paths = append(paths, journalRegistry)
	}
	if !journalExactFields(files, paths...) {
		return nil, fmt.Errorf("unexpected mutation file inventory")
	}
	for _, p := range paths {
		if _, ok := files[p].(string); !ok {
			return nil, fmt.Errorf("invalid mutation file")
		}
	}
	out := map[string]string{}
	if len(parking)+len(recoveries) > 0 {
		reg := journalObject(q["registry"])
		if e := journalMutationRegistry(reg); e != nil {
			return nil, e
		}
		// Bind the separately validated logical registry to the original file.
		var original map[string]any
		decoder := json.NewDecoder(strings.NewReader(journalString(files[journalRegistry])))
		decoder.UseNumber()
		if e := decoder.Decode(&original); e != nil || !reflect.DeepEqual(original, reg) {
			return nil, fmt.Errorf("registry input mismatch")
		}
		if _, e := retirement.Parse([]byte(journalString(files[journalRegistry]))); e != nil {
			return nil, e
		}
		cycle := journalString(receipt["cycle_key"])
		for _, op := range parking {
			if e := journalRetire(reg, files, op, cycle); e != nil {
				return nil, e
			}
		}
		for _, op := range recoveries {
			if e := journalRestoreRegistry(reg, files, op, cycle); e != nil {
				return nil, e
			}
		}
		raw, e := fingerprintJSON(reg)
		if e != nil {
			return nil, e
		}
		var pretty bytes.Buffer
		if e = json.Indent(&pretty, raw, "", "  "); e != nil {
			return nil, e
		}
		out[journalRegistry] = pretty.String() + "\n"
	}
	for _, p := range []string{journalLocal, journalApproved} {
		out[p] = journalEditList(journalString(files[p]), names, additions)
	}
	if len(unregistered) > 0 {
		for _, spec := range []struct {
			path, anchor string
			names        []string
		}{{journalUnregistered, "var domains = [...]string{\n", unregistered}, {journalFullLosses, "var autoVerifiedFullLosses = [...]string{\n", fullLosses}} {
			value, e := journalAppendNames(journalString(files[spec.path]), spec.anchor, spec.names)
			if e != nil {
				return nil, e
			}
			out[spec.path] = value
		}
	}
	return out, nil
}
