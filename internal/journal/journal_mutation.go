package journal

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

const JournalLocal = "local/ru.txt"
const JournalApproved = "data/v11-approved-effective-ru.txt"
const JournalUnregistered = "internal/ruunregistered/domains.go"
const JournalFullLosses = "internal/ruunregistered/full_losses.go"
const JournalRegistry = "data/retired-domains.json"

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
func JournalMutationRegistry(reg map[string]any) error {
	raw, e := fingerprintJSON(reg)
	if e != nil {
		return e
	}
	_, e = retirement.Parse(raw)
	return e
}
func JournalMutationConflicts(reg map[string]any, host string) []string {
	var conflicts []string
	for h, v := range JournalObject(reg["domains"]) {
		row := JournalObject(v)
		if row["status"] == "retired" && (h == host || (strings.HasPrefix(JournalString(row["rule"]), "domain:") && strings.HasSuffix(host, "."+h))) {
			conflicts = append(conflicts, h)
		}
	}
	return conflicts
}
func JournalMutationSources(files map[string]any, host string) ([]any, bool) {
	sources := []any{}
	for _, path := range []string{JournalApproved, JournalLocal} {
		found := false
		for _, line := range journalLines(JournalString(files[path])) {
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
	return sources, len(sources) > 0 && sources[0] == JournalApproved
}
func JournalParkingCycleConfirmedExpiration(c map[string]any) bool {
	if c == nil || c["verdict"] != "PARKED" {
		return false
	}
	asns := JournalObject(c["asns"])
	if len(asns) == 1 {
		dc := JournalObject(c["direct_corroboration"])
		if JournalString(c["quorum_mode"]) != "single_ru_asn" || dc == nil ||
			dc["corroborated"] != true || dc["blocked_or_inconclusive"] == true ||
			JournalString(dc["matched_category"]) != "registrar_expired" {
			return false
		}
	} else if len(asns) < 2 {
		return false
	}
	for _, raw := range asns {
		if JournalObject(JournalObject(raw)["parking"])["registrar_expired"] != true {
			return false
		}
	}
	return true
}

func journalParkingRequiredCycles(cycles []any) bool {
	if len(cycles) == 0 {
		return false
	}
	last := JournalObject(cycles[len(cycles)-1])
	verdict := last["verdict"]
	return (len(cycles) == 3 && verdict == "PARKED") ||
		(len(cycles) == 1 && verdict == "UNKNOWN") ||
		(len(cycles) == 1 && JournalParkingCycleConfirmedExpiration(last))
}

func journalRetire(reg, files, op map[string]any, cycle string) error {
	host := JournalString(op["host"])
	entry := JournalObject(op["registry_entry"])
	sources, ok := JournalMutationSources(files, host)
	rs, rok := op["cycles"].([]any)
	day, e := time.Parse("2006-01-02", cycle)
	if !ok || !rok || !journalParkingRequiredCycles(rs) || e != nil || day.Year() < 1 || len(JournalMutationConflicts(reg, host)) > 0 {
		return fmt.Errorf("retirement registry or original source conflict")
	}
	evidence, e := JournalLogicalDigest(map[string]any{"cycles": rs, "scope": op["scope"]})
	if e != nil {
		return e
	}
	rule := "full:" + host
	id, e := JournalLogicalDigest(map[string]any{"host": host, "rule": rule, "excluded_on": cycle, "evidence_sha256": evidence})
	if e != nil {
		return e
	}
	reason := "confirmed_parked"
	if JournalObject(rs[len(rs)-1])["verdict"] == "UNKNOWN" {
		reason = "confirmed_service_closed"
	}
	expected := map[string]any{"rule": rule, "reason": reason, "status": "retired", "excluded_on": cycle, "next_review_on": day.AddDate(0, 0, 14).Format("2006-01-02"), "evidence_sha256": evidence, "operation_id": id, "original_sources": sources, "history": []any{}}
	if !reflect.DeepEqual(entry, expected) || op["rule"] != rule {
		return fmt.Errorf("retirement registry or original source conflict")
	}
	domains := JournalObject(reg["domains"])
	if prior := JournalObject(domains[host]); prior != nil {
		history, _ := prior["history"].([]any)
		if prior["status"] != "restored" || len(history) != 1 {
			return fmt.Errorf("active retirement conflict")
		}
		restored := JournalString(JournalObject(history[0])["restored_on"])
		if JournalString(JournalObject(rs[0])["cycle_key"]) <= restored || cycle <= restored {
			return fmt.Errorf("pre-recovery evidence cannot retire restored host")
		}
		completed := JournalObject(reg["completed"])
		if completed == nil {
			completed = map[string]any{}
			reg["completed"] = completed
		}
		rows, _ := completed[host].([]any)
		completed[host] = append(rows, prior)
	}
	domains[host] = entry
	return JournalMutationRegistry(reg)
}
func journalRestoreRegistry(reg, files, op map[string]any, cycle string) error {
	host := JournalString(op["host"])
	entry := JournalObject(JournalObject(reg["domains"])[host])
	rule := "full:" + host
	hash, e := JournalLogicalDigest(entry)
	if e != nil {
		return e
	}
	conflicts := JournalMutationConflicts(reg, host)
	if entry["status"] != "retired" || entry["rule"] != rule || op["rule"] != rule || entry["operation_id"] != op["operation_id"] || op["registry_entry_sha256"] != hash || len(conflicts) != 1 || conflicts[0] != host {
		return fmt.Errorf("recovery registry identity or scope mismatch")
	}
	evidence, e := JournalLogicalDigest(map[string]any{"cycles": op["cycles"], "reasons": op["reasons"]})
	if e != nil {
		return e
	}
	event := map[string]any{"operation_id": entry["operation_id"], "restored_on": cycle, "evidence_sha256": evidence}
	id, e := JournalLogicalDigest(event)
	if e != nil {
		return e
	}
	event["recovery_id"] = id
	if !reflect.DeepEqual(event, op["recovery_event"]) {
		return fmt.Errorf("recovery registry identity or scope mismatch")
	}
	for _, path := range []string{JournalLocal, JournalApproved} {
		for _, line := range journalLines(JournalString(files[path])) {
			switch journalRuleLine(line) {
			case host, "full:" + host, "domain:" + host, "domain-full," + host, "domain-suffix," + host:
				return fmt.Errorf("recovery source already present")
			}
		}
	}
	entry["status"] = "restored"
	entry["history"] = []any{event}
	return JournalMutationRegistry(reg)
}

// Pure transformation of the independently admitted files and receipt. No
// filesystem or ref writes. The caller retains independent State/receipt
// authorization, exact path inventory, registry validation and replay checks.
func JournalReceiptMutation(q map[string]any) (any, error) {
	receipt, files := JournalObject(q["receipt"]), JournalObject(q["files"])
	if receipt["blocked_by_cap"] != false || files == nil {
		return nil, fmt.Errorf("safety cap exceeded or missing mutation files")
	}
	names := map[string]bool{}
	additions, unregistered, fullLosses := []string{}, []string{}, []string{}
	parking, recoveries := []map[string]any{}, []map[string]any{}
	paths := []string{JournalLocal, JournalApproved}
	for _, key := range []string{"promotions", "exclusions"} {
		ops, ok := receipt[key].([]any)
		if !ok || (key == "promotions" && len(ops) > 50) || (key == "exclusions" && len(ops) > 20) {
			return nil, fmt.Errorf("invalid mutation operations or cap exceeded")
		}
		for _, v := range ops {
			op := JournalObject(v)
			host, rule := JournalString(op["host"]), JournalString(op["rule"])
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
		paths = append(paths, JournalUnregistered, JournalFullLosses)
	}
	if len(parking)+len(recoveries) > 0 {
		paths = append(paths, JournalRegistry)
	}
	if !JournalExactFields(files, paths...) {
		return nil, fmt.Errorf("unexpected mutation file inventory")
	}
	for _, p := range paths {
		if _, ok := files[p].(string); !ok {
			return nil, fmt.Errorf("invalid mutation file")
		}
	}
	out := map[string]string{}
	if len(parking)+len(recoveries) > 0 {
		reg := JournalObject(q["registry"])
		if e := JournalMutationRegistry(reg); e != nil {
			return nil, e
		}
		// Bind the separately validated logical registry to the original file.
		var original map[string]any
		decoder := json.NewDecoder(strings.NewReader(JournalString(files[JournalRegistry])))
		decoder.UseNumber()
		if e := decoder.Decode(&original); e != nil || !reflect.DeepEqual(original, reg) {
			return nil, fmt.Errorf("registry input mismatch")
		}
		if _, e := retirement.Parse([]byte(JournalString(files[JournalRegistry]))); e != nil {
			return nil, e
		}
		cycle := JournalString(receipt["cycle_key"])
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
		out[JournalRegistry] = pretty.String() + "\n"
	}
	for _, p := range []string{JournalLocal, JournalApproved} {
		out[p] = journalEditList(JournalString(files[p]), names, additions)
	}
	if len(unregistered) > 0 {
		for _, spec := range []struct {
			path, anchor string
			names        []string
		}{{JournalUnregistered, "var domains = [...]string{\n", unregistered}, {JournalFullLosses, "var autoVerifiedFullLosses = [...]string{\n", fullLosses}} {
			value, e := journalAppendNames(JournalString(files[spec.path]), spec.anchor, spec.names)
			if e != nil {
				return nil, e
			}
			out[spec.path] = value
		}
	}
	return out, nil
}
