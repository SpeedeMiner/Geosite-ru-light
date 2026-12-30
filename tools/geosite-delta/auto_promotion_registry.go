package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	retirement "github.com/SpeedeMiner/Geosite-ru-light/data"
)

// Rebuild the registry from independently reconciled committed receipts.
// Keep the receipt objects immutable when applying recovery events.
func autoPromotionExpectedRegistry(history map[string]any) (map[string]any, error) {
	domains := map[string]any{}
	completed := map[string]any{}
	reg := map[string]any{"schema_version": json.Number("1"), "domains": domains}
	generations, ok := history["generations"].(map[string][]any)
	if !ok {
		return nil, fmt.Errorf("invalid retirement generations")
	}
	recoveries := journalObject(history["recoveries"])
	if recoveries == nil {
		return nil, fmt.Errorf("invalid retirement recoveries")
	}
	for host, entries := range generations {
		for _, raw := range entries {
			entry := journalObject(raw)
			if entry == nil || entry["status"] != "retired" {
				return nil, fmt.Errorf("invalid historical retirement")
			}
			rule := journalString(entry["rule"])
			for h, v := range domains {
				prior := journalObject(v)
				if prior["status"] != "retired" {
					continue
				}
				priorRule := journalString(prior["rule"])
				if h == host || (strings.HasPrefix(priorRule, "domain:") && strings.HasSuffix(host, "."+h)) ||
					(strings.HasPrefix(rule, "domain:") && strings.HasSuffix(h, "."+host)) {
					return nil, fmt.Errorf("active retirement conflict")
				}
			}
			if prior := journalObject(domains[host]); prior != nil {
				rows, _ := completed[host].([]any)
				completed[host] = append(rows, prior)
			}
			copyEntry := make(map[string]any, len(entry))
			for k, v := range entry {
				copyEntry[k] = v
			}
			domains[host] = copyEntry
			if recovery, exists := recoveries[journalString(entry["operation_id"])]; exists {
				record := journalObject(recovery)
				if record["host"] != host || rule != "full:"+host || journalObject(record["event"]) == nil {
					return nil, fmt.Errorf("recovery registry identity or scope mismatch")
				}
				copyEntry["status"] = "restored"
				copyEntry["history"] = []any{record["event"]}
			}
		}
	}
	if len(completed) != 0 {
		reg["completed"] = completed
	}
	raw, err := json.Marshal(reg)
	if err != nil {
		return nil, err
	}
	if _, err = retirement.Parse(raw); err != nil {
		return nil, fmt.Errorf("invalid reconstructed retirement registry: %w", err)
	}
	return reg, nil
}

func autoPromotionReconcileRegistry(base string, history map[string]any) error {
	if !stateOIDRe.MatchString(base) {
		return fmt.Errorf("invalid retirement registry base")
	}
	expected, err := autoPromotionExpectedRegistry(history)
	if err != nil {
		return err
	}
	tree, err := journalGitCommand(nil, nil, 4096, "ls-tree", base, "--", journalRegistry)
	if err != nil {
		return err
	}
	if len(tree) == 0 {
		if len(journalObject(expected["domains"])) != 0 {
			return fmt.Errorf("missing historical retirement registry")
		}
		return nil
	}
	fields := strings.SplitN(strings.TrimSuffix(string(tree), "\n"), "\t", 2)
	if len(fields) != 2 || fields[1] != journalRegistry || !journalTreeMeta.MatchString(fields[0]) {
		return fmt.Errorf("invalid retirement registry file type")
	}
	raw, err := journalBlob(journalGitCommand, base, journalRegistry)
	if err != nil {
		return err
	}
	if _, err = retirement.Parse(raw); err != nil {
		return fmt.Errorf("invalid base retirement registry: %w", err)
	}
	actual, err := stateParseRaw(raw)
	if err != nil {
		return err
	}
	// audit-dead writes standalone, receiptless retirements. Only omit an
	// exclusively audit-sourced entry when no reconciled generation exists for
	// that host; receipt-backed entries must still match exactly.
	actualDomains := journalObject(actual["domains"])
	for host, rawEntry := range actualDomains {
		entry := journalObject(rawEntry)
		sources := vpnAdmissionList(entry["original_sources"])
		if len(sources) == 1 && sources[0] == "audit-dead" &&
			journalObject(expected["domains"])[host] == nil && journalObject(expected["completed"])[host] == nil {
			delete(actualDomains, host)
		}
	}
	if !reflect.DeepEqual(actual, expected) {
		return fmt.Errorf("retirement registry diverges from committed history")
	}
	return nil
}
