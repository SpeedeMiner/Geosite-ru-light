package main

import (
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"strings"
)

const vpnResearchQueueLimit = 2000

func vpnResearchQueueIntake(path string, classify func(string) string, domains, existing map[string]any, cycle, stamp string) (map[string]vpnAdmissionRow, error) {
	out := map[string]vpnAdmissionRow{}
	if path == "" {
		return out, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.Comma = '\t'
	r.FieldsPerRecord = -1
	r.ReuseRecord = false
	header, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("research queue header: %w", err)
	}
	columns := map[string]int{}
	for i, name := range header {
		columns[strings.TrimSpace(name)] = i
	}
	for _, name := range []string{"domain", "signals", "seeds", "evidence"} {
		if _, ok := columns[name]; !ok {
			return nil, fmt.Errorf("research queue missing %q column", name)
		}
	}
	capacity := vpnResearchQueueLimit - len(existing)
	if capacity <= 0 {
		return out, nil
	}
	for line := 2; ; line++ {
		record, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("research queue line %d: %w", line, err)
		}
		value := func(key string) string {
			i := columns[key]
			if i >= len(record) {
				return ""
			}
			return strings.TrimSpace(record[i])
		}
		host := strings.ToLower(strings.TrimSuffix(value("domain"), "."))
		if host == "" || classify(host) != "" {
			continue
		}
		if _, queued := existing[host]; queued {
			continue
		}
		if _, duplicate := out[host]; duplicate {
			continue
		}
		prior := vpnAdmissionMap(domains[host])
		status := vpnAdmissionString(prior["quarantine_status"])
		if status == "promoted" || status == "excluded" || status == "evicted" || vpnAdmissionTruthy(prior["vpn_suspended"]) {
			continue
		}
		if next := vpnAdmissionString(prior["next_check_after"]); next != "" && cycle != "" && next > cycle {
			continue
		}
		out[host] = vpnAdmissionRow{
			"reasons": []string{}, "signals": vpnSortedUnique(strings.FieldsFunc(value("signals"), func(c rune) bool { return c == ',' || c == ';' })),
			"seeds":    vpnSortedUnique(strings.FieldsFunc(value("seeds"), func(c rune) bool { return c == ',' || c == ';' })),
			"evidence": value("evidence"), "first_seen_at": stamp, "first_source": "external_import",
			"first_seen_quality": "observed", "last_seen_at": stamp,
		}
		if len(out) >= capacity {
			break
		}
	}
	return out, nil
}
