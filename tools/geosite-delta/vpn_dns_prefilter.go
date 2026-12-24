package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"time"
)

// An incomplete or invalid probe response must never remove a target.
func vpnDNSPrefilterResult(names []string, raw []byte) (map[string]string, error) {
	var rows []struct {
		Host   string `json:"host"`
		Reason string `json:"dns_reason"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&rows); err != nil || len(rows) != len(names) || rows == nil {
		return nil, fmt.Errorf("invalid DNS prefilter response")
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("trailing DNS prefilter data")
	}
	skipped := map[string]string{}
	for i, row := range rows {
		if row.Host != names[i] {
			return nil, fmt.Errorf("DNS prefilter host mismatch")
		}
		switch row.Reason {
		case "":
		case "dns_nxdomain_confirmed", "dns_bogon_ip":
			skipped[row.Host] = row.Reason
		default:
			return nil, fmt.Errorf("invalid DNS prefilter reason")
		}
	}
	return skipped, nil
}

func vpnDNSPrefilter(targets []vpnAdmissionRow, binary string) ([]vpnAdmissionRow, map[string]string) {
	names := make([]string, len(targets))
	seen := map[string]bool{}
	if len(targets) > 160 {
		return targets, nil
	}
	for i, row := range targets {
		names[i] = fmt.Sprint(row["host"])
		if names[i] == "" || seen[names[i]] {
			return targets, nil
		}
		seen[names[i]] = true
	}
	input, err := json.Marshal(names)
	if err != nil {
		return targets, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "--dns-prefilter", "--dns-profile", "global", "--timeout", "4s", "--concurrency", "20")
	cmd.Stdin = bytes.NewReader(input)
	raw, err := cmd.Output()
	if err != nil {
		return targets, nil
	}
	skipped, err := vpnDNSPrefilterResult(names, raw)
	if err != nil {
		return targets, nil
	}
	kept := make([]vpnAdmissionRow, 0, len(targets))
	for i, row := range targets {
		if skipped[names[i]] == "" {
			kept = append(kept, row)
		}
	}
	return kept, skipped
}
