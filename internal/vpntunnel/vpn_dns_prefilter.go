package vpntunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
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

func vpnDNSPrefilterLog(status string) {
	raw, _ := json.Marshal(map[string]string{"status": status})
	fmt.Fprintln(os.Stderr, "VPN_DNS_PREFILTER "+string(raw))
}

func vpnRequireDNSProbe(disabled bool, targets []vpnAdmissionRow, probe string) error {
	if !disabled && len(targets) > 0 && strings.TrimSpace(probe) == "" {
		return fmt.Errorf("DNS prefilter requires --dns-probe or --no-dns-prefilter")
	}
	return nil
}

func vpnDNSPrefilter(targets []vpnAdmissionRow, binary string) ([]vpnAdmissionRow, map[string]string, error) {
	names := make([]string, len(targets))
	seen := map[string]bool{}
	if len(targets) > 160 {
		return nil, nil, fmt.Errorf("DNS prefilter exceeds 160 targets")
	}
	for i, row := range targets {
		names[i], _ = row["host"].(string)
		names[i] = strings.TrimSpace(names[i])
		if names[i] == "" || seen[names[i]] {
			return nil, nil, fmt.Errorf("empty or duplicate DNS prefilter host")
		}
		seen[names[i]] = true
	}
	input, err := json.Marshal(names)
	if err != nil {
		vpnDNSPrefilterLog("unavailable")
		return targets, map[string]string{}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "--dns-prefilter", "--dns-profile", "global", "--timeout", "4s", "--concurrency", "20")
	cmd.Stdin = bytes.NewReader(input)
	raw, err := cmd.Output()
	if err != nil {
		vpnDNSPrefilterLog("unavailable")
		return targets, map[string]string{}, nil
	}
	skipped, err := vpnDNSPrefilterResult(names, raw)
	if err != nil {
		vpnDNSPrefilterLog("unavailable")
		return targets, map[string]string{}, nil
	}
	kept := make([]vpnAdmissionRow, 0, len(targets))
	for i, row := range targets {
		if skipped[names[i]] == "" {
			kept = append(kept, row)
		}
	}
	vpnDNSPrefilterLog("complete")
	return kept, skipped, nil
}

// RequireDNSProbe enforces explicit prefilter configuration when targets exist.
func RequireDNSProbe(disabled bool, targets []AdmissionRow, probe string) error {
	return vpnRequireDNSProbe(disabled, targets, probe)
}

// DNSPrefilter applies the bounded probe and keeps targets on unavailable output.
func DNSPrefilter(targets []AdmissionRow, binary string) ([]AdmissionRow, map[string]string, error) {
	return vpnDNSPrefilter(targets, binary)
}
