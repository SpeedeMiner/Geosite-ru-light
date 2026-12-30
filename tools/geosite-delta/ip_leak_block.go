package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/discovery"
)

func ipLeakBlockCommand(args []string) error {
	if len(args) != 6 {
		return fmt.Errorf("usage: geosite-delta ip-leak-block INPUT.jsonl BLOCK.txt RU.txt DENYLIST.txt ASSERTIONS.yaml RESULT")
	}
	input, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer input.Close()
	block, err := os.ReadFile(args[1])
	if err != nil {
		return err
	}
	ru, err := os.ReadFile(args[2])
	if err != nil {
		return err
	}
	deny, err := os.ReadFile(args[3])
	if err != nil {
		return err
	}
	assertions, err := loadRoutingAssertionsFile(args[4])
	if err != nil {
		return err
	}

	tail, autoMerge, err := ipLeakBlockRules(input, block, ru, string(deny), assertions.MustMatchRU, os.Stderr)
	if err != nil {
		return err
	}
	if len(tail) > 0 {
		if len(block) > 0 && block[len(block)-1] != '\n' {
			block = append(block, '\n')
		}
		block = append(block, strings.Join(tail, "\n")+"\n"...)
		if err := os.WriteFile(args[1], block, 0644); err != nil {
			return err
		}
	}
	return os.WriteFile(args[5], []byte(fmt.Sprintf("auto_merge=%t\n", autoMerge)), 0644)
}

func ipLeakBlockRules(input io.Reader, block, ru []byte, denylist string, mustMatchRU []string, warnings io.Writer) ([]string, bool, error) {
	coverage := make(map[string]bool)
	for _, raw := range [][]byte{block, ru} {
		for _, line := range strings.Split(string(raw), "\n") {
			line, _, _ = strings.Cut(line, "#")
			rule := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "\ufeff")))
			suffix := true
			for _, prefix := range []string{"domain:", "full:", "domain-suffix,", "domain-full,", "domain,"} {
				if rest, ok := strings.CutPrefix(rule, prefix); ok {
					suffix = prefix == "domain:" || prefix == "domain-suffix,"
					rule = rest
					if strings.HasSuffix(prefix, ",") {
						rule, _, _ = strings.Cut(rule, ",")
					}
					break
				}
			}
			host := candidateHost(strings.TrimLeft(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rule), "-")), "+*."))
			if host != "" {
				coverage[host] = coverage[host] || suffix
			}
		}
	}
	for _, host := range asnDenylist(denylist) {
		coverage[host] = true
	}
	protected := make(map[string]bool, len(mustMatchRU))
	for _, host := range mustMatchRU {
		protected[candidateHost(host)] = true
	}
	var tail []string
	autoMerge := true
	_, invalid, err := readCandidateLines(input, func(line []byte) bool {
		var candidate struct {
			Domain          string `json:"domain"`
			Source          string `json:"source"`
			ConfirmedIPEcho bool   `json:"confirmed_ip_echo"`
		}
		if json.Unmarshal(line, &candidate) != nil || candidate.Source != "discover-ip-leaks" {
			return false
		}
		if !candidate.ConfirmedIPEcho {
			return true
		}
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(candidate.Domain), "."))
		if !validDiscoveryDomain(host) {
			fmt.Fprintln(warnings, "::warning::Skipping invalid IP-echo candidate host")
			return true
		}
		if protected[host] || protectedRUTLD(host) {
			fmt.Fprintf(warnings, "::warning::Skipping protected IP-echo candidate %s\n", host)
			return true
		}
		if candidateRuleBlocked(host, coverage) {
			return true
		}
		coverage[host] = false
		tail = append(tail, "full:"+host)
		autoMerge = autoMerge && discovery.DedicatedIPEchoHost(host)
		return true
	})
	if invalid > 0 {
		fmt.Fprintf(warnings, "::warning::Skipped %d malformed IP-echo candidate records\n", invalid)
	}
	sort.Strings(tail)
	return tail, len(tail) > 0 && autoMerge, err
}
