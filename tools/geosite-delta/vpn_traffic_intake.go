package main

import (
	"fmt"
	"os"
	"strings"
	"unicode/utf8"
)

// Read documented candidates without normalizing hostnames. Invalid or duplicate
// rows invalidate the entire input, as in the Python planner.
func vpnTrafficCandidates(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("invalid documented DIRECT traffic candidate: invalid UTF-8")
	}
	result := map[string]string{}
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSuffix(line, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		host, rationale, ok := strings.Cut(line, "\t")
		rationale = strings.TrimSpace(rationale)
		tld := host[strings.LastIndex(host, ".")+1:]
		if !ok || !validDiscoveryDomain(host) || compactDiscoveryTarget(host) ||
			strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".localhost") ||
			strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".arpa") ||
			strings.Trim(tld, "0123456789") == "" || utf8.RuneCountInString(rationale) < 10 {
			return nil, fmt.Errorf("invalid documented DIRECT traffic candidate at line %d", i+1)
		}
		if _, exists := result[host]; exists {
			return nil, fmt.Errorf("duplicate documented DIRECT traffic candidate at line %d", i+1)
		}
		result[host] = rationale
	}
	return result, nil
}
