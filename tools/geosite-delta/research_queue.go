package main

import (
	"encoding/csv"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
	"unicode"
)

// External candidate audit is a research-only TSV, not admission to DIRECT.
func researchQueue(report, output string) error {
	raw, err := os.ReadFile(report)
	if err != nil {
		return err
	}
	var rows [][]string
	for i, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		cells := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
		if len(cells) != 6 {
			return fmt.Errorf("%s:%d: expected six columns, got %d", report, i+1, len(cells))
		}
		for j := range cells {
			cells[j] = strings.TrimSpace(cells[j])
		}
		host := strings.ToLower(strings.Trim(cells[0], "`"))
		if host == "" || strings.ContainsFunc(host, unicode.IsSpace) {
			return fmt.Errorf("%s:%d: invalid domain", report, i+1)
		}
		// Python policy normalizes a trailing dot before checking exclusions.
		trimmed := strings.TrimRight(host, ".")
		if compactDiscoveryTarget(trimmed) || excludedDiscoveryPolicy(trimmed) || cells[1] == "already_covered_RU" || cells[2] != "unreviewed" {
			continue
		}
		priority := "P2"
		switch cells[1] {
		case "manual_review_uncovered":
			priority = "P1"
		case "uncovered_with_upstream_warning":
		default:
			continue
		}
		rows = append(rows, []string{host, priority, cells[1], cells[3], cells[4], "https://crt.sh/?q=" + strings.ReplaceAll(url.QueryEscape(host), "+", "%20"), "https://lookup.icann.org/en/lookup", "https://app.netlas.io/", "Verify owner on first-party company page or public registrant data; verify purpose and smallest permissible Full/Root scope"})
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i][1] != rows[j][1] {
			return rows[i][1] < rows[j][1]
		}
		return rows[i][0] < rows[j][0]
	})
	f, err := os.Create(output)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	w.Comma = '\t'
	w.Write([]string{"domain", "priority", "coverage_status", "sources", "upstream_warning", "ct_search", "rdap_lookup", "netlas_research", "next_step"})
	p1 := 0
	for _, row := range rows {
		w.Write(row)
		if row[1] == "P1" {
			p1++
		}
	}
	w.Flush()
	err = w.Error()
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	fmt.Printf("DOMAIN_RESEARCH_QUEUE total=%d P1=%d P2=%d output=%s\nRESEARCH QUEUE IS EVIDENCE-ONLY; NO AUTOMATIC DIRECT IMPORT\n", len(rows), p1, len(rows)-p1, output)
	return nil
}
