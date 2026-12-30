package main

import (
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const vpnPlanBatchSize = 20

func vpnValidBatchCount(hosts, count int) bool {
	legacy := (hosts + vpnPlanBatchSize - 1) / vpnPlanBatchSize
	return count == legacy || count == max(legacy, min(6, hosts))
}

const vpnPlanRunCap = 8 * vpnPlanBatchSize
const vpnRotationMax = 40

var vpnHeader = regexp.MustCompile(`(?m)^## RU — added effective rules \(([0-9]+)\)$`)
var vpnRule = regexp.MustCompile("^- `(domain|full):([^`]+)`$")
var vpnHeld = regexp.MustCompile(`^"([^"]+)":\s*true,$`)
var vpnNumeric = regexp.MustCompile(`^[0-9]+$`)

func vpnValidHost(host string) bool {
	if !validDiscoveryDomain(host) {
		return false
	}
	last := host[strings.LastIndexByte(host, '.')+1:]
	return !vpnNumeric.MatchString(last) && last != "local" && last != "localhost" && last != "internal" && last != "arpa"
}

func vpnDelta(report string) ([]string, error) {
	report = strings.ReplaceAll(strings.ReplaceAll(report, "\r\n", "\n"), "\r", "\n")
	matches := vpnHeader.FindAllStringSubmatchIndex(report, -1)
	if len(matches) != 1 {
		return nil, fmt.Errorf("expected exactly one RU additions section")
	}
	m := matches[0]
	n, err := strconv.Atoi(report[m[2]:m[3]])
	section, _, _ := strings.Cut(report[m[1]:], "\n## ")
	entries := []string{}
	for _, line := range strings.Split(section, "\n") {
		if strings.TrimSpace(line) != "" {
			entries = append(entries, line)
		}
	}
	if err != nil || len(entries) != n {
		return nil, fmt.Errorf("RU delta count mismatch")
	}
	return entries, nil
}

func vpnHeldRoots(source string) ([]string, error) {
	_, body, ok := strings.Cut(source, "var reviewedWeeklyHeldRoots = map[string]bool{")
	body, _, closed := strings.Cut(body, "}")
	if !ok || !closed {
		return nil, fmt.Errorf("missing reviewed held roots")
	}
	result := []string{}
	seen := map[string]bool{}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		m := vpnHeld.FindStringSubmatch(line)
		if m == nil || !vpnValidHost(m[1]) {
			return nil, fmt.Errorf("invalid held suffix: %s", line)
		}
		if seen[m[1]] {
			return nil, fmt.Errorf("duplicate held suffix")
		}
		seen[m[1]] = true
		result = append(result, m[1])
	}
	return result, nil
}

type vpnTarget struct {
	Cohort  string `json:"cohort"`
	Type    string `json:"type"`
	Rule    string `json:"rule"`
	Host    string `json:"host"`
	URL     string `json:"url"`
	Markers string `json:"markers"`
	Source  string `json:"source"`
}

func vpnRow(host, kind, cohort, source string) vpnTarget {
	return vpnTarget{cohort, kind, host, host, "https://" + host + "/", "", source}
}

type vpnRotationInfo struct {
	Day           int      `json:"day"`
	Partition     int      `json:"partition"`
	Partitions    int      `json:"partitions"`
	SnapshotSize  int      `json:"snapshot_size"`
	ActiveUnknown int      `json:"active_unknown"`
	NominalQuota  int      `json:"nominal_daily_quota"`
	ActualQuota   int      `json:"actual_daily_quota"`
	Selected      []string `json:"selected"`
	Absent        []string `json:"no_longer_explicit"`
}

func vpnRotation(snapshot string, published rules, cycle time.Time) ([]vpnTarget, []string, *vpnRotationInfo, error) {
	hosts := []string{}
	seen := map[string]bool{}
	dynamic := snapshot == ""
	if dynamic {
		for _, set := range []map[string]bool{published.full, published.roots} {
			for host, enabled := range set {
				if enabled && vpnValidHost(host) && !compactDiscoveryTarget(host) && !seen[host] {
					seen[host] = true
					hosts = append(hosts, host)
				}
			}
		}
	}
	for _, line := range strings.Split(snapshot, "\n") {
		host := strings.TrimSpace(line)
		if host == "" || strings.HasPrefix(host, "#") {
			continue
		}
		if seen[host] {
			return nil, nil, nil, fmt.Errorf("empty or duplicate UNKNOWN snapshot")
		}
		if !vpnValidHost(host) || compactDiscoveryTarget(host) {
			return nil, nil, nil, fmt.Errorf("UNKNOWN snapshot includes invalid or compacted hostname")
		}
		seen[host] = true
		hosts = append(hosts, host)
	}
	if len(hosts) == 0 {
		return nil, nil, nil, fmt.Errorf("empty or duplicate UNKNOWN snapshot")
	}
	sort.Strings(hosts)
	count := (len(hosts) + vpnRotationMax - 1) / vpnRotationMax
	anchor := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	day := int((cycle.Unix() - anchor.Unix()) / 86400)
	index := (day%count + count) % count
	info := &vpnRotationInfo{Day: day, Partition: index, Partitions: count, SnapshotSize: len(hosts), Selected: []string{}, Absent: []string{}}
	targets := []vpnTarget{}
	for i, host := range hosts {
		kind := ""
		if published.full[host] {
			kind = "full"
		} else if published.roots[host] {
			kind = "domain"
		}
		if kind != "" {
			info.ActiveUnknown++
		}
		if i%count != index {
			continue
		}
		info.Selected = append(info.Selected, host)
		if kind == "" {
			info.Absent = append(info.Absent, host)
			continue
		}
		source := "archived UNKNOWN rotation"
		if dynamic {
			source = "current published rotation"
		}
		targets = append(targets, vpnRow(host, kind, "weekly_unknown", source))
	}
	info.NominalQuota = (info.ActiveUnknown + count - 1) / count
	info.ActualQuota = len(targets)
	if dynamic {
		return targets, info.Selected, info, nil
	}
	return targets, hosts, info, nil
}

type vpnBaseManifest struct {
	PlannedAt      string           `json:"planned_at"`
	SourceRun      *string          `json:"source_run"`
	SourceSHA      *string          `json:"source_sha"`
	SourceAttempt  *string          `json:"source_attempt"`
	Event          *string          `json:"event"`
	FullWeeklyRun  bool             `json:"full_weekly_run"`
	CycleKey       *string          `json:"cycle_key"`
	Targets        []vpnTarget      `json:"targets"`
	Skipped        []string         `json:"skipped"`
	PilotOmitted   []string         `json:"pilot_omitted"`
	BatchCount     int              `json:"batch_count"`
	Rotation       *vpnRotationInfo `json:"rotation"`
	BaseCandidates []vpnTarget      `json:"base_candidates"`
	ArchiveHosts   []string         `json:"archive_hosts"`
}

func vpnMakePlan(report string, held []string, unknown []vpnTarget, archive []string, info *vpnRotationInfo, cycle string, pilot *int, now time.Time, env func(string) (string, bool)) (vpnBaseManifest, error) {
	m := vpnBaseManifest{Targets: []vpnTarget{}, Skipped: []string{}, PilotOmitted: []string{}, Rotation: info, BaseCandidates: []vpnTarget{}, ArchiveHosts: []string{}}
	get := func(key string) *string {
		if v, ok := env(key); ok {
			return &v
		}
		return nil
	}
	value := func(key string) string { v, _ := env(key); return v }
	m.PlannedAt = now.UTC().Format("2006-01-02T15:04:05.000000+00:00")
	m.SourceRun, m.SourceSHA, m.SourceAttempt, m.Event = get("GITHUB_RUN_ID"), get("GITHUB_SHA"), get("GITHUB_RUN_ATTEMPT"), get("GITHUB_EVENT_NAME")
	m.FullWeeklyRun = value("GITHUB_EVENT_NAME") == "workflow_dispatch" && value("GITHUB_REF") == "refs/heads/main" && value("FULL_WEEKLY_RUN") == "true"
	if cycle != "" {
		m.CycleKey = &cycle
	}
	entries, err := vpnDelta(report)
	if err != nil {
		return m, err
	}
	byHost := map[string]vpnTarget{}
	for _, line := range entries {
		r := vpnRule.FindStringSubmatch(line)
		if r == nil || !vpnValidHost(r[2]) || compactDiscoveryTarget(r[2]) {
			m.Skipped = append(m.Skipped, line)
			continue
		}
		kind, host := r[1], r[2]
		if previous, ok := byHost[host]; ok && previous.Type != kind {
			return m, fmt.Errorf("ambiguous rule type for %s", host)
		}
		byHost[host] = vpnRow(host, kind, "weekly_delta", "current semantic delta")
	}
	for _, host := range held {
		if _, ok := byHost[host]; !ok && !compactDiscoveryTarget(host) {
			byHost[host] = vpnRow(host, "domain", "weekly_hold", "reviewed hold list")
		}
	}
	archiveSet := map[string]bool{}
	for _, host := range archive {
		archiveSet[host] = true
		if cycle != "" {
			delete(byHost, host)
		}
	}
	for host := range archiveSet {
		m.ArchiveHosts = append(m.ArchiveHosts, host)
	}
	sort.Strings(m.ArchiveHosts)
	for _, row := range unknown {
		if !vpnValidHost(row.Host) || compactDiscoveryTarget(row.Host) || (row.Type != "full" && row.Type != "domain") {
			return m, fmt.Errorf("invalid UNKNOWN rotation target")
		}
		if _, ok := byHost[row.Host]; !ok || cycle != "" {
			byHost[row.Host] = row
		}
	}
	hosts := make([]string, 0, len(byHost))
	for host := range byHost {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	for _, host := range hosts {
		m.Targets = append(m.Targets, byHost[host])
	}
	if cycle != "" {
		archived := []vpnTarget{}
		for _, row := range m.Targets {
			if row.Cohort == "weekly_unknown" {
				archived = append(archived, row)
			} else {
				m.BaseCandidates = append(m.BaseCandidates, row)
			}
		}
		if len(m.BaseCandidates) > 2000 {
			return m, fmt.Errorf("daily candidate backlog exceeds cap")
		}
		if len(archived) > vpnPlanRunCap {
			return m, fmt.Errorf("archive rotation exceeds per-run shard limit")
		}
		m.Targets = append(archived, m.BaseCandidates[:min(len(m.BaseCandidates), vpnPlanRunCap-len(archived))]...)
	}
	if pilot != nil {
		if value("GITHUB_EVENT_NAME") != "pull_request" || *pilot < 1 || *pilot > vpnPlanBatchSize {
			return m, fmt.Errorf("pilot limit only for read-only PR checks")
		}
		limit := min(*pilot, len(m.Targets))
		for _, row := range m.Targets[limit:] {
			m.PilotOmitted = append(m.PilotOmitted, row.Host)
		}
		m.Targets = m.Targets[:limit]
	}
	if len(m.Targets) > 256*vpnPlanBatchSize {
		return m, fmt.Errorf("too many candidates for Actions matrix; no silent truncation")
	}
	m.BatchCount = (len(m.Targets) + vpnPlanBatchSize - 1) / vpnPlanBatchSize
	return m, nil
}

func vpnWritePlan(out string, m vpnBaseManifest) error {
	if err := os.MkdirAll(filepath.Dir(out), 0755); err != nil {
		return err
	}
	if err := os.Mkdir(out, 0755); err != nil {
		return err
	}
	for i := 0; i < m.BatchCount; i++ {
		f, err := os.Create(filepath.Join(out, fmt.Sprintf("batch-%03d.tsv", i)))
		if err != nil {
			return err
		}
		w := csv.NewWriter(f)
		w.Comma = '\t'
		w.UseCRLF = true
		w.Write([]string{"cohort", "type", "rule", "host", "url", "markers", "source"})
		for _, r := range m.Targets[i*vpnPlanBatchSize : min((i+1)*vpnPlanBatchSize, len(m.Targets))] {
			w.Write([]string{r.Cohort, r.Type, r.Rule, r.Host, r.URL, r.Markers, r.Source})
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
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "manifest.json"), append(raw, '\n'), 0644)
}

func vpnPlanCommand(args []string) error {
	if len(args) < 3 {
		return fmt.Errorf("usage: geosite-delta vpn-plan REPORT HELD OUTPUT [--published-dat DAT --cycle-date DATE [--unknown SNAPSHOT]] [--pilot-limit N]")
	}
	fs := flag.NewFlagSet("vpn-plan", flag.ContinueOnError)
	snapshot := fs.String("unknown", "", "")
	dat := fs.String("published-dat", "", "")
	cycle := fs.String("cycle-date", "", "")
	pilot := fs.Int("pilot-limit", 0, "")
	if err := fs.Parse(args[3:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected VPN plan argument")
	}
	var pilotLimit *int
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "pilot-limit" {
			pilotLimit = pilot
		}
	})
	var unknown []vpnTarget
	var archive []string
	var info *vpnRotationInfo
	if *snapshot != "" || *dat != "" || *cycle != "" {
		if *dat == "" || *cycle == "" {
			return fmt.Errorf("published rotation requires published DAT and cycle date")
		}
		day, err := time.Parse("2006-01-02", *cycle)
		if err != nil {
			return err
		}
		var raw []byte
		if *snapshot != "" {
			raw, err = os.ReadFile(*snapshot)
			if err != nil {
				return err
			}
		}
		cats, err := formatCategories(*dat)
		if err != nil {
			return err
		}
		ru, ok := cats["RU"]
		if !ok {
			return fmt.Errorf("published DAT missing RU")
		}
		unknown, archive, info, err = vpnRotation(string(raw), ru, day)
		if err != nil {
			return err
		}
	}
	report, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	heldRaw, err := os.ReadFile(args[1])
	if err != nil {
		return err
	}
	held, err := vpnHeldRoots(string(heldRaw))
	if err != nil {
		return err
	}
	m, err := vpnMakePlan(string(report), held, unknown, archive, info, *cycle, pilotLimit, time.Now(), os.LookupEnv)
	if err != nil {
		return err
	}
	if err = vpnWritePlan(args[2], m); err != nil {
		return err
	}
	output, ok := os.LookupEnv("GITHUB_OUTPUT")
	if !ok {
		return fmt.Errorf("GITHUB_OUTPUT missing")
	}
	f, err := os.OpenFile(output, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0666)
	if err != nil {
		return err
	}
	batches := make([]int, m.BatchCount)
	for i := range batches {
		batches[i] = i
	}
	// Keep the existing GitHub output syntax (including spaces between indices).
	ids := make([]string, len(batches))
	for i := range batches {
		ids[i] = strconv.Itoa(i)
	}
	_, err = fmt.Fprintf(f, "batches=[%s]\nhas_targets=%t\n", strings.Join(ids, ", "), len(batches) > 0)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	fmt.Printf("VPN plan: %d batches; evidence only\n", m.BatchCount)
	return nil
}
