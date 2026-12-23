package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strings"
)

const officialInputMax = 8 * 1024 * 1024

var officialHost = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$`)
var officialSourceID = regexp.MustCompile(`^[a-z0-9-]{1,80}$`)
var officialSHA = regexp.MustCompile(`^[0-9a-f]{64}$`)
var officialOID = regexp.MustCompile(`^[0-9a-f]{40}$`)
var officialRunID = regexp.MustCompile(`^[1-9][0-9]*$`)

type officialSource struct {
	ID       string   `json:"id"`
	Owner    string   `json:"owner"`
	URL      string   `json:"url"`
	Parser   string   `json:"parser_type"`
	License  string   `json:"license_note"`
	MaxBytes int      `json:"max_bytes"`
	Enabled  *bool    `json:"enabled"`
	Suffixes []string `json:"host_suffixes"`
	Anchors  []string `json:"required_hosts"`
}

func officialCanonical(host string) bool { return len(host) <= 253 && officialHost.MatchString(host) }
func officialURL(raw string) bool {
	if len(raw) > 4096 || strings.ContainsRune(raw, '\\') {
		return false
	}
	for _, c := range raw {
		if c < 33 || c == 127 {
			return false
		}
	}
	u, e := url.Parse(raw)
	return e == nil && u.Scheme == "https" && u.User == nil && (u.Port() == "" || u.Port() == "443") && u.Fragment == "" && officialCanonical(strings.ToLower(u.Hostname()))
}
func officialRegistry(raw []byte) (map[string]officialSource, error) {
	fields, e := discoveryFields(raw, []string{"schema_version", "sources"})
	if e != nil {
		return nil, e
	}
	if e = discoveryObjects(fields["sources"], []string{"id", "owner", "url", "parser_type", "license_note", "max_bytes", "enabled", "host_suffixes", "required_hosts"}); e != nil {
		return nil, e
	}
	var doc struct {
		Schema  int              `json:"schema_version"`
		Sources []officialSource `json:"sources"`
	}
	if e := ctDecode(strings.NewReader(string(raw)), &doc); e != nil {
		return nil, e
	}
	if doc.Schema != 1 || len(doc.Sources) == 0 || len(doc.Sources) > 20 {
		return nil, fmt.Errorf("invalid registry")
	}
	out := map[string]officialSource{}
	for _, s := range doc.Sources {
		if !officialSourceID.MatchString(s.ID) || out[s.ID].ID != "" || s.Owner == "" || s.License == "" || s.Enabled == nil || s.MaxBytes < 1 || s.MaxBytes > 2*1024*1024 || !officialURL(s.URL) {
			return nil, fmt.Errorf("invalid source")
		}
		switch s.Parser {
		case "html", "markdown", "json_endpoints", "openapi_json":
		default:
			return nil, fmt.Errorf("invalid source")
		}
		for _, list := range [][]string{s.Suffixes, s.Anchors} {
			if len(list) == 0 || len(list) > 100 {
				return nil, fmt.Errorf("invalid parser anchors")
			}
			for _, h := range list {
				if !officialCanonical(h) {
					return nil, fmt.Errorf("invalid parser anchors")
				}
			}
		}
		for _, h := range s.Anchors {
			if !discoveryShared(h, s.Suffixes) {
				return nil, fmt.Errorf("anchor outside source scope")
			}
		}
		out[s.ID] = s
	}
	return out, nil
}

type officialIdentity struct {
	Base    string `json:"source_sha"`
	Run     string `json:"source_run"`
	Attempt string `json:"source_attempt"`
	Event   string `json:"event"`
	Rolling string `json:"rolling_sha256"`
}
type officialObservedSource struct {
	ID     string `json:"id"`
	Owner  string `json:"owner"`
	URL    string `json:"url"`
	Health string `json:"source_health"`
	SHA    string `json:"content_sha256"`
	Count  *int   `json:"candidates"`
}
type officialCandidate struct {
	Host       string            `json:"host"`
	Rule       string            `json:"rule"`
	Provenance []json.RawMessage `json:"provenance"`
}
type officialReport struct {
	officialIdentity
	Schema        int                      `json:"schema_version"`
	Authorization *bool                    `json:"production_authorization"`
	Sources       []officialObservedSource `json:"sources"`
	Observed      []string                 `json:"observed_hosts"`
	Candidates    []officialCandidate      `json:"candidates"`
}

// Verify the exact current-attempt inventory before filtering any endpoint.
// A documentation source can never grant a DIRECT reason.
func validateOfficialReport(raw []byte, id officialIdentity, registry map[string]officialSource) (officialReport, error) {
	var report officialReport
	fields, e := discoveryFields(raw, []string{"schema_version", "production_authorization", "source_sha", "source_run", "source_attempt", "event", "rolling_sha256", "sources", "observed_hosts", "candidates"})
	if e != nil {
		return report, e
	}
	if e = discoveryObjects(fields["sources"], []string{"id", "owner", "url", "source_health"}, "content_sha256", "candidates"); e != nil {
		return report, e
	}
	if e = discoveryObjects(fields["candidates"], []string{"host", "rule", "provenance"}); e != nil {
		return report, e
	}
	if e := ctDecode(strings.NewReader(string(raw)), &report); e != nil {
		return report, e
	}
	if report.Schema != 1 || report.Authorization == nil || *report.Authorization || report.officialIdentity != id {
		return report, fmt.Errorf("unbound official endpoint research")
	}
	if len(report.Sources) != len(registry) {
		return report, fmt.Errorf("official source inventory mismatch")
	}
	seen := map[string]bool{}
	healthy := map[string]officialObservedSource{}
	for _, row := range report.Sources {
		s, ok := registry[row.ID]
		if !ok || seen[row.ID] {
			return report, fmt.Errorf("official source inventory mismatch")
		}
		seen[row.ID] = true
		if row.Owner != s.Owner || row.URL != s.URL {
			return report, fmt.Errorf("invalid source identity")
		}
		switch row.Health {
		case "healthy":
			if !*s.Enabled || !officialSHA.MatchString(row.SHA) || row.Count == nil {
				return report, fmt.Errorf("invalid healthy source")
			}
			healthy[row.ID] = row
		case "degraded", "disabled":
		default:
			return report, fmt.Errorf("invalid source identity")
		}
	}
	if report.Observed == nil || len(report.Observed) > len(registry)*5000 {
		return report, fmt.Errorf("invalid observed host inventory")
	}
	observed := map[string]bool{}
	for i, h := range report.Observed {
		if !officialCanonical(h) || (i > 0 && report.Observed[i-1] >= h) {
			return report, fmt.Errorf("invalid observed host inventory")
		}
		observed[h] = true
	}
	if report.Candidates == nil || len(report.Candidates) > len(observed) {
		return report, fmt.Errorf("invalid official candidates")
	}
	seen = map[string]bool{}
	counts := map[string]int{}
	for _, row := range report.Candidates {
		h := row.Host
		if seen[h] || !observed[h] || row.Rule != "full:"+h {
			return report, fmt.Errorf("invalid exact endpoint candidate")
		}
		seen[h] = true
		if len(row.Provenance) == 0 || len(row.Provenance) > len(healthy) {
			return report, fmt.Errorf("missing endpoint provenance")
		}
		ids := map[string]bool{}
		for _, p := range row.Provenance {
			if _, e := discoveryFields(p, []string{"source_id", "owner", "documentation_url", "content_sha256"}); e != nil {
				return report, e
			}
			var proof struct {
				ID    string `json:"source_id"`
				Owner string `json:"owner"`
				URL   string `json:"documentation_url"`
				SHA   string `json:"content_sha256"`
			}
			if e := json.Unmarshal(p, &proof); e != nil {
				return report, e
			}
			s, ok := registry[proof.ID]
			health, good := healthy[proof.ID]
			if ids[proof.ID] || !ok || !good || proof.Owner != s.Owner || proof.URL != s.URL || proof.SHA != health.SHA || !discoveryShared(h, s.Suffixes) {
				return report, fmt.Errorf("unbound endpoint candidate provenance")
			}
			ids[proof.ID] = true
			counts[proof.ID]++
		}
	}
	for sid, row := range healthy {
		if *row.Count != counts[sid] {
			return report, fmt.Errorf("official candidate count mismatch")
		}
	}
	return report, nil
}

type officialCategory struct {
	Full   []string `json:"domain"`
	Suffix []string `json:"domain_suffix"`
}
type officialPolicy struct {
	Categories map[string]officialCategory `json:"categories"`
	Reviews    map[string]string           `json:"reviews"`
	Banned     []string                    `json:"banned"`
	Holds      []string                    `json:"weekly_holds"`
}

// Index the same exact/suffix policy once for an entire intake or backlog.
func officialLevel0(p officialPolicy) (func(string) string, error) {
	if _, ok := p.Categories["RU"]; !ok {
		return nil, fmt.Errorf("missing RU category")
	}
	makeRules := func() rules { return rules{full: map[string]bool{}, roots: map[string]bool{}} }
	ru, protected, banned := makeRules(), makeRules(), makeRules()
	for cat, c := range p.Categories {
		dst := protected
		if cat == "RU" {
			dst = ru
		}
		for _, h := range c.Full {
			dst.full[h] = true
		}
		for _, h := range c.Suffix {
			dst.roots[h] = true
		}
	}
	for _, h := range p.Banned {
		banned.roots[h] = true
	}
	holds := map[string]bool{}
	for _, h := range p.Holds {
		holds[h] = true
	}
	return func(host string) string {
		if discoveryShared(host, []string{"example.com", "example.net", "example.org", "localhost", "invalid", "test", "local", "internal", "arpa"}) {
			return "reserved_or_sandbox"
		}
		for _, part := range strings.FieldsFunc(host, func(r rune) bool { return r == '.' || r == '-' }) {
			switch part {
			case "sandbox", "staging", "stage", "test", "testing", "demo", "dev", "qa", "uat", "preprod", "nonprod", "mock", "example":
				return "reserved_or_sandbox"
			}
		}
		if !vpnValidHost(host) || compactDiscoveryTarget(host) || p.Reviews[host] == "hold" || p.Reviews[host] == "reject" || covered(banned, host, false) || holds[host] || covered(protected, host, false) {
			return "forbidden_or_compact"
		}
		if covered(ru, host, false) {
			return "already_covered"
		}
		return ""
	}, nil
}

func officialIntakeCommand(args []string) error {
	if len(args) >= 1 && args[0] == "run" {
		return officialRunCommand(args[1:])
	}
	if len(args) != 1 {
		return fmt.Errorf("expected official intake operation")
	}
	if args[0] == "collect" {
		return officialCollectCommand(os.Stdin, os.Stdout)
	}
	if args[0] == "registry" {
		raw, e := io.ReadAll(io.LimitReader(os.Stdin, officialInputMax+1))
		if e != nil {
			return e
		}
		if len(raw) > officialInputMax {
			return fmt.Errorf("invalid registry size")
		}
		_, e = officialRegistry(raw)
		return e
	}
	var in struct {
		officialIdentity
		officialPolicy
		Registry string          `json:"registry"`
		Path     string          `json:"path"`
		Stamp    string          `json:"stamp"`
		Report   json.RawMessage `json:"report"`
		Hosts    []string        `json:"hosts"`
	}
	if e := ctDecode(os.Stdin, &in); e != nil {
		return e
	}
	if args[0] == "level0" {
		classify, e := officialLevel0(in.officialPolicy)
		if e != nil {
			return e
		}
		out := map[string]string{}
		for _, host := range in.Hosts {
			out[host] = classify(host)
		}
		return json.NewEncoder(os.Stdout).Encode(out)
	}
	registryRaw, e := os.ReadFile(in.Registry)
	if e != nil {
		return e
	}
	registry, e := officialRegistry(registryRaw)
	if e != nil {
		return e
	}
	if args[0] == "validate" {
		_, e = validateOfficialReport(in.Report, in.officialIdentity, registry)
		return e
	}
	if args[0] != "intake" {
		return fmt.Errorf("unknown official intake operation")
	}
	if !officialOID.MatchString(in.Base) || !officialRunID.MatchString(in.Run) || !officialRunID.MatchString(in.Attempt) || !officialSHA.MatchString(in.Rolling) {
		return fmt.Errorf("invalid official intake identity")
	}
	f, e := os.Open(in.Path)
	if e != nil {
		return e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, officialInputMax+1))
	if e != nil {
		return e
	}
	if len(raw) > officialInputMax {
		return fmt.Errorf("official research exceeds size bound")
	}
	report, e := validateOfficialReport(raw, in.officialIdentity, registry)
	if e != nil {
		return e
	}
	classify, e := officialLevel0(in.officialPolicy)
	if e != nil {
		return e
	}
	out := map[string]any{}
	for _, row := range report.Candidates {
		if classify(row.Host) != "" {
			continue
		}
		out[row.Host] = map[string]any{"reasons": []string{}, "signals": []string{"OFFICIAL_ENDPOINT"}, "seeds": []string{}, "official_endpoints": row.Provenance, "official_observation": in.officialIdentity, "first_seen_at": in.Stamp, "first_source": "official_endpoints", "first_seen_quality": "observed", "last_seen_at": in.Stamp}
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
