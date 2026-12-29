package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/idna"
	"google.golang.org/protobuf/proto"
)

var (
	parkingAuditExamples = []string{
		"xn-----6kc7adj0c9esa.com",
		"xn----7sbaba0dc6cdn7cxcj.com",
		"xn----7sbabae2a0bnvtsfr4loc.com",
		"xn----7sbbab6bregnh7b8if5b.com",
		"xn----7sbbamm1bv2bh7i.com",
		"xn----8sbaroledu6bi7j.com",
		"xn----8sbeoy5bze.com",
		"xn--80aqcf7a6do.com",
		"xn--b1aechhj6bof8g5a.site",
		"xn--d1abkf4ap.fun",
	}
	parkingAuditNeedles = append(append([]string(nil), parkingAuditExamples...),
		"icq.com", "icq.net", "ciciq.net", "mirabilis.com")
	parkingExpiryCandidates = []string{
		"showmyip.biz", "showmyip.live", "showmyip.site", "t-atm.org", "whoer.live",
		"xn--b1aechhj6bof8g5a.site", "xn--d1abkf4ap.fun", "xn--90aifd0az.shop", "xn--h1ao.site",
	}
	parkingReviewedIDNs = map[string]bool{
		"xn--90aifd0az.shop": true,
		"xn--h1ao.site":      true,
	}
	parkingAliasRe     = regexp.MustCompile(`(?i)icq|аськ|айсикью|ай-си-кью`)
	parkingICQPolicyRe = regexp.MustCompile(`^\s*"([a-z0-9.-]+)",\s*$`)
)

func parkingASCIIHost(s string) string {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if s == "" {
		return ""
	}
	out, err := idna.Lookup.ToASCII(s)
	if err != nil {
		return ""
	}
	return out
}

func parkingUnicodeHost(s string) string {
	out, err := idna.Lookup.ToUnicode(s)
	if err != nil {
		return s
	}
	return out
}

func parkingUnder(name, root string) bool {
	return name == root || strings.HasSuffix(name, "."+root)
}

func parkingAliasCandidate(name string) bool {
	a := parkingASCIIHost(name)
	u := parkingUnicodeHost(a)
	for _, n := range parkingAuditNeedles {
		if parkingUnder(a, n) {
			return true
		}
	}
	return parkingAliasRe.MatchString(u)
}

func parkingSourceRuleHost(line string) string {
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		line = line[:idx]
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return ""
	}
	tokens := strings.Fields(strings.TrimLeft(line, "- "))
	if len(tokens) == 0 {
		return ""
	}
	name := tokens[0]
	lower := strings.ToLower(name)
	for _, prefix := range []string{"domain:", "full:", "domain-suffix,", "domain-full,", "domain,"} {
		if strings.HasPrefix(lower, prefix) {
			name = name[len(prefix):]
			if c := strings.IndexByte(name, ','); c >= 0 {
				name = name[:c]
			}
			break
		}
	}
	name = strings.TrimPrefix(name, "+.")
	name = strings.TrimPrefix(name, "*.")
	name = strings.TrimPrefix(name, ".")
	name = parkingASCIIHost(name)
	if vpnValidHost(name) {
		return name
	}
	return ""
}

func parkingSourceCandidate(name string) bool {
	h := parkingASCIIHost(name)
	if parkingAliasCandidate(name) {
		return true
	}
	for _, root := range parkingExpiryCandidates {
		if parkingUnder(h, root) {
			return true
		}
	}
	return false
}

func parkingDeprecatedICQSection(text string) (map[string]bool, error) {
	active := false
	hosts := map[string]bool{}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "## ICQ (deprecated)" {
			active = true
			continue
		}
		if active && strings.HasPrefix(raw, "## ") {
			break
		}
		if active {
			h := parkingSourceRuleHost(raw)
			if h != "" && !compactDiscoveryTarget(h) {
				hosts[h] = true
			}
		}
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("missing explicit deprecated ICQ group")
	}
	return hosts, nil
}

type parkingRuleRef struct {
	Category string `json:"category"`
	Rule     string `json:"rule"`
	Source   string `json:"source"`
}

func parkingRecommendation(row parkingAuditDNSRow, refs []parkingRuleRef) string {
	status, _ := row["status"].(string)
	if status == "PARKING_SIGNAL" || status == "EXPIRED_SIGNAL" || status == "SERVICE_CLOSED_SIGNAL" {
		for _, r := range refs {
			if r.Source == "release" && strings.HasPrefix(r.Rule, "domain:") {
				return "check_subdomains_and_owner"
			}
		}
		for _, r := range refs {
			if r.Source == "release" && r.Category == "BLOCK" {
				return "review_block_policy"
			}
		}
		return "manual_removal_candidate"
	}
	return "retain_or_recheck"
}

func parkingSourceMatches(lockPath, selectedPath, hydraPath string) ([]map[string]any, error) {
	lockRaw, err := os.ReadFile(lockPath)
	if err != nil {
		return nil, err
	}
	var lock struct {
		Sources []struct {
			Name     string `json:"name"`
			Output   string `json:"output"`
			SHA256   string `json:"sha256"`
			Revision string `json:"revision"`
		} `json:"sources"`
	}
	if err := json.Unmarshal(lockRaw, &lock); err != nil {
		return nil, err
	}
	readPairs := func(p string) (map[[2]string]bool, error) {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		out := map[[2]string]bool{}
		for _, line := range strings.Split(string(b), "\n") {
			if a, c, ok := strings.Cut(strings.ToLower(strings.TrimSpace(line)), "|"); ok {
				out[[2]string{a, c}] = true
			}
		}
		return out, nil
	}
	selected, err := readPairs(selectedPath)
	if err != nil {
		return nil, err
	}
	hydra, err := readPairs(hydraPath)
	if err != nil {
		return nil, err
	}
	var hits []map[string]any
	for _, src := range lock.Sources {
		raw, err := os.ReadFile(src.Output)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != src.SHA256 {
			return nil, fmt.Errorf("locked source hash mismatch: %s", src.Output)
		}
		if strings.HasSuffix(src.Output, ".dat") {
			var db router.GeoSiteList
			if err := proto.Unmarshal(raw, &db); err != nil {
				return nil, err
			}
			for _, site := range db.Entry {
				if site == nil {
					continue
				}
				cat := strings.ToLower(site.CountryCode)
				for _, d := range site.Domain {
					if d == nil {
						continue
					}
					if parkingSourceCandidate(d.Value) {
						hits = append(hits, map[string]any{
							"source":         src.Name,
							"revision":       src.Revision,
							"category":       cat,
							"domain":         d.Value,
							"unicode":        parkingUnicodeHost(parkingASCIIHost(d.Value)),
							"type":           int(d.Type),
							"selected_ru":    selected[[2]string{src.Name, cat}],
							"selected_hydra": hydra[[2]string{src.Name, cat}],
						})
					}
				}
			}
		} else {
			text := strings.TrimPrefix(string(raw), "\ufeff")
			for i, line := range strings.Split(text, "\n") {
				line = strings.TrimRight(line, "\r")
				name := parkingSourceRuleHost(line)
				if name != "" && parkingSourceCandidate(name) {
					hits = append(hits, map[string]any{
						"source":      src.Name,
						"revision":    src.Revision,
						"line":        i + 1,
						"raw":         line,
						"domain":      name,
						"selected_ru": true,
					})
				}
			}
		}
	}
	for _, p := range []string{
		"v2fly-corporate-extra-domains.txt", "local/ru.txt",
		"local/block.txt", "data/v11-approved-effective-ru.txt",
	} {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		text := strings.TrimPrefix(string(raw), "\ufeff")
		for i, line := range strings.Split(text, "\n") {
			line = strings.TrimRight(line, "\r")
			name := parkingSourceRuleHost(line)
			if name != "" && parkingSourceCandidate(name) {
				hits = append(hits, map[string]any{
					"source":      p,
					"line":        i + 1,
					"raw":         line,
					"domain":      name,
					"selected_ru": filepath.Base(p) != "block.txt",
				})
			}
		}
	}
	return hits, nil
}

func parkingAuditCLICommand(args []string) error {
	fs := flag.NewFlagSet("parking-audit", flag.ContinueOnError)
	statePath := fs.String("state", "", "optional verification state JSON")
	workers := fs.Int("workers", 48, "concurrent probe workers (1..64)")
	lockedSources := fs.Bool("locked-sources", false, "verify locked source matches and ICQ policy")
	var pos []string
	var flagArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
			if a != "--locked-sources" && a != "-locked-sources" && !strings.Contains(a, "=") && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if len(pos) != 2 || *workers < 1 || *workers > 64 {
		return fmt.Errorf("usage: geosite-delta parking-audit DAT OUTPUT [--state FILE] [--workers 48] [--locked-sources]")
	}
	datPath, outDir := pos[0], pos[1]
	cats, err := formatCategories(datPath)
	if err != nil {
		return err
	}
	if len(cats) != 18 || len(cats["KZ"].roots) > 0 || len(cats["BY"].roots) > 0 || len(cats["RU-BLOCKED"].roots) > 0 {
		return fmt.Errorf("published category invariant violated")
	}
	for _, forbidden := range []string{"KZ", "BY", "RU-BLOCKED"} {
		if _, exists := cats[forbidden]; exists {
			return fmt.Errorf("published category invariant violated")
		}
	}
	targets := map[string][]parkingRuleRef{}
	var skipped []map[string]any
	addRule := func(name, category, kind, source string) {
		host := parkingASCIIHost(name)
		ref := parkingRuleRef{Category: category, Rule: kind + ":" + name, Source: source}
		if !vpnValidHost(host) || compactDiscoveryTarget(host) {
			skipped = append(skipped, map[string]any{
				"domain": name, "reason": "compact_root_or_invalid_host",
				"category": ref.Category, "rule": ref.Rule, "source": ref.Source,
			})
			return
		}
		for _, ex := range targets[host] {
			if ex == ref {
				return
			}
		}
		targets[host] = append(targets[host], ref)
	}
	catNames := make([]string, 0, len(cats))
	for c := range cats {
		catNames = append(catNames, c)
	}
	sort.Strings(catNames)
	for _, cat := range catNames {
		r := cats[cat]
		var fulls, roots []string
		for h := range r.full {
			fulls = append(fulls, h)
		}
		for h := range r.roots {
			roots = append(roots, h)
		}
		sort.Strings(fulls)
		sort.Strings(roots)
		for _, h := range fulls {
			addRule(h, cat, "full", "release")
		}
		for _, h := range roots {
			addRule(h, cat, "domain", "release")
		}
	}
	needlesSorted := append([]string(nil), parkingAuditNeedles...)
	sort.Strings(needlesSorted)
	for _, n := range needlesSorted {
		addRule(n, "INPUT", "probe", "requested")
	}
	if *statePath != "" {
		raw, err := os.ReadFile(*statePath)
		if err != nil {
			return err
		}
		st, err := readLogicalStateBytes(raw)
		if err != nil {
			return err
		}
		if domains, ok := st["domains"].(map[string]any); ok {
			for h, rawRow := range domains {
				if rm, ok := rawRow.(map[string]any); ok {
					rt, _ := rm["rule_type"].(string)
					addRule(h, "QUEUE", strings.TrimSuffix(rt, ":"), "state")
				}
			}
		}
	}
	for _, rel := range []string{
		"docs/ru-audit-unknown-2026-11-25.txt",
		"data/v11-external-domain-review.tsv",
		"data/auto-direct-traffic-candidates.tsv",
	} {
		raw, err := os.ReadFile(rel)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			host, _, _ := strings.Cut(line, "\t")
			addRule(strings.TrimSpace(host), "QUEUE", "probe", rel)
		}
	}

	if err := os.MkdirAll(outDir, 0755); err != nil {
		return err
	}
	hits := []map[string]any{}
	if *lockedSources {
		mailru, err := os.ReadFile("domain-list-community/data/mailru-group")
		if err != nil {
			return err
		}
		group, err := parkingDeprecatedICQSection(string(mailru))
		if err != nil {
			return err
		}
		policyRaw, err := os.ReadFile("internal/ruretired/icq.go")
		if err != nil {
			return err
		}
		registrySet := map[string]bool{}
		for _, line := range strings.Split(string(policyRaw), "\n") {
			if m := parkingICQPolicyRe.FindStringSubmatch(line); len(m) == 2 {
				registrySet[m[1]] = true
			}
		}
		var missing, extra []string
		for k := range group {
			if !registrySet[k] {
				missing = append(missing, k)
			}
		}
		for k := range registrySet {
			if !group[k] {
				extra = append(extra, k)
			}
		}
		if len(missing) > 0 || len(extra) > 0 {
			sort.Strings(missing)
			sort.Strings(extra)
			b, _ := json.Marshal(map[string]any{"missing": missing, "extra": extra})
			return fmt.Errorf("deprecated ICQ group differs from reviewed policy: %s", string(b))
		}
		hits, err = parkingSourceMatches("data/geosite-inputs.lock.json", "audit-selected.txt", "audit-hydra.txt")
		if err != nil {
			return err
		}
	}

	grepParts := append([]string{"icq", "аськ", "айсикью", "ай-си-кью"}, func() []string {
		out := make([]string, len(parkingAuditExamples))
		for i, e := range parkingAuditExamples {
			out[i] = regexp.QuoteMeta(e)
		}
		return out
	}()...)
	grepCmd := exec.Command("git", "grep", "-inE", strings.Join(grepParts, "|"), "--",
		"local", "data", "tools", "tests", "internal", "docs", "README.md")
	grepOut, grepErr := grepCmd.Output()
	if grepErr != nil {
		if exitErr, ok := grepErr.(*exec.ExitError); !ok || exitErr.ExitCode() != 1 {
			return fmt.Errorf("git grep failed: %w", grepErr)
		}
	}
	if err := os.WriteFile(filepath.Join(outDir, "repo-matches.txt"), grepOut, 0644); err != nil {
		return err
	}
	hitsBytes, _ := json.MarshalIndent(hits, "", "  ")
	if err := os.WriteFile(filepath.Join(outDir, "source-matches.json"), hitsBytes, 0644); err != nil {
		return err
	}

	children := []map[string]any{}
	for _, hit := range hits {
		selRU, _ := hit["selected_ru"].(bool)
		selHydra, _ := hit["selected_hydra"].(bool)
		if !selRU && !selHydra {
			continue
		}
		dom, _ := hit["domain"].(string)
		name := parkingASCIIHost(dom)
		if !vpnValidHost(name) {
			continue
		}
		for _, apex := range parkingExpiryCandidates {
			if name != apex && parkingUnder(name, apex) {
				children = append(children, map[string]any{
					"apex": apex, "domain": name, "source": hit["source"], "category": hit["category"],
				})
				src, _ := hit["source"].(string)
				addRule(name, "SOURCE", "probe", src)
			}
		}
	}
	childBytes, _ := json.MarshalIndent(children, "", "  ")
	if err := os.WriteFile(filepath.Join(outDir, "expiry-source-children.json"), childBytes, 0644); err != nil {
		return err
	}

	names := make([]string, 0, len(targets))
	nameSet := map[string]bool{}
	for h := range targets {
		names = append(names, h)
		nameSet[h] = true
	}
	sort.Strings(names)

	descendants := map[string][]string{}
	for _, name := range names {
		hasRel := false
		for _, r := range targets[name] {
			if r.Source == "release" {
				hasRel = true
				break
			}
		}
		if !hasRel {
			continue
		}
		labels := strings.Split(name, ".")
		for i := 1; i < len(labels); i++ {
			parent := strings.Join(labels[i:], ".")
			if nameSet[parent] {
				descendants[parent] = append(descendants[parent], name)
			}
		}
	}

	registry, err := readParkingRegistry("data/parking-fingerprints.json")
	if err != nil {
		return err
	}
	results := make([]parkingAuditDNSRow, len(names))
	sem := make(chan struct{}, *workers)
	var wg sync.WaitGroup
	for i, host := range names {
		wg.Add(1)
		go func(idx int, h string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[idx] = registry.parkingAuditLiveProbe(context.Background(), h, false, false, nil)
		}(i, host)
	}
	wg.Wait()

	evFile, err := os.Create(filepath.Join(outDir, "evidence.jsonl"))
	if err != nil {
		return err
	}
	counts := map[string]int{}
	var suspect []parkingAuditDNSRow
	var dnsParkingCands []string
	probed := 0
	for _, row := range results {
		host, _ := row["domain"].(string)
		refs := targets[host]
		row["rules"] = refs
		desc := descendants[host]
		if desc == nil {
			desc = []string{}
		}
		row["known_explicit_children"] = desc
		alias := parkingAliasCandidate(host)
		row["alias_candidate"] = alias
		rec := parkingRecommendation(row, refs)
		row["recommendation"] = rec
		st, _ := row["status"].(string)
		counts[st]++
		probed++
		b, _ := json.Marshal(row)
		_, _ = evFile.Write(b)
		_, _ = evFile.WriteString("\n")
		hasDNSPark := false
		if sigs, ok := row["dns_parking_signals"].([]parkingSignal); ok && len(sigs) > 0 {
			hasDNSPark = true
		}
		if alias || st != "RESPONDED" || hasDNSPark {
			suspect = append(suspect, row)
		}
		if hasDNSPark {
			dnsParkingCands = append(dnsParkingCands, host)
		}
		if probed%100 == 0 {
			fmt.Printf("AUDITED %d / %d\n", probed, len(names))
		}
	}
	if err := evFile.Close(); err != nil {
		return err
	}
	if probed != len(names) {
		return fmt.Errorf("incomplete target accounting")
	}

	datBytes, err := os.ReadFile(datPath)
	if err != nil {
		return err
	}
	datSum := sha256.Sum256(datBytes)
	catCounts := map[string]int{}
	for c, r := range cats {
		catCounts[c] = len(r.roots) + len(r.full) + len(r.opaque)
	}
	if skipped == nil {
		skipped = []map[string]any{}
	}
	if dnsParkingCands == nil {
		dnsParkingCands = []string{}
	}
	summary := map[string]any{
		"published_sha256":       hex.EncodeToString(datSum[:]),
		"categories":             catCounts,
		"targets":                len(names),
		"probed":                 probed,
		"statuses":               counts,
		"skipped":                skipped,
		"source_matches":         len(hits),
		"state_included":         *statePath != "",
		"automatic_removals":     0,
		"expiry_source_children": children,
		"dns_parking_candidates": dnsParkingCands,
	}
	sumBytes, _ := json.MarshalIndent(summary, "", "  ")
	if err := os.WriteFile(filepath.Join(outDir, "summary.json"), sumBytes, 0644); err != nil {
		return err
	}
	if suspect == nil {
		suspect = []parkingAuditDNSRow{}
	}
	suspBytes, _ := json.MarshalIndent(suspect, "", "  ")
	if err := os.WriteFile(filepath.Join(outDir, "suspects.json"), suspBytes, 0644); err != nil {
		return err
	}

	var md strings.Builder
	md.WriteString("# Read-only parking audit\n\n")
	fmt.Fprintf(&md, "Published DAT SHA-256: %s\n\n", summary["published_sha256"])
	fmt.Fprintf(&md, "Targets: %d; probed: %d; source hits: %d.\n\n", len(names), probed, len(hits))
	md.WriteString("No automatic changes. Suffixes require independent owner and subdomain review.\n\n")
	md.WriteString("## Statuses\n\n")
	stKeys := make([]string, 0, len(counts))
	for k := range counts {
		stKeys = append(stKeys, k)
	}
	sort.Strings(stKeys)
	for _, k := range stKeys {
		fmt.Fprintf(&md, "- %s: %d\n", k, counts[k])
	}
	md.WriteString("\n## Alias candidates and page signals\n\n")
	md.WriteString("| Domain | Status | HTTP | Recommendation |\n|---|---|---|---|\n")
	for _, row := range suspect {
		alias, _ := row["alias_candidate"].(bool)
		rec, _ := row["recommendation"].(string)
		hasDNSPark := false
		if sigs, ok := row["dns_parking_signals"].([]parkingSignal); ok && len(sigs) > 0 {
			hasDNSPark = true
		}
		if alias || rec != "retain_or_recheck" || hasDNSPark {
			httpVal := "-"
			if hops, ok := row["hops"].([]parkingAuditDNSRow); ok && len(hops) > 0 {
				if h, ok := hops[len(hops)-1]["http"]; ok && h != nil {
					httpVal = fmt.Sprint(h)
				}
			}
			fmt.Fprintf(&md, "| %v | %v | %s | %s |\n", row["domain"], row["status"], httpVal, rec)
		}
	}
	if err := os.WriteFile(filepath.Join(outDir, "report.md"), []byte(md.String()), 0644); err != nil {
		return err
	}

	compactSummary := map[string]any{}
	for k, v := range summary {
		if k != "skipped" {
			compactSummary[k] = v
		}
	}
	cb, _ := json.Marshal(compactSummary)
	fmt.Println(string(cb))

	reviewedChildren := map[[2]string]bool{}
	for _, root := range parkingExpiryCandidates {
		reviewedChildren[[2]string{root, "www." + root}] = true
		reviewedChildren[[2]string{root, "mail." + root}] = true
	}
	var unexpected []map[string]any
	for _, c := range children {
		key := [2]string{fmt.Sprint(c["apex"]), fmt.Sprint(c["domain"])}
		if !reviewedChildren[key] {
			unexpected = append(unexpected, c)
		}
	}
	if len(unexpected) > 0 {
		ub, _ := json.Marshal(unexpected)
		return fmt.Errorf("unreviewed source child under a proposed exclusion: %s", string(ub))
	}
	return nil
}

func parkingFollowupCommand(args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("usage: geosite-delta parking-followup")
	}
	registry, err := readParkingRegistry("data/parking-fingerprints.json")
	if err != nil {
		return err
	}
	rows := make([]parkingAuditDNSRow, len(parkingExpiryCandidates))
	sem := make(chan struct{}, 7)
	var wg sync.WaitGroup
	for i, host := range parkingExpiryCandidates {
		wg.Add(1)
		go func(idx int, h string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			rows[idx] = registry.parkingAuditExamine(context.Background(), h)
		}(i, host)
	}
	wg.Wait()

	psl, pslErr := registrationPSLResolve(parkingExpiryCandidates)
	var regResults map[string]registrationRow
	if pslErr == nil {
		targets := make([]registrationTarget, 0, len(parkingExpiryCandidates))
		for _, h := range parkingExpiryCandidates {
			root := ""
			if rec, ok := psl[h]; ok && rec.Root != nil {
				root = *rec.Root
			}
			targets = append(targets, registrationTarget{Host: h, Root: root})
		}
		budget := float64(135 * len(targets))
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(budget)*time.Second)
		regResults = newRegistrationRegistry().run(ctx, "review", registrationRequest{
			Targets:       targets,
			Budget:        budget,
			DomainTimeout: 45,
		})
		cancel()
	}

	for _, row := range rows {
		host, _ := row["host"].(string)
		if ev, ok := regResults[host]; ok {
			if _, hasReg := ev["registration"]; !hasReg {
				row["registration"] = ev
			} else {
				for k, v := range ev {
					row[k] = v
				}
				if parkingReviewedIDNs[host] {
					ind, _ := row["independent_rdap"].(registrationRow)
					if ind["status"] == "inconclusive" {
						regMap, _ := row["registration"].(registrationRow)
						root, _ := regMap["registrable_domain"].(string)
						if parkingReviewedIDNs[root] {
							pctx, pcancel := context.WithTimeout(context.Background(), 45*time.Second)
							counts := registrationCounts{}
							row["parent_expiry_delegation"] = registrationParent(pctx, root, true, registrationDNS{
								net.DefaultResolver.LookupNS,
								net.DefaultResolver.LookupIP,
								func(ctx context.Context, addr, r string) (dnsmessage.Message, error) {
									return registrationDNSExchange(ctx, addr, r, dnsmessage.TypeNS, false, 3*time.Second, counts)
								},
							}, counts)
							pcancel()
						}
					}
				}
			}
		} else {
			row["registration_error"] = "KeyError"
		}
		if parkingReviewedIDNs[host] {
			var norm parkingAuditDNSRow
			if rb, err := json.Marshal(row); err == nil {
				_ = decodeStrictJSON(rb, &norm)
			}
			row["expiry_review"] = registry.parkingAuditExpiryReview(norm)
		}
		b, _ := json.Marshal(row)
		fmt.Println(string(b))
	}
	outBytes, _ := json.MarshalIndent(rows, "", "  ")
	if err := os.WriteFile("parking-followup.json", outBytes, 0644); err != nil {
		return err
	}
	for _, row := range rows {
		host, _ := row["host"].(string)
		if parkingReviewedIDNs[host] {
			rev, _ := row["expiry_review"].(string)
			if rev != "rdap_confirmed" && rev != "authoritative_delegation_and_notice" && rev != "dns_nxdomain_confirmed" {
				return fmt.Errorf("expiry confirmation not established: %s: %s", host, rev)
			}
		}
	}
	return nil
}

func registrationCheckCLICommand(args []string) error {
	fs := flag.NewFlagSet("registration-check", flag.ContinueOnError)
	batchMode := fs.Bool("batch", false, "read newline-separated hosts from stdin or --input")
	inputPath := fs.String("input", "", "optional input file for --batch")
	parkingScope := fs.Bool("parking-scope", false, "require independent RDAP identity even for delegated names")
	budget := fs.Float64("budget", 360, "batch budget seconds")
	opMetrics := fs.Bool("operation-metrics", false, "emit OPERATION_COUNTS to stderr")
	var domain string
	var flagArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
			if a != "--batch" && a != "-batch" && a != "--parking-scope" && a != "-parking-scope" &&
				a != "--operation-metrics" && a != "-operation-metrics" && !strings.Contains(a, "=") && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		} else if domain == "" {
			domain = a
		} else {
			return fmt.Errorf("unexpected extra argument: %s", a)
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	reg := newRegistrationRegistry()
	if *batchMode {
		if domain != "" {
			return fmt.Errorf("--batch uses stdin or --input")
		}
		var raw []byte
		var err error
		if *inputPath != "" {
			f, err := os.Open(*inputPath)
			if err != nil {
				return err
			}
			raw, err = io.ReadAll(io.LimitReader(f, 16385))
			f.Close()
			if err != nil {
				return err
			}
		} else {
			raw, err = io.ReadAll(io.LimitReader(os.Stdin, 16385))
			if err != nil {
				return err
			}
		}
		if len(raw) > 16384 {
			return fmt.Errorf("registration batch input too large")
		}
		seen := map[string]bool{}
		var hosts []string
		for _, line := range strings.Split(string(raw), "\n") {
			h := strings.TrimSpace(line)
			if h != "" && !seen[h] {
				seen[h] = true
				hosts = append(hosts, h)
			}
		}
		if len(hosts) > 40 || *budget <= 0 || *budget > 360 {
			return fmt.Errorf("invalid registration batch limits")
		}
		out := map[string]registrationRow{}
		if len(hosts) > 0 {
			psl, err := registrationPSLResolve(hosts)
			if err != nil {
				for _, h := range hosts {
					out[h] = registrationRow{"status": "inconclusive", "reason": "icann_psl_unavailable"}
				}
			} else {
				targets := make([]registrationTarget, 0, len(hosts))
				for _, h := range hosts {
					root := ""
					if rec, ok := psl[h]; ok && rec.Root != nil {
						root = *rec.Root
					}
					targets = append(targets, registrationTarget{Host: h, Root: root})
				}
				ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*budget*float64(time.Second)))
				out = reg.run(ctx, "batch", registrationRequest{
					Targets:         targets,
					Budget:          *budget,
					DomainTimeout:   45,
					RequireRegistry: *parkingScope,
				})
				cancel()
			}
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
	} else {
		if domain == "" || *inputPath != "" {
			return fmt.Errorf("a domain or --batch is required")
		}
		psl, err := registrationPSLResolve([]string{domain})
		var res registrationRow
		if err != nil {
			res = registrationRow{"status": "inconclusive", "reason": "icann_psl_unavailable"}
		} else {
			root := ""
			if rec, ok := psl[domain]; ok && rec.Root != nil {
				root = *rec.Root
			}
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			res = reg.run(ctx, "check", registrationRequest{
				Targets:         []registrationTarget{{Host: domain, Root: root}},
				Budget:          45,
				DomainTimeout:   45,
				RequireRegistry: *parkingScope,
			})[domain]
			cancel()
		}
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(b))
	}
	if *opMetrics {
		counts := map[string]int{}
		for _, k := range telemetryAllFields {
			counts[k] = reg.counts[k]
		}
		b, _ := json.Marshal(counts)
		fmt.Fprintln(os.Stderr, "OPERATION_COUNTS "+string(b))
	}
	return nil
}
