package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	autoPromoCap      = 50
	autoExcludeCap    = 20
	autoPromoLocal    = "local/ru.txt"
	autoPromoApproved = "data/v11-approved-effective-ru.txt"
	autoPromoUnreg    = "internal/ruunregistered/domains.go"
	autoPromoFullLoss = "internal/ruunregistered/full_losses.go"
	autoPromoRetire   = "data/retired-domains.json"
	autoPromoReceipt  = "data/auto-promotion-receipts"
	autoPromoMainRef  = "refs/heads/main"
	autoPromoParkKind = "parking_retirement"
	autoPromoRecKind  = "parking_recovery"
)

type routingAssertionsDoc struct {
	MustMatchRU    []string `json:"must_match_ru"`
	MustNotMatchRU []string `json:"must_not_match_ru"`
}

func loadRoutingAssertionsFile(path string) (routingAssertionsDoc, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return routingAssertionsDoc{}, err
	}
	var doc routingAssertionsDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return routingAssertionsDoc{}, fmt.Errorf("decode routing assertions %s: %w", path, err)
	}
	if len(doc.MustMatchRU) == 0 {
		return routingAssertionsDoc{}, fmt.Errorf("routing assertions %s has no must_match_ru entries", path)
	}
	return doc, nil
}

func loadExcludedNames(root string) (map[string]bool, error) {
	out := map[string]bool{}
	maint, err := loadMaintenanceExclusions(root)
	if err != nil {
		return nil, err
	}
	for _, name := range maint {
		out[name] = true
	}
	if _, err := os.Stat(filepath.Join(root, "data", "retired-domains.json")); err != nil {
		return nil, err
	}
	blockRaw, err := os.ReadFile(filepath.Join(root, "local", "block.txt"))
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(blockRaw), "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if line == "" {
			continue
		}
		line = strings.TrimPrefix(line, "full:")
		line = strings.TrimPrefix(line, "domain:")
		line = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(line), "."))
		if line != "" {
			out[line] = true
		}
	}
	// Also scan Go exclusion slices in internal/ruunregistered and internal/ruretired.
	reQuoted := regexp.MustCompile(`"([a-z0-9.-]+\.[a-z0-9-]+)"`)
	for _, rel := range []string{
		"internal/ruunregistered/domains.go",
		"internal/ruretired/parked.go",
		"internal/ruretired/icq.go",
	} {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			return nil, err
		}
		for _, m := range reQuoted.FindAllStringSubmatch(string(raw), -1) {
			out[strings.ToLower(m[1])] = true
		}
	}
	return out, nil
}

func autoPromoMatches(host string, r rules) bool {
	return covered(r, host, false)
}

func autoPromoForbidden(host string, cats map[string]rules, reviews map[string]reviewDecision, banned map[string]bool) bool {
	if banned[host] {
		return true
	}
	if rev, ok := reviews[host]; ok && (rev.status == "reject" || rev.status == "hold") {
		return true
	}
	for cat, r := range cats {
		if cat == "RU" {
			continue
		}
		if autoPromoMatches(host, r) {
			return true
		}
	}
	for b := range banned {
		if host == b || strings.HasSuffix(host, "."+b) {
			return true
		}
	}
	for h, rev := range reviews {
		if (rev.status == "reject" || rev.status == "hold") && (host == h || strings.HasSuffix(host, "."+h)) {
			return true
		}
	}
	return false
}

func autoPromoOverlaps(root string, cats map[string]rules, reviews map[string]reviewDecision, banned map[string]bool) bool {
	for cat, r := range cats {
		if cat == "RU" {
			continue
		}
		if autoPromoMatches(root, r) {
			return true
		}
		for h := range r.roots {
			if strings.HasSuffix(h, "."+root) {
				return true
			}
		}
		for h := range r.full {
			if strings.HasSuffix(h, "."+root) {
				return true
			}
		}
	}
	for h := range banned {
		if h == root || strings.HasSuffix(h, "."+root) || strings.HasSuffix(root, "."+h) {
			return true
		}
	}
	for h, rev := range reviews {
		if rev.status == "hold" || rev.status == "reject" {
			if h == root || strings.HasSuffix(h, "."+root) || strings.HasSuffix(root, "."+h) {
				return true
			}
		}
	}
	return false
}

func autoPromoProposals(full map[string]bool, cats map[string]rules, reviews map[string]reviewDecision, banned map[string]bool, rootFor func(string) string) []map[string]any {
	hosts := make([]string, 0, len(full))
	for h := range full {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	groups := map[string][]string{}
	for _, h := range hosts {
		root := rootFor(h)
		if root != "" && root != h {
			groups[root] = append(groups[root], h)
		}
	}
	roots := make([]string, 0, len(groups))
	for r := range groups {
		roots = append(roots, r)
	}
	sort.Strings(roots)
	out := []map[string]any{}
	for _, r := range roots {
		if len(groups[r]) >= 5 && !autoPromoOverlaps(r, cats, reviews, banned) {
			out = append(out, map[string]any{
				"rule":       "domain:" + r,
				"full_hosts": groups[r],
				"decision":   "manual_review_only",
			})
		}
	}
	return out
}

func autoPromoEvidencePlan(row map[string]any, week string, seeds, traffic map[string]bool, daily bool) map[string]any {
	key := "failure_receipts"
	if row["quarantine_status"] == "ready_for_promotion" {
		key = "success_receipts"
	}
	ipSet := map[string]bool{}
	for _, ip := range stateRowIPs(row, key) {
		ipSet[ip] = true
	}
	if key == "failure_receipts" {
		if reg := journalObject(row["registration"]); reg != nil {
			if dns := journalObject(reg["dns"]); dns != nil {
				for _, aRaw := range vpnAdmissionList(dns["answers"]) {
					if a := journalObject(aRaw); a != nil {
						if ip, ok := a["ip"].(string); ok && statePublicIP(ip) {
							ipSet[ip] = true
						}
					}
				}
			}
		}
	}
	ips := make([]string, 0, len(ipSet))
	for ip := range ipSet {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	seedList := make([]string, 0, len(seeds))
	for s := range seeds {
		seedList = append(seedList, s)
	}
	sort.Strings(seedList)
	trafficList := make([]string, 0, len(traffic))
	for t := range traffic {
		trafficList = append(trafficList, t)
	}
	sort.Strings(trafficList)
	res := journalAdmissionRequest("evidence-plan", map[string]any{
		"row":        row,
		"week":       week,
		"daily":      daily,
		"seeds":      toAnySlice(seedList),
		"traffic":    toAnySlice(trafficList),
		"public_ips": toAnySlice(ips),
	})
	m, _ := res.(map[string]any)
	return m
}

func autoPromotionPlan(
	state map[string]any,
	cats map[string]rules,
	reviews map[string]reviewDecision,
	banned map[string]bool,
	seeds, traffic map[string]bool,
	week string,
	rootFor func(string) string,
	golden []string,
	daily bool,
) (map[string]any, error) {
	if err := stateValidateFull(state); err != nil {
		return nil, err
	}
	if err := checkPublishedCategories(cats); err != nil {
		return nil, fmt.Errorf("promotion requires 18-category published baseline: %w", err)
	}
	if !daily {
		d, err := time.Parse("2006-01-02", week)
		if err != nil || d.Weekday() != time.Monday {
			return nil, fmt.Errorf("invalid promotion week")
		}
	}
	ru := cats["RU"]
	domains := journalObject(state["domains"])
	hosts := make([]string, 0, len(domains))
	for h := range domains {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	adds := []any{}
	removes := []any{}
	holds := []any{}

	for _, host := range hosts {
		row := journalObject(domains[host])
		if row == nil {
			continue
		}
		status := journalString(row["quarantine_status"])
		if status != "ready_for_promotion" && status != "ready_for_unregistered_exclusion" {
			continue
		}
		cycleField := "last_week_key"
		if daily {
			cycleField = "cycle_key"
		}
		rowCycle := journalString(row[cycleField])
		cycleOK := rowCycle == week
		if daily {
			cycleOK = autoPromoCarryoverCycleAllowed(rowCycle, week)
		}
		if !cycleOK {
			holds = append(holds, map[string]any{"host": host, "reason": "stale_cycle"})
			continue
		}
		if autoPromoForbidden(host, cats, reviews, banned) {
			holds = append(holds, map[string]any{"host": host, "reason": "policy_or_protected_conflict"})
			continue
		}
		ev := autoPromoEvidencePlan(row, rowCycle, seeds, traffic, daily)
		if hold := journalString(ev["hold"]); hold != "" {
			holds = append(holds, map[string]any{"host": host, "reason": hold})
			continue
		}
		if status == "ready_for_promotion" {
			if autoPromoMatches(host, ru) {
				holds = append(holds, map[string]any{"host": host, "reason": "already_covered_or_pending_reconciliation"})
				continue
			}
			adds = append(adds, map[string]any{
				"host":             host,
				"rule":             "full:" + host,
				"reasons":          ev["reasons"],
				"state_row_sha256": sha256CanonicalJSON(row),
				"cycles":           row["success_receipts"],
			})
		} else {
			kind := journalString(row["rule_type"])
			if rootFor(host) != host {
				holds = append(holds, map[string]any{"host": host, "reason": "missing_three_cycles_or_registry_proof"})
				continue
			}
			conflict := (kind == "full:" && !ru.full[host]) || (kind == "domain:" && !ru.roots[host])
			if !conflict {
				for x := range ru.full {
					if x != host && strings.HasSuffix(x, "."+host) {
						conflict = true
						break
					}
				}
			}
			if !conflict {
				for x := range ru.roots {
					if x != host && strings.HasSuffix(x, "."+host) {
						conflict = true
						break
					}
				}
			}
			if !conflict {
				for _, g := range golden {
					if host == g || (kind == "domain:" && strings.HasSuffix(g, "."+host)) {
						conflict = true
						break
					}
				}
			}
			if conflict {
				holds = append(holds, map[string]any{"host": host, "reason": "exclusion_not_exact_or_golden_conflict"})
				continue
			}
			coveredParent := false
			for x := range ru.roots {
				if strings.HasSuffix(host, "."+x) {
					coveredParent = true
					break
				}
			}
			if coveredParent {
				holds = append(holds, map[string]any{"host": host, "reason": "exclusion_has_covering_parent"})
				continue
			}
			removes = append(removes, map[string]any{
				"host":             host,
				"rule":             kind + host,
				"state_row_sha256": sha256CanonicalJSON(row),
				"cycles":           row["failure_receipts"],
				"registration":     row["registration"],
			})
		}
	}

	after := map[string]bool{}
	for h := range ru.full {
		after[h] = true
	}
	for _, aRaw := range adds {
		after[journalString(journalObject(aRaw)["host"])] = true
	}
	for _, rRaw := range removes {
		delete(after, journalString(journalObject(rRaw)["host"]))
	}
	keyName := "week_key"
	if daily {
		keyName = "cycle_key"
	}
	props := autoPromoProposals(after, cats, reviews, banned, rootFor)
	propsAny := make([]any, len(props))
	for i, p := range props {
		propsAny[i] = p
	}
	return map[string]any{
		"schema_version":   json.Number("1"),
		keyName:            week,
		"promotions":       adds,
		"exclusions":       removes,
		"holds":            holds,
		"suffix_proposals": propsAny,
		"blocked_by_cap":   len(adds) > autoPromoCap || len(removes) > autoExcludeCap,
	}, nil
}

func autoPromotionReconcileReceipts(base string, state map[string]any) (map[string]map[string]int, error) {
	rows, err := promotionReceiptList(base, autoPromoReceipt)
	if err != nil {
		return nil, err
	}
	pathRe := regexp.MustCompile(`^` + regexp.QuoteMeta(autoPromoReceipt) + `/[0-9a-f]{40}\.json$`)
	seen := map[string]bool{}
	records := make([]any, 0, len(rows))
	for _, row := range rows {
		if !pathRe.MatchString(row.Path) || seen[row.Path] {
			return nil, fmt.Errorf("unexpected promotion receipt path; manual reconciliation required")
		}
		if !stateOIDRe.MatchString(row.Commit) {
			return nil, fmt.Errorf("invalid promotion receipt inventory")
		}
		seen[row.Path] = true
		rcpt, err := stateParseRaw([]byte(row.Content))
		if err != nil {
			return nil, err
		}
		records = append(records, map[string]any{
			"path":    row.Path,
			"commit":  row.Commit,
			"receipt": rcpt,
		})
	}
	histRaw, err := journalReceiptHistory(map[string]any{
		"state":    state,
		"receipts": records,
	})
	if err != nil {
		return nil, err
	}
	if err := autoPromotionReconcileRegistry(base, journalObject(histRaw)); err != nil {
		return nil, err
	}
	usageOut := map[string]map[string]int{}
	histBytes, err := json.Marshal(histRaw)
	if err != nil {
		return nil, err
	}
	var histParsed struct {
		Usage map[string]map[string]int `json:"usage"`
	}
	if err := json.Unmarshal(histBytes, &histParsed); err != nil {
		return nil, err
	}
	if histParsed.Usage != nil {
		usageOut = histParsed.Usage
	}
	return usageOut, nil
}

func autoPromoReportText(receipt map[string]any) string {
	blocked := "False"
	if b, _ := receipt["blocked_by_cap"].(bool); b {
		blocked = "True"
	}
	promos := vpnAdmissionList(receipt["promotions"])
	excls := vpnAdmissionList(receipt["exclusions"])
	lines := []string{
		"# Auto-promotion review",
		"",
		"Safety cap exceeded: " + blocked,
		fmt.Sprintf("Exact additions: %d; exclusions: %d", len(promos), len(excls)),
		"",
		"| Proposed operation | Rule | Evidence |",
		"|---|---|---|",
	}
	for _, pRaw := range promos {
		p := journalObject(pRaw)
		var reasons []string
		for _, r := range vpnAdmissionList(p["reasons"]) {
			reasons = append(reasons, journalString(r))
		}
		lines = append(lines, fmt.Sprintf("| Add | %s | %s |", journalString(p["rule"]), strings.Join(reasons, ", ")))
	}
	for _, eRaw := range excls {
		e := journalObject(eRaw)
		ev := "Independent cycles + DNS and registry"
		if journalString(e["kind"]) == autoPromoParkKind {
			ev = "Parking receipts + DNS/RDAP scope"
		}
		lines = append(lines, fmt.Sprintf("| Exclude | %s | %s |", journalString(e["rule"]), ev))
	}
	lines = append(lines, "", "## Suffix proposals \u2014 never automatic")
	for _, sRaw := range vpnAdmissionList(receipt["suffix_proposals"]) {
		s := journalObject(sRaw)
		lines = append(lines, fmt.Sprintf("- %s: %d full hosts", journalString(s["rule"]), len(vpnAdmissionList(s["full_hosts"]))))
	}
	lines = append(lines, "", "## Held")
	for _, hRaw := range vpnAdmissionList(receipt["holds"]) {
		h := journalObject(hRaw)
		lines = append(lines, fmt.Sprintf("- %s: %s", journalString(h["host"]), journalString(h["reason"])))
	}
	if carried := journalObject(receipt["carried_over"]); carried != nil {
		cp := vpnAdmissionList(carried["promotions"])
		ce := vpnAdmissionList(carried["exclusions"])
		if len(cp) > 0 || len(ce) > 0 {
			lines = append(lines, "", "## Carried over to next cycle")
			for _, h := range cp {
				lines = append(lines, fmt.Sprintf("- Add deferred (daily cap): %s", journalString(h)))
			}
			for _, h := range ce {
				lines = append(lines, fmt.Sprintf("- Exclude deferred (daily cap): %s", journalString(h)))
			}
		}
	}
	if val := journalObject(receipt["parking_validation"]); val != nil {
		lines = append(lines, "", "## Parking validation mode",
			"- Mode: "+journalString(val["mode"]),
			fmt.Sprintf("- Current scheduled evidence: %v", val["scheduled_evidence_ready"]),
			fmt.Sprintf("- Production parking authorization: %v", val["production_authorization"]))
		if journalString(val["mode"]) == "validate" {
			lines = append(lines, "- All operations are dry-run during this validation cycle.")
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

func autoPromoParkingMode(promotion, parking string) (string, error) {
	if parking == "" {
		if promotion == "apply" {
			parking = "apply"
		} else {
			parking = "shadow"
		}
	}
	if parking != "shadow" && parking != "validate" && parking != "apply" {
		return "", fmt.Errorf("invalid AUTOPARKING_MODE %q; use shadow, validate or apply", parking)
	}
	return parking, nil
}

func autoPromoEffectiveMode(val, event, ref string, evidenceReady bool, parking string) (string, error) {
	parking, err := autoPromoParkingMode(val, parking)
	if err != nil {
		return "", err
	}
	if parking == "validate" {
		return "dry-run", nil
	}
	if val == "apply" && ref == autoPromoMainRef && (event == "schedule" || event == "workflow_dispatch") && evidenceReady {
		return "apply", nil
	}
	return "dry-run", nil
}

func autoPromoMutationPaths(receipt map[string]any) []string {
	paths := map[string]bool{
		autoPromoLocal:    true,
		autoPromoApproved: true,
	}
	for _, eRaw := range vpnAdmissionList(receipt["exclusions"]) {
		e := journalObject(eRaw)
		if journalString(e["kind"]) == autoPromoParkKind {
			paths[autoPromoRetire] = true
		} else {
			paths[autoPromoUnreg] = true
			paths[autoPromoFullLoss] = true
		}
	}
	for _, pRaw := range vpnAdmissionList(receipt["promotions"]) {
		if journalString(journalObject(pRaw)["kind"]) == autoPromoRecKind {
			paths[autoPromoRetire] = true
		}
	}
	out := make([]string, 0, len(paths))
	for p := range paths {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func autoPromoApplyFiles(root string, receipt map[string]any) error {
	paths := autoPromoMutationPaths(receipt)
	files := map[string]any{}
	var registry any
	for _, p := range paths {
		raw, err := os.ReadFile(filepath.Join(root, p))
		if err != nil {
			return err
		}
		files[p] = string(raw)
		if p == autoPromoRetire {
			reg, err := stateParseRaw(raw)
			if err != nil {
				return err
			}
			registry = reg
		}
	}
	updatedRaw, err := journalReceiptMutation(map[string]any{
		"receipt":  receipt,
		"files":    files,
		"registry": registry,
	})
	if err != nil {
		return err
	}
	updated, ok := updatedRaw.(map[string]string)
	if !ok {
		// Handle map[string]any fallback.
		if m, ok2 := updatedRaw.(map[string]any); ok2 {
			updated = make(map[string]string, len(m))
			for k, v := range m {
				updated[k] = journalString(v)
			}
		} else {
			return fmt.Errorf("invalid native mutation file inventory")
		}
	}
	for _, p := range paths {
		content, ok := updated[p]
		if !ok {
			return fmt.Errorf("missing mutated file %s", p)
		}
		if err := os.WriteFile(filepath.Join(root, p), []byte(content), 0644); err != nil {
			return err
		}
	}
	return nil
}

func autoPromoTrustedEnv() bool {
	ev := os.Getenv("GITHUB_EVENT_NAME")
	return os.Getenv("GITHUB_REF") == autoPromoMainRef && (ev == "schedule" || ev == "workflow_dispatch")
}

func autoPromoValidateSavedState(state map[string]any, tip *string, cycle string) error {
	if tip == nil || !stateOIDRe.MatchString(*tip) {
		return fmt.Errorf("manual promotion requires an existing state branch")
	}
	if state["schema_version"] != json.Number("2") {
		return fmt.Errorf("manual promotion requires state schema_version 2")
	}
	if err := stateValidateFull(state); err != nil {
		return err
	}
	lock := journalObject(state["daily_plan"])
	if journalString(lock["cycle_key"]) != cycle {
		return fmt.Errorf("saved state is not from the current UTC cycle")
	}
	return nil
}

func autoPromoManualWeekAllowed(week string, now time.Time, manualFull, effectiveApply bool) bool {
	today := now.UTC().Format("2006-01-02")
	if week == today {
		return true
	}
	return manualFull && effectiveApply && week == now.UTC().AddDate(0, 0, -1).Format("2006-01-02")
}

func autoPromotionReadState(git journalGit) (stateTransactionSnapshot, error) {
	obs, err := journalRemoteRead(git, journalStateRef)
	if err != nil {
		return stateTransactionSnapshot{}, err
	}
	if obs == nil {
		return stateTransactionSnapshot{}, nil
	}
	tip, ok := obs.(string)
	if !ok {
		return stateTransactionSnapshot{}, fmt.Errorf("invalid State tip")
	}
	return stateTransactionReadTip(git, tip, &tip, "")
}

func autoPromoParkingValidation(mode string, effectiveApply, scheduledEvidenceReady bool) map[string]any {
	return map[string]any{
		"mode":                     mode,
		"scheduled_evidence_ready": scheduledEvidenceReady,
		"production_authorization": mode == "apply" && effectiveApply,
	}
}

func autoPromotionCLICommand(args []string) error {
	var pos []string
	dryRun := false
	applyFlag := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--dry-run":
			dryRun = true
		case "--apply":
			applyFlag = true
		case "--dat-decoder":
			if i+1 >= len(args) {
				return fmt.Errorf("--dat-decoder requires a path")
			}
			i++ // ignored: we decode in-process!
		default:
			pos = append(pos, args[i])
		}
	}
	if len(pos) != 3 || (dryRun && applyFlag) {
		return fmt.Errorf("usage: auto-promotion <rolling.dat> <floor.dat> <output-dir> [--dat-decoder <bin>] [--dry-run|--apply]")
	}
	rollingPath, err := filepath.Abs(pos[0])
	if err != nil {
		return err
	}
	floorPath, err := filepath.Abs(pos[1])
	if err != nil {
		return err
	}
	outputDir, err := filepath.Abs(pos[2])
	if err != nil {
		return err
	}

	mode, err := autoPromoEffectiveMode(
		os.Getenv("AUTOPROMOTION_MODE"),
		os.Getenv("GITHUB_EVENT_NAME"),
		os.Getenv("GITHUB_REF"),
		os.Getenv("PROMOTION_EVIDENCE_READY") == "true",
		os.Getenv("AUTOPARKING_MODE"),
	)
	if err != nil {
		return err
	}
	if applyFlag && mode != "apply" {
		return fmt.Errorf("explicit apply denied by repository variable, event, ref or evidence gate")
	}
	effectiveApply := !dryRun && mode == "apply"
	if dryRun {
		fmt.Println("AUTO_PROMOTION mode=dry-run")
	} else {
		fmt.Println("AUTO_PROMOTION mode=" + mode)
	}
	if effectiveApply && !autoPromoTrustedEnv() {
		return fmt.Errorf("PR and other refs are dry-run only")
	}

	snap, err := autoPromotionReadState(journalGitCommand)
	if err != nil {
		return err
	}
	state := stateEmpty()
	if len(snap.Data) > 0 {
		state, err = stateReadLogical(snap.Data)
		if err != nil {
			return err
		}
	}
	tip := snap.Tip

	now := time.Now().UTC()
	nowStr := now.Format("2006-01-02")
	week := os.Getenv("WEEKLY_CYCLE_DATE")
	if week == "" {
		week = nowStr
	}
	manualFull := os.Getenv("FULL_WEEKLY_RUN") == "true"
	if os.Getenv("GITHUB_EVENT_NAME") == "workflow_dispatch" && (!manualFull || effectiveApply) {
		if !autoPromoManualWeekAllowed(week, now, manualFull, effectiveApply) {
			return fmt.Errorf("manual promotion cannot override the current UTC cycle")
		}
		if err := autoPromoValidateSavedState(state, tip, week); err != nil {
			return err
		}
	}
	orch, err := newDefaultJournalOrchestrator()
	if err != nil {
		return err
	}
	if effectiveApply {
		if err := orch.requireIdle(); err != nil {
			return err
		}
	}
	baseRaw, err := journalRemoteRead(journalGitCommand, autoPromoMainRef)
	if err != nil || baseRaw == nil {
		return fmt.Errorf("failed to resolve origin main")
	}
	base, _ := baseRaw.(string)
	if autoPromoTrustedEnv() && base != os.Getenv("GITHUB_SHA") {
		return fmt.Errorf("main changed since workflow start")
	}
	usage, err := autoPromotionReconcileReceipts(base, state)
	if err != nil {
		return err
	}

	seeds, err := loadCorporateSeedSet("data/corporate_discovery_seeds.tsv")
	if err != nil {
		return err
	}
	traffic, err := loadTrafficCandidateSet(".")
	if err != nil {
		return err
	}
	cats, err := decode(rollingPath)
	if err != nil {
		return err
	}
	reviews, err := loadReviewDecisions("data/v11-external-domain-review.tsv")
	if err != nil {
		return err
	}
	banned, err := loadExcludedNames(".")
	if err != nil {
		return err
	}
	assertions, err := loadRoutingAssertionsFile("tests/routing_assertions.yaml")
	if err != nil {
		return err
	}
	pslHosts := map[string]bool{}
	for h := range journalObject(state["domains"]) {
		pslHosts[h] = true
	}
	for h := range cats["RU"].full {
		pslHosts[h] = true
	}
	pslList := make([]string, 0, len(pslHosts))
	for h := range pslHosts {
		pslList = append(pslList, h)
	}
	psl, err := registrationPSLResolveAll(pslList)
	if err != nil {
		return err
	}
	receipt, err := autoPromotionPlan(state, cats, reviews, banned, seeds, traffic, week, func(h string) string {
		if psl[h].Root != nil {
			return *psl[h].Root
		}
		return ""
	}, assertions.MustMatchRU, true)
	if err != nil {
		return err
	}

	parkingMode, err := autoPromoParkingMode(os.Getenv("AUTOPROMOTION_MODE"), os.Getenv("AUTOPARKING_MODE"))
	if err != nil {
		return err
	}
	scheduledEvidenceReady := os.Getenv("GITHUB_EVENT_NAME") == "schedule" &&
		os.Getenv("GITHUB_REF") == autoPromoMainRef && os.Getenv("PROMOTION_EVIDENCE_READY") == "true"
	parkingReady := parkingMode == "validate" && scheduledEvidenceReady
	parkingApply := parkingMode == "apply" && effectiveApply
	receipt["parking_validation"] = autoPromoParkingValidation(parkingMode, effectiveApply, scheduledEvidenceReady)
	// Reconciliation above permits an absent registry only when there is no
	// historical retirement. Older replay bases predate the registry.
	registry := map[string]any{"schema_version": json.Number("1"), "domains": map[string]any{}}
	registryTree, err := orch.gitOut("ls-tree", base, "--", autoPromoRetire)
	if err != nil {
		return err
	}
	if registryTree != "" {
		registryRaw, err := orch.regularBlob(base, autoPromoRetire)
		if err != nil {
			return err
		}
		registry, err = stateParseRaw(registryRaw)
		if err != nil {
			return err
		}
	}
	if err := journalMutationRegistry(registry); err != nil {
		return err
	}
	fingerprints, err := readParkingRegistry(journalParkingReg)
	if err != nil {
		return err
	}
	parkingFiles := map[string]any{}
	for _, path := range []string{journalLocal, journalApproved} {
		raw, err := orch.regularBlob(base, path)
		if err != nil {
			return err
		}
		parkingFiles[path] = string(raw)
	}
	rootFor := func(h string) string {
		if psl[h].Root != nil {
			return *psl[h].Root
		}
		return ""
	}
	retireShadow, recoverShadow := autoPromoParkingShadow(state, cats, reviews, banned, seeds, traffic,
		week, base, rootFor, assertions.MustMatchRU, registry, fingerprints, parkingFiles)
	receipt["parking_retirement_shadow"] = retireShadow
	receipt["parking_recovery_shadow"] = recoverShadow
	if (parkingReady && !effectiveApply) || parkingApply {
		if err := parkingValidateShadow(receipt, state, registry, cats, fingerprints, week, base, seeds, traffic); err != nil {
			return err
		}
	}
	if effectiveApply && !parkingApply {
		for _, key := range []string{"promotions", "exclusions"} {
			for _, raw := range vpnAdmissionList(receipt[key]) {
				kind := journalString(journalObject(raw)["kind"])
				if kind == autoPromoParkKind || kind == autoPromoRecKind {
					return fmt.Errorf("production parking authorization is disabled")
				}
			}
		}
	}

	consumed := usage[week]
	if consumed == nil {
		consumed = map[string]int{"promotions": 0, "exclusions": 0}
	}
	receipt["previous_cycle_usage"] = consumed
	autoPromoApplyDailyCap(receipt, consumed)
	promos := vpnAdmissionList(receipt["promotions"])
	excls := vpnAdmissionList(receipt["exclusions"])

	rollingBytes, err := os.ReadFile(rollingPath)
	if err != nil {
		return err
	}
	rollingSum := sha256.Sum256(rollingBytes)
	receipt["base_main"] = base
	if tip != nil {
		receipt["state_tip"] = *tip
	} else {
		receipt["state_tip"] = nil
	}
	receipt["state_sha256"] = sha256CanonicalJSON(state)
	receipt["rolling_sha256"] = hex.EncodeToString(rollingSum[:])
	receipt["dry_run"] = !effectiveApply

	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return err
	}
	reportPath := filepath.Join(outputDir, "auto-promotion.json")
	summaryPath := filepath.Join(outputDir, "auto-promotion.md")
	saveReport := func() error {
		doc := map[string]any{}
		for k, v := range receipt {
			doc[k] = v
		}
		doc["shadow_candidates"] = autoPromoShadowCandidates(state, week, vpnAdmissionList(receipt["promotions"]), banned)
		doc["operation_counts"] = newCorpOpCounters().Snapshot()
		if v := os.Getenv("GITHUB_RUN_ID"); v != "" {
			doc["source_run"] = v
		} else {
			doc["source_run"] = nil
		}
		if v := os.Getenv("GITHUB_SHA"); v != "" {
			doc["source_sha"] = v
		} else {
			doc["source_sha"] = nil
		}
		if v := os.Getenv("GITHUB_RUN_ATTEMPT"); v != "" {
			doc["source_attempt"] = v
		} else {
			doc["source_attempt"] = nil
		}
		raw, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(reportPath, append(raw, '\n'), 0644); err != nil {
			return err
		}
		return os.WriteFile(summaryPath, []byte(autoPromoReportText(receipt)), 0644)
	}
	if err := saveReport(); err != nil {
		return err
	}
	if b, _ := receipt["blocked_by_cap"].(bool); b {
		if effectiveApply {
			if _, err := publishPromotionCap(summaryPath, base); err != nil {
				return err
			}
		}
		return nil
	}
	if len(promos) == 0 && len(excls) == 0 {
		fmt.Println("AUTO_PROMOTION no eligible changes; no refs written")
		return nil
	}
	if tip == nil || *tip == "" {
		return fmt.Errorf("nonempty plan without state tip")
	}

	// Non-empty plan: validate in isolated worktree.
	tmpDir, err := os.MkdirTemp("", "geosite-promotion-worktree-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	work := filepath.Join(tmpDir, "checkout")
	if _, err := journalGitCommand(nil, nil, 1024*1024, "worktree", "add", "--detach", work, base); err != nil {
		return err
	}
	defer func() {
		_, _ = journalGitCommand(nil, nil, 1024*1024, "worktree", "remove", "--force", work)
	}()

	if err := autoPromoApplyFiles(work, receipt); err != nil {
		return err
	}
	rcptRel := filepath.ToSlash(filepath.Join(autoPromoReceipt, *tip+".json"))
	rcptWorkPath := filepath.Join(work, rcptRel)
	if _, err := os.Stat(rcptWorkPath); err == nil {
		return fmt.Errorf("promotion receipt already exists; reconcile main and state before retry")
	}
	if err := os.MkdirAll(filepath.Dir(rcptWorkPath), 0755); err != nil {
		return err
	}
	rcptCanon, err := stateCodecCanonical(receipt)
	if err != nil {
		return err
	}
	if err := os.WriteFile(rcptWorkPath, rcptCanon, 0644); err != nil {
		return err
	}

	valDAT, err := autoPromoValidateWorktree(work, rollingPath, floorPath, rcptWorkPath, os.Environ(), promotionRun)
	if err != nil {
		return err
	}
	receipt["validated_dat_sha256"] = valDAT

	// Stage release bundle directly in-process.
	valBundle, err := releaseStageSeal(work, outputDir, valDAT)
	if err != nil {
		return fmt.Errorf("delivery stage failed: %w", err)
	}
	receipt["validated_bundle_sha256"] = valBundle
	receipt["validation"] = "full_build_and_semantic_gate_passed"

	rcptCanon, err = stateCodecCanonical(receipt)
	if err != nil {
		return err
	}
	if err := os.WriteFile(rcptWorkPath, rcptCanon, 0644); err != nil {
		return err
	}
	if err := saveReport(); err != nil {
		return err
	}
	if !effectiveApply {
		fmt.Println("AUTO_PROMOTION dry-run validated; no refs written")
		return nil
	}

	curMain, _ := journalRemoteRead(journalGitCommand, autoPromoMainRef)
	curState, _ := journalRemoteRead(journalGitCommand, statePersistRef)
	if !autoPromoTrustedEnv() || curMain != base || curState != *tip {
		return fmt.Errorf("refs changed before validated commit")
	}
	expectedPaths := append(autoPromoMutationPaths(receipt), rcptRel)
	sort.Strings(expectedPaths)
	commit, err := promotionTargetCommit(journalGitCommand, base, *tip, work, expectedPaths)
	if err != nil {
		return err
	}
	receipt["applied_commit"] = commit
	if err := saveReport(); err != nil {
		return err
	}

	// Compute target state commit.
	stamps := map[string]any{}
	nowTS := time.Now().UTC().Format(time.RFC3339)
	for _, list := range [][]any{promos, excls} {
		for _, item := range list {
			stamps[journalString(journalObject(item)["host"])] = nowTS
		}
	}
	nextStateRaw, err := journalReceiptTransition(map[string]any{
		"state":   state,
		"receipt": receipt,
		"commit":  commit,
		"stamps":  stamps,
	})
	if err != nil {
		return err
	}
	nextStateBytes, err := stateCodecCanonical(nextStateRaw)
	if err != nil {
		return err
	}
	nextState, err := stateParseRaw(nextStateBytes)
	if err != nil {
		return err
	}
	if err := stateValidateFull(nextState); err != nil {
		return err
	}
	serializedState, err := stateSerializeConfigured(nextState)
	if err != nil {
		return err
	}
	stateSum := sha256.Sum256(serializedState)
	stateCommitOut, err := journalStateWrite(journalGitCommand, *tip, hex.EncodeToString(stateSum[:]), serializedState)
	if err != nil {
		return err
	}

	baseline, err := orch.captureBaseline(journalString(receipt["rolling_sha256"]), "")
	if err != nil {
		return err
	}
	floorBytes, err := os.ReadFile(floorPath)
	if err != nil {
		return err
	}
	floorSum := sha256.Sum256(floorBytes)
	rcptFinalBytes, err := os.ReadFile(rcptWorkPath)
	if err != nil {
		return err
	}
	rcptFinalSum := sha256.Sum256(rcptFinalBytes)
	descriptor := map[string]any{
		"schema_version":   json.Number("2"),
		"phase":            "PREPARED",
		"base_main":        base,
		"base_state":       *tip,
		"release_baseline": baseline,
		"target_main":      commit,
		"target_state":     stateCommitOut,
		"bundle_sha256":    valBundle,
		"dat_sha256":       valDAT,
		"rolling_sha256":   receipt["rolling_sha256"],
		"floor_sha256":     hex.EncodeToString(floorSum[:]),
		"receipt_sha256":   hex.EncodeToString(rcptFinalSum[:]),
		"cycle":            week,
		"run_id":           os.Getenv("GITHUB_RUN_ID"),
		"run_attempt":      os.Getenv("GITHUB_RUN_ATTEMPT"),
		"event":            os.Getenv("GITHUB_EVENT_NAME"),
	}
	bundleDir := filepath.Join(outputDir, "validated-bundle")
	tx, journalCommit, err := orch.persistPrepared(descriptor, bundleDir, true)
	if err != nil {
		return err
	}
	receipt["transaction_id"] = tx
	receipt["journal_commit"] = journalCommit
	receipt["publication"] = "pending"
	if err := saveReport(); err != nil {
		return err
	}
	appliedMain, appliedState, err := orch.applyActive(tx)
	if err != nil {
		return err
	}
	receipt["applied_commit"] = appliedMain
	receipt["applied_state_commit"] = appliedState
	if err := saveReport(); err != nil {
		return err
	}

	// Publish validated release bundle directly in-process.
	pubEnvMap := map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			pubEnvMap[k] = v
		}
	}
	pubEnvMap["GITHUB_SHA"] = commit
	pubEnvMap["CANDIDATE_SHA"] = valDAT
	pubEnvMap["BUNDLE_SHA"] = valBundle
	pubEnvMap["ROLLING_SHA"] = journalString(receipt["rolling_sha256"])
	pubEnvMap["GEOSITE_ROLLING_ONLY"] = "true"
	pubEnvMap["GEOSITE_PROMOTION_TRANSACTION"] = tx
	if err := deliveryPublish(bundleDir, work, pubEnvMap); err != nil {
		return fmt.Errorf("delivery publish failed: %w", err)
	}

	doneCommit, err := orch.completeActive(tx, bundleDir)
	if err != nil {
		return err
	}
	receipt["completion_commit"] = doneCommit
	receipt["publication"] = "verified"
	if err := saveReport(); err != nil {
		return err
	}
	fmt.Println("AUTO_PROMOTION applied and delivered " + commit)
	return nil
}

func autoPromoValidateWorktree(work, rollingPath, floorPath, rcptWorkPath string, env []string, run promotionRunner) (string, error) {
	if err := run(context.Background(), work, promotionBuildEnv(work, env), 300*time.Second, os.Stderr, "go", "build", "-o", ".promotion-delta", "./tools/geosite-delta"); err != nil {
		return "", err
	}
	return promotionValidate(work, rollingPath, floorPath, rcptWorkPath, false, env, run)
}
