package release

import (
	"fmt"
	"io"
	"maps"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/ruretired"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/ruunregistered"
)

const excludedHabrApex = "habr.com"

func verifyRoutingDecisions(ru rules, reviews map[string]reviewDecision) error {
	// User-selected no-DIRECT subtree. Independent of external inventory and
	// review file: removing a TSV line cannot weaken this routing policy.
	for _, domain := range []string{"4pda.to", "www.4pda.to"} {
		if reviews[domain].status != "reject" {
			return fmt.Errorf("mandatory no-DIRECT policy missing reject decision for %s", domain)
		}
	}
	if conflict := rejectedSubtreeConflict(ru, "4pda.to"); conflict != "" {
		return fmt.Errorf("4pda.to no-DIRECT subtree policy violated: %s", conflict)
	}
	if conflict := rejectedSubtreeConflict(ru, excludedHabrApex); conflict != "" {
		return fmt.Errorf("%s no-DIRECT subtree policy violated: %s", excludedHabrApex, conflict)
	}
	if err := verifyRetiredServices(ru); err != nil {
		return err
	}
	for domain, review := range reviews {
		isRU := covered(ru, domain, false)
		// A generic reject is exact to this domain, NOT a blanket ban for all
		// descendants: shared Akamai/Cloudflare CDNs can host RU-specific services.
		if review.status == "reject" && isRU {
			return fmt.Errorf("rejected external domain %s is unexpectedly covered by RU", domain)
		}
		if review.status == "hold" && isRU {
			return &upstreamDrift{fmt.Sprintf("external domain %s is on HOLD pending routing approval but has RU coverage", domain)}
		}
		if review.status == "confirmed" && !isRU {
			return &upstreamDrift{fmt.Sprintf("confirmed candidate %s is missing from RU", domain)}
		}
	}
	if covered(ru, "stream.kick.com", false) {
		return fmt.Errorf("stream.kick.com is excluded from RU, including coverage by any parent rule")
	}
	return nil
}

// Compare the exact typed rule sets outside RU. This catches missing/added
// categories and type changes even when a suffix masks an exact rule.
func changedProtectedCategories(old, now map[string]rules) []string {
	changed := map[string]bool{}
	for c, a := range old {
		if c == "RU" {
			continue
		}
		b, present := now[c]
		if !present || !maps.Equal(a.roots, b.roots) || !maps.Equal(a.full, b.full) || !maps.Equal(a.opaque, b.opaque) {
			changed[c] = true
		}
	}
	for c := range now {
		if _, present := old[c]; c != "RU" && !present {
			changed[c] = true
		}
	}
	out := make([]string, 0, len(changed))
	for c := range changed {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

func writeSemanticDelta(path string, old, now map[string]rules) (addedRU, lostRU, changed []string, err error) {
	return writeSemanticDeltaTo(path, old, now, os.Stdout)
}

func writeSemanticDeltaTo(path string, old, now map[string]rules, out io.Writer) (addedRU, lostRU, changed []string, err error) {
	if out == nil {
		out = io.Discard
	}
	var b, details strings.Builder
	fmt.Fprint(&b, "# Semantic comparison: release DAT vs candidate\n\n")
	fmt.Fprint(&b, "Rules are compared by effective suffix/full-domain coverage. The gate also protects exact typed rule sets outside RU.\n\n")
	fmt.Fprint(&b, "| Category | Release rules | Candidate rules | Newly covered rules | No longer covered rules |\n|---|---:|---:|---:|---:|\n")
	cats := map[string]bool{}
	for c := range old {
		cats[c] = true
	}
	for c := range now {
		cats[c] = true
	}
	keys := make([]string, 0, len(cats))
	for c := range cats {
		keys = append(keys, c)
	}
	sort.Strings(keys)
	for _, c := range keys {
		a, z := old[c], now[c]
		add, lost := differences(z, a), differences(a, z)
		before, after := len(a.roots)+len(a.full)+len(a.opaque), len(z.roots)+len(z.full)+len(z.opaque)
		fmt.Fprintf(out, "DELTA %s: release=%d candidate=%d newly_covered=%d lost=%d\n", c, before, after, len(add), len(lost))
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d |\n", c, before, after, len(add), len(lost))
		if c == "RU" {
			addedRU, lostRU = add, lost
		}
		fmt.Fprintf(&details, "\n## %s — added effective rules (%d)\n\n", c, len(add))
		for _, v := range add {
			fmt.Fprintf(&details, "- `%s`\n", v)
		}
		fmt.Fprintf(&details, "\n## %s — no longer covered (%d)\n\n", c, len(lost))
		for _, v := range lost {
			fmt.Fprintf(&details, "- `%s`\n", v)
		}
	}
	changed = changedProtectedCategories(old, now)
	if len(changed) > 0 {
		fmt.Fprintf(&b, "\nProtected category changes (including rule type and presence): **%s**.\n", strings.Join(changed, ", "))
	}
	err = os.WriteFile(path, []byte(b.String()+details.String()), 0644)
	return
}

type upstreamDrift struct { reason string }
func (e *upstreamDrift) Error() string { return e.reason }

const approvedCrashlyticsBlock = "crashlyticsreports-pa.googleapis.com"

// Explicit, directional typed approvals. A historical floor may still contain
// an approved removal or lack an approved addition after rolling has changed.
// Each actual delta must be authorized independently; unrelated rules and
// opaque entries must remain identical. Re-adding removed rules (or deleting
// an approved addition) needs a new review, not an inverse implicit approval.
var approvedBlockChanges = map[string]bool{
	"full:" + approvedCrashlyticsBlock: true, // approved addition
	"domain:ipify.org":                 true, // user-approved IP checker addition, 2026-12-28
	// User-reviewed removals in afb2f2583570a57743f293b5d4ef9a2b080c5b8e.
	"domain:appmetrica.yandex.net": false,
	"domain:external-api.mediabilling.yandex.ru": false,
	"domain:external-api.pixel.plus.yandex.net": false,
	"domain:firebaseinstallations.googleapis.com": false,
	"domain:ipv4-internet.yandex.net": false,
	"domain:ipv6-internet.yandex.net": false,
	"domain:mc.yandex.com": false,
	"domain:mc.yandex.ru": false,
	"domain:mobile.yandex.net": false,
	"domain:proxy.mob.maps.yandex.net": false,
	"domain:tracking.ott.yandex.net": false,
	"domain:api.lbs.yandex.net": false,
}

func approvedBlockTransition(old, now rules) bool {
	if !maps.Equal(old.opaque, now.opaque) {
		return false
	}
	// Preserve the original Crashlytics constraint even when other approved
	// changes are present: the addition must be exact and not redundant.
	if !old.full[approvedCrashlyticsBlock] && now.full[approvedCrashlyticsBlock] &&
		covered(old, approvedCrashlyticsBlock, true) {
		return false
	}
	allowed := func(before, after map[string]bool, prefix string) bool {
		for name := range before {
			if _, exists := after[name]; !exists {
				add, approved := approvedBlockChanges[prefix+name]
				if !approved || add {
					return false
				}
			}
		}
		for name := range after {
			if _, exists := before[name]; !exists {
				add, approved := approvedBlockChanges[prefix+name]
				if !approved || !add {
					return false
				}
			}
		}
		return true
	}
	return allowed(old.roots, now.roots, "domain:") && allowed(old.full, now.full, "full:")
}

// Reviewed exclusions must also hold after rolling publication.
func verifyRetiredServices(ru rules) error {
	for _, apex := range ruretired.ExcludedNames() {
		if conflict := rejectedSubtreeConflict(ru, apex); conflict != "" {
			return fmt.Errorf("retired or parked RU exclusion %s violated: %s", apex, conflict)
		}
	}
	d := currentDeps()
	if d.DynamicConflict != nil { return d.DynamicConflict(formatRules(ru)) }
	return nil
}

// Incident #129 / PR #133: owner-approved removal of exactly eight RU
// RootDomain rules on 2026-12-12, against both rolling and the unchanged
// independent v11.5 floor. This is a directional loss approval, not a
// subtree blacklist, an approval of Full losses, or a change to STEAM.
func approvedSteamRUSuffixLoss(rule string) bool {
	switch rule {
	case "domain:steamcdn-a.akamaihd.net",
		"domain:steamcontent.com",
		"domain:steamgames.com",
		"domain:steampowered.com",
		"domain:steamserver.net",
		"domain:steamstatic.com",
		"domain:steamusercontent.com",
		"domain:valve.net":
		return true
	default:
		return false
	}
}

func verifyCategoryTransition(old, now map[string]rules, addedRU, lostRU, changed []string) error {
	if _, ok := old["RU"]; !ok {
		return fmt.Errorf("comparison base is missing RU")
	}
	if _, ok := now["RU"]; !ok {
		return fmt.Errorf("candidate is missing RU")
	}
	if _, ok := old["BLOCK"]; !ok {
		return fmt.Errorf("comparison base is missing BLOCK")
	}
	if _, ok := now["BLOCK"]; !ok {
		return fmt.Errorf("candidate is missing BLOCK")
	}
	if len(changed) > 0 &&
		!(len(changed) == 1 && changed[0] == "BLOCK" && approvedBlockTransition(old["BLOCK"], now["BLOCK"])) {
		return &upstreamDrift{fmt.Sprintf("unreviewed protected category changes: %s", strings.Join(changed, ", "))}
	}
	// Approve only reviewed, typed losses; keep all other transition checks.
	if err := verifyRetiredServices(now["RU"]); err != nil {
		return err
	}
	// Reject restored coverage even after rolling incorporates the losses.
	for _, apex := range ruunregistered.Names() {
		if conflict := rejectedSubtreeConflict(now["RU"], apex); conflict != "" {
			return fmt.Errorf("unregistered RU exclusion %s violated: %s", apex, conflict)
		}
	}
	for _, rule := range lostRU {
		d := currentDeps()
		dynamicAllowed := d.DynamicLossAllowed != nil && d.DynamicLossAllowed(rule)
		allowed := rule == "domain:"+excludedHabrApex || approvedSteamRUSuffixLoss(rule) || approvedIPGeoDetectPruneLoss(rule) || ruretired.SuffixLossAllowed(rule) || dynamicAllowed ||
			(strings.HasPrefix(rule, "domain:") && ruunregistered.Contains(strings.TrimPrefix(rule, "domain:"))) ||
			(strings.HasPrefix(rule, "full:") && ruunregistered.FullLossAllowed(strings.TrimPrefix(rule, "full:")))
		if !allowed || (rule == "domain:"+excludedHabrApex && rejectedSubtreeConflict(now["RU"], excludedHabrApex) != "") {
			return &upstreamDrift{fmt.Sprintf("release RU rule no longer covered: %s; review before merge", rule)}
		}
	}
	if raw := os.Getenv("GEOSITE_EXPECTED_RU_ADDITIONS"); raw != "" {
		expected, err := strconv.Atoi(raw)
		if err != nil || expected < 0 || expected != len(addedRU) {
			return fmt.Errorf("release promotion expected %q RU additions; got %d", raw, len(addedRU))
		}
	}
	return nil
}

func checkRelease(paths []string) error {
	return checkReleaseMode(paths, true)
}

func checkReleaseMode(paths []string, strictCandidate bool) error {
	rolling, err := decode(paths[0])
	if err != nil {
		return fmt.Errorf("rolling DAT: %w", err)
	}
	locked, err := decode(paths[1])
	if err != nil {
		return fmt.Errorf("locked DAT: %w", err)
	}
	readCandidate := decode
	if strictCandidate { readCandidate = decodeCandidate }
	now, err := readCandidate(paths[2])
	if err != nil {
		return fmt.Errorf("candidate DAT: %w", err)
	}
	added, lost, changed, err := writeSemanticDelta(paths[3], rolling, now)
	if err != nil {
		return err
	}
	if err = verifyCategoryTransition(rolling, now, added, lost, changed); err != nil {
		return err
	}
	if err = verifyCategoryTransition(locked, now, added, differences(locked["RU"], now["RU"]),
		changedProtectedCategories(locked, now)); err != nil {
		return fmt.Errorf("locked release floor: %w", err)
	}
	if !now["BLOCK"].full[approvedCrashlyticsBlock] || covered(now["BLOCK"], approvedCrashlyticsBlock, true) {
		return fmt.Errorf("candidate BLOCK must contain exact full:%s without a covering suffix", approvedCrashlyticsBlock)
	}
	reviews, err := loadReviewDecisions(paths[5])
	if err != nil {
		return err
	}
	if err = verifyRoutingDecisions(now["RU"], reviews); err != nil {
		return err
	}
	// A self-consistent rolling DAT and checksum are not a trust anchor.
	// A rolling-only rule must also be approved against the locked floor.
	if err = verifyReviewedAdditions(paths[4], differences(now["RU"], locked["RU"]), now["RU"]); err != nil {
		if len(added) == 0 {
			return fmt.Errorf("candidate matches rolling coverage but is inconsistent with locked release policy: %v", err)
		}
		// Only a delta absent from rolling may become the weekly review queue.
		d := currentDeps()
		pendingRules, isPending := []string(nil), false
		if d.PendingReviewRules != nil { pendingRules, isPending = d.PendingReviewRules(err) }
		if isPending {
			rollingAdds := make(map[string]bool, len(added))
			for _, rule := range added {
				rollingAdds[rule] = true
			}
			for _, rule := range pendingRules {
				if !rollingAdds[rule] {
					return fmt.Errorf("rolling baseline contains unapproved RU rule %s", rule)
				}
			}
		}
		return err
	}
	fmt.Printf("PRODUCTION_RU_APPROVAL count=%d exact_match=true\n", len(added))
	return nil
}

 // A live drift is a review-only outcome, never a release authorization.
 // Ordinary release-check and promotion validation retain their strict errors.
func checkLiveRelease(paths []string) error {
	err := checkRelease(paths)
	drift, ok := err.(*upstreamDrift)
	if !ok {
		return err
	}
	rolling, e := decode(paths[0])
	if e != nil { return e }
	now, e := decodeCandidate(paths[2])
	if e != nil { return e }
	if len(rolling) != 18 || len(now) != len(rolling) { return fmt.Errorf("live candidate category contract differs") }
	for cat := range rolling {
		if _, ok := now[cat]; !ok { return fmt.Errorf("live candidate missing category %s", cat) }
	}
	for cat, rules := range now {
		if len(rules.opaque) != 0 { return fmt.Errorf("unsupported live rules in %s", cat) }
	}
	// Verify the published reference itself before using it for research.
	tmp, e := os.CreateTemp("", "geosite-rolling-review-*.md")
	if e != nil { return e }
	name := tmp.Name()
	tmp.Close()
	defer os.Remove(name)
	if e = checkReleaseMode([]string{paths[0], paths[1], paths[0], name, paths[4], paths[5]}, false); e != nil {
		return fmt.Errorf("published baseline is not approved: %w", e)
	}
	reviews, e := loadReviewDecisions(paths[5])
	if e != nil { return e }
	// The isolated candidate may conflict with HOLD or lose a confirmed rule.
	// Report every such conflict, but do not use candidate bytes for research.
	// Explicit reject/exclusion policy and malformed input remain hard errors.
	strictReviews := make(map[string]reviewDecision)
	var ledgerConflicts []string
	for host, decision := range reviews {
		if decision.status == "hold" && covered(now["RU"], host, false) {
			ledgerConflicts = append(ledgerConflicts, "HOLD coverage: "+host)
		} else if decision.status == "confirmed" && !covered(now["RU"], host, false) {
			ledgerConflicts = append(ledgerConflicts, "confirmed coverage lost: "+host)
		} else {
			strictReviews[host] = decision
		}
	}
	sort.Strings(ledgerConflicts)
	if e = verifyRoutingDecisions(now["RU"], strictReviews); e != nil { return e }
	for _, apex := range ruunregistered.Names() {
		if conflict := rejectedSubtreeConflict(now["RU"], apex); conflict != "" {
			return fmt.Errorf("unregistered RU exclusion %s violated: %s", apex, conflict)
		}
	}
	if !now["BLOCK"].full[approvedCrashlyticsBlock] || covered(now["BLOCK"], approvedCrashlyticsBlock, true) {
		return fmt.Errorf("live candidate violates exact Crashlytics protection")
	}
	report, e := os.OpenFile(paths[3], os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil { return e }
	_, e = fmt.Fprintf(report, "\n## Blocked upstream drift — review only\n\nPublication denied: %s. Research and format assertions use the independently approved published DAT.\n", drift.reason)
	if e == nil && len(ledgerConflicts) > 0 {
		_, e = fmt.Fprintf(report, "\nAdditional ledger conflicts: %s.\n", strings.Join(ledgerConflicts, "; "))
	}
	closeErr := report.Close()
	if e != nil { return e }
	if closeErr != nil { return closeErr }
	return &liveReviewPending{drift.reason}
}
type liveReviewPending struct { reason string }
func (e *liveReviewPending) Error() string { return e.reason }
