package main

import (
	"sort"
	"time"
)

const autoPromoCarryoverMaxDays = 7

// autoPromoCarryoverCycleAllowed reports whether evidence produced on
// evidenceCycle may be applied or carried over into currentCycle.
// Decisions remain eligible for up to autoPromoCarryoverMaxDays UTC days
// without dropping or requiring re-measurement when a daily cap defers them.
func autoPromoCarryoverCycleAllowed(evidenceCycle, currentCycle string) bool {
	if evidenceCycle == "" || currentCycle == "" {
		return false
	}
	if evidenceCycle == currentCycle {
		return true
	}
	evDay, err := time.Parse(vpnDayLayout, evidenceCycle)
	if err != nil {
		return false
	}
	curDay, err := time.Parse(vpnDayLayout, currentCycle)
	if err != nil {
		return false
	}
	days := int(curDay.Sub(evDay).Hours() / 24)
	return evDay.Before(curDay) && days > 0 && days <= autoPromoCarryoverMaxDays
}

// autoPromoApplyDailyCap deterministically slices promotions and exclusions to
// fit within the remaining daily cycle budget. Overflow entries are not
// dropped: they are recorded in receipt["carried_over"] and receipt["holds"]
// while their State rows remain ready for the next cycle.
func autoPromoApplyDailyCap(receipt map[string]any, consumed map[string]int) map[string]any {
	promoBudget := max(0, autoPromoCap-consumed["promotions"])
	exclBudget := max(0, autoExcludeCap-consumed["exclusions"])

	dedupSort := func(raw []any, recoveryFirst bool) []any {
		byHost := make(map[string]any, len(raw))
		for _, item := range raw {
			host := journalString(journalObject(item)["host"])
			if host == "" {
				continue
			}
			if _, exists := byHost[host]; !exists {
				byHost[host] = item
			}
		}
		out := make([]any, 0, len(byHost))
		for _, item := range byHost {
			out = append(out, item)
		}
		sort.Slice(out, func(i, j int) bool {
			a, b := journalObject(out[i]), journalObject(out[j])
			if recoveryFirst {
				ra := journalString(a["kind"]) == autoPromoRecKind
				rb := journalString(b["kind"]) == autoPromoRecKind
				if ra != rb {
					return ra
				}
			}
			ka, kb := journalString(a["kind"]), journalString(b["kind"])
			if ka != kb {
				return ka < kb
			}
			return journalString(a["host"]) < journalString(b["host"])
		})
		return out
	}

	split := func(items []any, budget int) (kept, carried []any, carriedHosts []string) {
		if budget < 0 {
			budget = 0
		}
		if len(items) <= budget {
			return items, []any{}, []string{}
		}
		kept = append([]any(nil), items[:budget]...)
		carried = append([]any(nil), items[budget:]...)
		carriedHosts = make([]string, 0, len(carried))
		for _, item := range carried {
			carriedHosts = append(carriedHosts, journalString(journalObject(item)["host"]))
		}
		return kept, carried, carriedHosts
	}

	allPromos := dedupSort(vpnAdmissionList(receipt["promotions"]), true)
	allExcls := dedupSort(vpnAdmissionList(receipt["exclusions"]), false)

	keptPromos, carriedPromos, carriedPromoHosts := split(allPromos, promoBudget)
	keptExcls, carriedExcls, carriedExclHosts := split(allExcls, exclBudget)

	receipt["promotions"] = keptPromos
	receipt["exclusions"] = keptExcls
	receipt["blocked_by_cap"] = false

	carriedSummary := map[string]any{
		"promotions": toAnySlice(carriedPromoHosts),
		"exclusions": toAnySlice(carriedExclHosts),
	}
	if len(carriedPromos) > 0 || len(carriedExcls) > 0 {
		receipt["carried_over"] = carriedSummary
		holds := vpnAdmissionList(receipt["holds"])
		for _, host := range carriedPromoHosts {
			holds = append(holds, map[string]any{"host": host, "reason": "carried_over_daily_cap"})
		}
		for _, host := range carriedExclHosts {
			holds = append(holds, map[string]any{"host": host, "reason": "carried_over_daily_cap"})
		}
		receipt["holds"] = holds
	} else {
		delete(receipt, "carried_over")
	}
	return carriedSummary
}
