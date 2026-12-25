package main

import (
	"sort"
	"strings"
)

// Shadow candidates are diagnostic only and never enter the authorization receipt.
func autoPromoShadowCandidates(state map[string]any, cycleKey string, promotions []any, banned map[string]bool) []map[string]any {
	selected := map[string]bool{}
	for _, p := range promotions {
		selected[journalString(journalObject(p)["host"])] = true
	}
	domains := journalObject(state["domains"])
	hosts := make([]string, 0, len(domains))
	for host := range domains {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	out := make([]map[string]any, 0)
	for _, host := range hosts {
		if !vpnValidHost(host) || compactDiscoveryTarget(host) || excludedDiscoveryPolicy(host) {
			continue
		}
		excluded := false
		for name, blocked := range banned {
			if blocked && (host == name || strings.HasSuffix(host, "."+name)) {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}
		row := journalObject(domains[host])
		if journalAdmissionPublished(row) {
			continue
		}
		cycles := vpnAdmissionList(row["success_receipts"])
		if len(cycles) == 0 || journalString(row["cycle_key"]) != cycleKey {
			continue
		}
		cycle := journalObject(cycles[len(cycles)-1])
		if journalString(cycle["cycle_key"]) != cycleKey || vpnAdmissionText(row["last_run_id"]) != vpnAdmissionText(cycle["run_id"]) ||
			!journalVerifiedCycle(cycle, journalSuccess, journalAdmissionSet(journalCollectCyclePublicIPs([]any{cycle})), true) {
			continue
		}
		asns := journalObject(cycle["asns"])
		last := map[string]bool{}
		for _, id := range vpnAdmissionList(row["last_asns"]) {
			last[vpnAdmissionText(id)] = true
		}
		if len(last) != len(asns) {
			continue
		}
		ids := make([]string, 0, len(asns))
		for id, raw := range asns {
			if !last[id] || journalString(journalObject(raw)["first_tls_trust_store"]) != "russian_trusted_ca" {
				break
			}
			ids = append(ids, id)
		}
		if len(ids) != len(asns) {
			continue
		}
		sort.Strings(ids)
		out = append(out, map[string]any{"host": host, "reason": "russian_trusted_ca_verified", "cycle_key": cycleKey,
			"verdict": cycle["verdict"], "run_id": vpnAdmissionText(cycle["run_id"]), "source_sha": cycle["source_sha"],
			"asns": ids, "production_selected": selected[host], "production_authorization": false})
	}
	return out
}
