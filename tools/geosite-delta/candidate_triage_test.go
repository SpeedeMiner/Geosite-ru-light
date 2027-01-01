package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTriageCandidateQueueAllReasonsExplicit(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state-v3.json")
	stateJSON := `{"schema_version":3,"encoding":"core-snapshot-sha256-v1","logical_sha256":"0000","core_snapshots":{},"state":{
		"domains":{
			"promoted.example.com":{"quarantine_status":"promoted","last_status":"ALIVE_RU","consecutive_success_cycles":2},
			"active-nodirect.example.com":{"quarantine_status":"active","last_status":"ALIVE_RU","consecutive_success_cycles":1,"success_receipts":[{"reasons":[]}]},
			"quarantined-unk.example.com":{"quarantine_status":"quarantined","last_status":"UNKNOWN","consecutive_failure_cycles":1},
			"quarantined-tls.example.com":{"quarantine_status":"quarantined","last_status":"HTTPS_INVALID"},
			"excluded.example.com":{"quarantine_status":"excluded"},
			"evicted.example.com":{"quarantine_status":"evicted"},
			"suspended.example.com":{"quarantine_status":"quarantined","vpn_suspended":true}
		},
		"research_queue":{"pending.example.com":{}}
	}}`
	if err := os.WriteFile(statePath, []byte(stateJSON), 0600); err != nil {
		t.Fatal(err)
	}
	st, err := readCandidateTriageState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	rows := []discoveredDomainRow{
		{Domain: "promoted.example.com", Signals: "external_import", Evidence: `{"domain":"promoted.example.com","source":"discover-san","evidence":"x"}`},
		{Domain: "covered.example.com", Signals: "external_import"},
		{Domain: "blocked.example.com", Signals: "external_import"},
		{Domain: "rejected.example.com", Signals: "external_import"},
		{Domain: "held.example.com", Signals: "external_import"},
		{Domain: "denied.example.com", Signals: "external_import"},
		{Domain: "api.dev15.example.tech", Signals: "external_import"},
		{Domain: "active-nodirect.example.com", Signals: "external_import"},
		{Domain: "quarantined-unk.example.com", Signals: "external_import"},
		{Domain: "quarantined-tls.example.com", Signals: "external_import"},
		{Domain: "excluded.example.com", Signals: "external_import"},
		{Domain: "evicted.example.com", Signals: "external_import"},
		{Domain: "suspended.example.com", Signals: "external_import"},
		{Domain: "pending.example.com", Signals: "external_import"},
		{Domain: "fresh.example.com", Signals: "external_import"},
	}
	opts := candidateTriageOptions{
		LocalRU:    map[string]bool{"covered.example.com": false},
		LocalBlock: map[string]bool{"blocked.example.com": false},
		Reviews: map[string]reviewDecision{
			"rejected.example.com": {status: "reject", rationale: "unrelated"},
			"held.example.com":     {status: "hold", rationale: "needs proof"},
		},
		Denylist: []string{"denied.example.com"},
		State:    st,
	}
	results, counts, err := triageCandidateQueue(rows, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != len(rows) {
		t.Fatalf("got %d results, want %d", len(results), len(rows))
	}
	wantReasons := map[string]string{
		"promoted.example.com":        "already_promoted_stale_queue",
		"covered.example.com":         "already_covered_ru",
		"blocked.example.com":         "blocked_policy",
		"rejected.example.com":        "review_reject",
		"held.example.com":            "review_hold",
		"denied.example.com":          "shared_infra_denylist",
		"api.dev15.example.tech":      "non_production_host",
		"active-nodirect.example.com": "verified_no_direct_reason",
		"quarantined-unk.example.com": "vpn_probe_unknown",
		"quarantined-tls.example.com": "vpn_probe_https_invalid",
		"excluded.example.com":        "terminal_state_excluded",
		"evicted.example.com":         "terminal_state_evicted",
		"suspended.example.com":       "vpn_suspended",
		"pending.example.com":         "pending_initial_vpn_measurement",
		"fresh.example.com":           "diagnostic_external_import_no_direct_reason",
	}
	for _, r := range results {
		if r.Reason == "" {
			t.Errorf("empty reason for %s", r.Domain)
		}
		if want := wantReasons[r.Domain]; r.Reason != want {
			t.Errorf("%s: got reason %q, want %q", r.Domain, r.Reason, want)
		}
	}
	sum := 0
	for _, n := range counts {
		sum += n
	}
	if sum != len(rows) {
		t.Fatalf("counts sum %d != %d", sum, len(rows))
	}
}

func TestRepositoryResearchQueueTriageContract(t *testing.T) {
	rows, err := readDiscoveryTSV("../../data/research-queue.tsv")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("expected non-empty research-queue.tsv")
	}
	localRU, err := readCandidateRules("../../local/ru.txt")
	if err != nil {
		t.Fatal(err)
	}
	localBlock, err := readCandidateRules("../../local/block.txt")
	if err != nil {
		t.Fatal(err)
	}
	reviews, err := loadReviewDecisions("../../data/v11-external-domain-review.tsv")
	if err != nil {
		t.Fatal(err)
	}
	denyRaw, err := os.ReadFile("../../data/shared-infra-denylist.txt")
	if err != nil {
		t.Fatal(err)
	}
	opts := candidateTriageOptions{
		LocalRU:    localRU,
		LocalBlock: localBlock,
		Reviews:    reviews,
		Denylist:   asnDenylist(string(denyRaw)),
	}
	results, counts, err := triageCandidateQueue(rows, opts)
	if err != nil {
		t.Fatal(err)
	}
	sum := 0
	for _, n := range counts {
		sum += n
	}
	if sum != len(rows) {
		t.Fatalf("triage count sum %d != %d", sum, len(rows))
	}
	// Queue must be ordered by non-decreasing priority tier.
	var prevTier discoverySourceTier
	for i, row := range rows {
		_, tier := discoveryRowPrimarySource(row)
		if i > 0 && tier < prevTier {
			t.Errorf("queue row %d (%s, tier %d) out of priority order after tier %d", i, row.Domain, tier, prevTier)
		}
		prevTier = tier
	}
	for _, r := range results {
		if r.Reason == "already_covered_ru" || r.Reason == "non_production_host" {
			t.Errorf("stale/noise row %s remains in research-queue.tsv (%s)", r.Domain, r.Reason)
		}
	}
}
