package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestVPNAugmentDailyFinalizeEmitsReservationMetadata(t *testing.T) {
	host := "candidate.vendor.net"
	newHost := "new.vendor.net"
	targets := map[string]vpnAdmissionRow{host: {"host": host, "cohort": "weekly_delta", "type": "full", "direct_reasons": []string{"ru_asn_ip"}}, newHost: {"host": newHost, "cohort": "weekly_delta", "type": "full", "direct_reasons": []string{"ru_asn_ip"}}}
	queue := map[string]vpnPlanOrigin{host: {Meta: vpnAdmissionRow{"reasons": []string{"ru_asn_ip"}, "first_seen_at": "2026-12-23T08:00:00Z", "first_source": "test", "first_seen_quality": "observed"}, Stamp: "2026-12-24T08:00:00Z"}}
	queue[newHost] = vpnPlanOrigin{Meta: vpnAdmissionRow{"reasons": []string{"ru_asn_ip"}, "first_seen_at": "2026-12-24T08:00:00Z", "first_source": "test", "first_seen_quality": "observed"}, Stamp: "2026-12-24T08:00:00Z"}
	result, err := vpnFinalizeDaily(vpnFinalizeRequest{Day: "2026-12-24", Planned: "2026-12-24T08:00:00Z", Categories: map[string]officialCategory{"RU": {}}, Targets: targets, Domains: map[string]vpnAdmissionRow{}, Queue: queue, PriorMeta: map[string]vpnPlanOrigin{host: queue[host]}, PriorQueue: []string{host}, Seen: map[string]string{}, Pending: map[string]struct {
		Since string `json:"since"`
	}{}, Facts: map[string]vpnAdmissionFact{}, Holds: map[string]bool{}})
	if err != nil {
		t.Fatal(err)
	}
	manifest := map[string]any{}
	vpnApplyFinalizeManifest(manifest, result)
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip := map[string]any{}
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatal(err)
	}
	manifest = roundTrip
	for _, key := range []string{"scheduler_seen", "scheduler_first_observation", "discovery_cohort", "scheduler_lanes", "deferred_candidates", "deferred_queue_age_days", "deferred_queue_age_missing"} {
		if _, ok := manifest[key]; !ok {
			t.Fatalf("missing %s", key)
		}
	}
	if len(journalObject(manifest["scheduler_seen"])) == 0 || len(journalObject(manifest["scheduler_first_observation"])) == 0 || len(journalObject(manifest["scheduler_lanes"])) == 0 || len(result.Discovery) == 0 {
		t.Fatalf("empty scheduler metadata: %#v", manifest)
	}
	plan := bindingFixture(1)
	plan["cycle_key"] = "2026-12-24"
	plan["scheduler_seen"] = manifest["scheduler_seen"]
	plan["scheduler_first_observation"] = manifest["scheduler_first_observation"]
	plan["research_queue"] = map[string]any{host: map[string]any{"reasons": []any{"ru_asn_ip"}}}
	if _, err := vpnResearchBacklog(map[string]any{"domains": map[string]any{}}, plan, true, strings.Repeat("a", 64), "2026-12-24"); err != nil {
		t.Fatalf("reserve metadata rejected: %v", err)
	}
}

func TestVPNAugmentScheduleRetirementExcludesOrdinaryQueue(t *testing.T) {
	host := "retired.vendor.net"
	queue := map[string]vpnAdmissionRow{host: {"reasons": []string{"ru_asn_ip"}}}
	vpnFilterRetiredQueue(queue, []string{host})
	if _, ok := queue[host]; ok {
		t.Fatalf("retired host entered ordinary queue: %#v", queue)
	}
}

func TestVPNAugmentPilotOmitsSchedulerFields(t *testing.T) {
	manifest := map[string]any{"deferred_candidates": []any{}}
	if _, ok := manifest["scheduler_seen"]; ok {
		t.Fatal("pilot unexpectedly has scheduler_seen")
	}
	if _, ok := manifest["scheduler_first_observation"]; ok {
		t.Fatal("pilot unexpectedly has scheduler_first_observation")
	}
	if rows, ok := manifest["deferred_candidates"].([]any); !ok || len(rows) != 0 {
		t.Fatalf("pilot deferred candidates = %#v", manifest["deferred_candidates"])
	}
}

func TestVPNAugmentQueueMergeKeepsProvenance(t *testing.T) {
	got := vpnMergeQueueProvenance(vpnAdmissionRow{"reasons": []string{"a"}, "signals": []string{"old"}, "seeds": []string{"seed-a"}, "first_seen_at": "2026-12-20T00:00:00Z", "first_source": "old", "first_seen_quality": "observed", "last_seen_at": "2026-12-22T00:00:00Z"}, vpnAdmissionRow{"reasons": []any{"b", "a"}, "signals": []any{"new"}, "seeds": []any{"seed-b"}, "first_seen_at": "2026-12-23T00:00:00Z", "first_source": "new", "first_seen_quality": "observed", "last_seen_at": "2026-12-24T00:00:00Z"})
	if !reflect.DeepEqual(got["reasons"], []string{"a", "b"}) || !reflect.DeepEqual(got["signals"], []string{"new", "old"}) || !reflect.DeepEqual(got["seeds"], []string{"seed-a", "seed-b"}) || got["first_source"] != "old" || got["last_seen_at"] != "2026-12-24T00:00:00Z" {
		t.Fatalf("provenance merge = %#v", got)
	}
}

