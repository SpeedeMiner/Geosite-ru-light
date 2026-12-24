package main

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestVPNFinalizeOriginsPreserveHistoricalDates(t *testing.T) {
	host, priorHost, invalid := "queue.example.net", "prior.example.net", "invalid.example.net"
	meta := vpnAdmissionRow{"first_seen_at": "2026-12-10T23:30:00-02:00", "first_source": "feed", "first_seen_quality": "observed"}
	queue := map[string]vpnAdmissionRow{host: meta, invalid: {"first_seen_at": "invalid"}}
	state := map[string]any{"scheduler_first_observation": map[string]any{priorHost: meta}}
	current, prior := vpnFinalizeOrigins(queue, state)
	if current[host].Stamp != "2026-12-11T01:30:00Z" || prior[priorHost].Stamp != "2026-12-11T01:30:00Z" || current[invalid].Stamp != "" {
		t.Fatalf("incorrect origin stamps: current=%+v prior=%+v", current, prior)
	}
	if !reflect.DeepEqual(current[host].Meta, meta) || !reflect.DeepEqual(prior[priorHost].Meta, meta) {
		t.Fatal("origin metadata changed")
	}
}

func TestVPNFinalizeHistoricalDatesThroughManifestAndState(t *testing.T) {
	host := "queue.example.net"
	old := vpnAdmissionRow{"first_seen_at": "2026-12-10T23:30:00-02:00", "first_source": "feed", "first_seen_quality": "observed"}
	state := map[string]any{"scheduler_first_observation": map[string]any{host: old}}
	queue := map[string]vpnAdmissionRow{host: {"first_seen_at": "2026-12-15T00:00:00Z", "first_source": "later", "first_seen_quality": "observed"}}
	current, prior := vpnFinalizeOrigins(queue, state)
	result, err := vpnFinalizeDaily(vpnFinalizeRequest{
		Day: "2026-12-24", Planned: "2026-12-24T00:00:00Z",
		Categories: map[string]officialCategory{"RU": {}},
		Targets:    map[string]vpnAdmissionRow{host: {"cohort": "weekly_delta", "direct_reasons": []string{"ru_asn_ip"}, "research": queue[host]}},
		Queue:      current, PriorMeta: prior, PriorQueue: []string{host},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Seen[host] != "2026-12-15" {
		t.Fatalf("queue age lost: %v", result.Seen)
	}
	first := result.FirstPending[host]
	if first["first_seen_at"] != "2026-12-11T01:30:00+00:00" || first["first_source"] != "feed" || first["first_seen_quality"] != "observed" {
		t.Fatalf("historical origin lost: %v", first)
	}
	manifest := map[string]any{}
	vpnApplyFinalizeManifest(manifest, result)
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifest = map[string]any{}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	patch, err := vpnStateBegin(vpnStateBeginRequest{Day: "2026-12-24", Daily: true, Report: manifest})
	if err != nil || !reflect.DeepEqual(patch["scheduler_first_observation"], manifest["scheduler_first_observation"]) {
		t.Fatalf("State lost origin: %v, %v", patch, err)
	}
}
