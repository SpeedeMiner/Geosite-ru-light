package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWave4DomainParkingAuditWorkflowUsesGoOnly(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(wave1RepoRoot(t), ".github", "workflows", "domain-parking-audit.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := strings.ReplaceAll(string(raw), "\r\n", "\n")
	if strings.Contains(wf, "python3") || strings.Contains(wf, ".py") {
		t.Fatalf("domain-parking-audit.yml must not reference Python")
	}
	if strings.Contains(wf, "schedule:") || strings.Contains(wf, "'schedule'") || strings.Contains(wf, "\"schedule\"") {
		t.Fatalf("domain-parking-audit.yml must be workflow_dispatch-only for scheduled runs")
	}
	if !strings.Contains(wf, "workflow_dispatch:") {
		t.Fatalf("domain-parking-audit.yml must retain workflow_dispatch")
	}
	for _, want := range []string{
		"parking-audit audit-release.dat parking-evidence --state audit-state.json --locked-sources",
		"parking-followup",
		"go test -mod=readonly ./tools/geosite-delta",
	} {
		if !strings.Contains(wf, want) {
			t.Fatalf("domain-parking-audit.yml missing %q", want)
		}
	}
}

func TestWave4ParkingAuditHelpers(t *testing.T) {
	if !parkingAliasCandidate("icq.com") || !parkingAliasCandidate("xn--80aqcf7a6do.com") || parkingAliasCandidate("example.org") {
		t.Fatalf("unexpected parkingAliasCandidate result")
	}
	if got := parkingSourceRuleHost("domain:example.org # comment"); got != "example.org" {
		t.Fatalf("got %q", got)
	}
	if got := parkingSourceRuleHost("DOMAIN-SUFFIX,sub.example.org,DIRECT"); got != "sub.example.org" {
		t.Fatalf("got %q", got)
	}
	sec, err := parkingDeprecatedICQSection("## Other\na.example\n## ICQ (deprecated)\nicq.com\nfull:icq.net\n## Next\nb.example\n")
	if err != nil || !sec["icq.com"] || !sec["icq.net"] || sec["a.example"] || sec["b.example"] {
		t.Fatalf("sec=%v err=%v", sec, err)
	}
	rec := parkingRecommendation(parkingAuditDNSRow{"status": "PARKING_SIGNAL"}, []parkingRuleRef{{Category: "RU", Rule: "domain:a.example", Source: "release"}})
	if rec != "check_subdomains_and_owner" {
		t.Fatalf("rec=%q", rec)
	}
	rec2 := parkingRecommendation(parkingAuditDNSRow{"status": "PARKING_SIGNAL"}, []parkingRuleRef{{Category: "RU", Rule: "full:a.example", Source: "release"}})
	if rec2 != "manual_removal_candidate" {
		t.Fatalf("rec2=%q", rec2)
	}
}

func TestWave4RegistrationCheckFlagValidation(t *testing.T) {
	if err := registrationCheckCLICommand([]string{}); err == nil {
		t.Fatalf("expected error when no domain or --batch given")
	}
	if err := registrationCheckCLICommand([]string{"--batch", "example.org"}); err == nil {
		t.Fatalf("expected error when both --batch and domain given")
	}
}
