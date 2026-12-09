package main

import (
	"testing"

	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
)

func TestWeeklyReviewedNonImportIsExactAndRUOnly(t *testing.T) {
	for host := range reviewedWeeklyHeldRoots {
		ru := &router.GeoSite{CountryCode: "RU"}
		if addRoot(ru, make(map[string]bool), host) || len(ru.Domain) != 0 {
			t.Fatalf("held suffix leaked: %s", host)
		}
		other := &router.GeoSite{CountryCode: "OTHER"}
		if !addRoot(other, make(map[string]bool), host) {
			t.Fatalf("held suffix changed non-RU category: %s", host)
		}
	}
	ru := &router.GeoSite{CountryCode: "RU"}
	if !addRoot(ru, make(map[string]bool), "new-child.myip.ai") {
		t.Fatal("unreviewed descendant must reach the ordinary semantic gate")
	}
	if !addRoot(ru, make(map[string]bool), "new-unreviewed-example.com") {
		t.Fatal("unknown candidate must reach the ordinary semantic gate")
	}
}

func TestPromotedCabinetUsesApprovedExactGuard(t *testing.T) {
	const host = "cabinet-web-service.com"
	if reviewedWeeklyHeldRoots[host] {
		t.Fatal("promoted exact host remains in weekly hold queue")
	}
	previous := approvedExactByAncestor
	previousSuppressed := suppressedExactAncestors
	t.Cleanup(func() { approvedExactByAncestor = previous; suppressedExactAncestors = previousSuppressed })
	approvedExactByAncestor = indexExactAncestors(map[string]bool{host: true})
	suppressedExactAncestors = make(map[string][]string)
	ru := &router.GeoSite{CountryCode: "RU"}
	if addRoot(ru, make(map[string]bool), host) || len(ru.Domain) != 0 {
		t.Fatal("promoted Full must not become a suffix")
	}
	// The unregistered candidate is not yet in the approved static
	// unregistered registry. Keep its non-import guard until separately reviewed.
	if !reviewedWeeklyHeldRoots["gosuslugi.app"] {
		t.Fatal("unregistered hold lost its non-import guard")
	}
}
