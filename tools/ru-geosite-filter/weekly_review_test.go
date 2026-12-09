package main

import (
	"testing"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/ruunregistered"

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
	exact, err := loadExactRUPositiveHosts("../../data/v11-approved-effective-ru.txt")
	if err != nil || !exact[host] {
		t.Fatalf("promoted Full missing from approved manifest: %v", err)
	}
	approvedExactByAncestor = indexExactAncestors(exact)
	suppressedExactAncestors = make(map[string][]string)
	ru := &router.GeoSite{CountryCode: "RU"}
	if addRoot(ru, make(map[string]bool), host) || len(ru.Domain) != 0 {
		t.Fatal("promoted Full must not become a suffix")
	}
	const unregistered = "gosuslugi.app"
	if reviewedWeeklyHeldRoots[unregistered] || !ruunregistered.Contains(unregistered) {
		t.Fatal("confirmed unregistered name must be in the static exclusion registry, not the hold queue")
	}
	for _, name := range []string{unregistered, "www." + unregistered} {
		if forbiddenSubtreeInRU(router.Domain_RootDomain, name) != unregistered ||
			forbiddenSubtreeInRU(router.Domain_Full, name) != unregistered {
			t.Fatalf("unregistered non-import guard lost: %s", name)
		}
	}
}
