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
