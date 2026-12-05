package main

import (
	"testing"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/ruretired"
	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
)

func TestRetiredICQCannotBeReimported(t *testing.T) {
	for _, apex := range ruretired.ICQNames() {
		for _, host := range []string{apex, "api."+apex} {
			for _, typ := range []router.Domain_Type{router.Domain_RootDomain, router.Domain_Full} {
				if got := forbiddenSubtreeInRU(typ, host); got != apex {
					t.Fatalf("retired ICQ rule leaked: %v:%s (%s)", typ, host, got)
				}
			}
			site := &router.GeoSite{CountryCode: "RU"}
			if addPositiveRule(site, map[string]bool{}, host) || len(site.Domain) != 0 {
				t.Fatal("ICQ positive import accepted:", host)
			}
		}
	}
	for _, host := range []string{"noticq.com", "icqexample.com", "mail.ru", "ru", "icq.ru", "vk.com", "xn--d1abkf4ap.fun"} {
		if forbiddenSubtreeInRU(router.Domain_RootDomain, host) != "" {
			t.Fatal("unrelated or compacted rule forbidden:", host)
		}
	}
}
