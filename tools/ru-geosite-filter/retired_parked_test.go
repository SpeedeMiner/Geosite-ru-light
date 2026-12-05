package main

import (
	"testing"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/ruretired"
	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
)

func TestRetiredAndParkedAliasesCannotReimport(t *testing.T) {
	for _, apex := range ruretired.ExcludedNames() {
		for _, host := range []string{apex, "api."+apex} {
			for _, typ := range []router.Domain_Type{router.Domain_RootDomain, router.Domain_Full} {
				if forbiddenSubtreeInRU(typ, host) != apex {
					t.Fatal("excluded coverage leaked:", host)
				}
			}
			site := &router.GeoSite{CountryCode: "RU"}
			if addPositiveRule(site, map[string]bool{}, host) {
				t.Fatal("excluded import accepted:", host)
			}
		}
	}
	for _, host := range []string{"whoer.net", "showmyip.com", "metricreport.ispsystem.net", "ru", "icq.ru", "notshowmyip.biz", "кредит.рф"} {
		if forbiddenSubtreeInRU(router.Domain_RootDomain, host) != "" {
			t.Fatal("unrelated coverage removed:", host)
		}
	}
}
