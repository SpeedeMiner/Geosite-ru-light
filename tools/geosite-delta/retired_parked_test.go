package main

import (
	"testing"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/ruretired"
)

func TestRetiredAndParkedTypedTransition(t *testing.T) {
	t.Setenv("GEOSITE_EXPECTED_RU_ADDITIONS", "")
	oldRU := rules{roots: map[string]bool{"keep.example": true, "whoer.net": true}}
	nowRU := rules{roots: map[string]bool{"keep.example": true, "whoer.net": true}}
	for _, host := range append(ruretired.ICQNames(), ruretired.ParkedNames()...) {
		oldRU.roots[host] = true
	}
	old := map[string]rules{"RU": oldRU, "BLOCK": {}}
	now := map[string]rules{"RU": nowRU, "BLOCK": {}}
	lost := differences(oldRU, nowRU)
	if len(lost) != 64 {
		t.Fatalf("unexpected losses: %d", len(lost))
	}
	if err := verifyCategoryTransition(old, now, nil, lost, nil); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"domain:unreviewed.example", "full:showmyip.biz", "domain:api.showmyip.biz", "domain:ru"} {
		if err := verifyCategoryTransition(old, now, nil, append(lost, bad), nil); err == nil {
			t.Fatal("unapproved loss:", bad)
		}
	}
	for _, host := range ruretired.ExcludedNames() {
		now["RU"] = rules{roots: map[string]bool{host: true}}
		if err := verifyCategoryTransition(now, now, nil, nil, nil); err == nil {
			t.Fatal("restored excluded suffix:", host)
		}
	}
	now["RU"] = nowRU
	if err := verifyCategoryTransition(old, now, nil, lost, []string{"TELEGRAM"}); err == nil {
		t.Fatal("protected category changed")
	}
}
