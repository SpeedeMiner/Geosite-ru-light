package main

import (
	"testing"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/ruretired"
)

func TestRetiredICQReleaseTransition(t *testing.T) {
	t.Setenv("GEOSITE_EXPECTED_RU_ADDITIONS", "")
	oldRU := rules{roots: map[string]bool{"keep.example": true}}
	nowRU := rules{roots: map[string]bool{"keep.example": true}}
	for _, host := range ruretired.ICQNames() {
		oldRU.roots[host] = true
	}
	old := map[string]rules{"RU": oldRU, "BLOCK": {}}
	now := map[string]rules{"RU": nowRU, "BLOCK": {}}
	lost := differences(oldRU, nowRU)
	if len(lost) != 55 {
		t.Fatalf("unexpected loss count: %d", len(lost))
	}
	if err := verifyCategoryTransition(old, now, nil, lost, nil); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"domain:keep.example", "full:icq.com", "domain:icq.net", "domain:ads.icq.com"} {
		if err := verifyCategoryTransition(old, now, nil, append(lost, bad), nil); err == nil {
			t.Fatal("unreviewed loss passed:", bad)
		}
	}
	for _, bad := range []rules{
		{roots: map[string]bool{"icq.com": true}},
		{roots: map[string]bool{"api.icq.com": true}},
		{roots: map[string]bool{"com": true}},
		{full: map[string]bool{"api.icq.com": true}},
	} {
		now["RU"] = bad
		if err := verifyCategoryTransition(now, now, nil, nil, nil); err == nil {
			t.Fatal("restored coverage accepted")
		}
	}
	now["RU"] = nowRU
	if err := verifyCategoryTransition(old, now, nil, lost, []string{"APPLE"}); err == nil {
		t.Fatal("protected category change accepted")
	}
}
