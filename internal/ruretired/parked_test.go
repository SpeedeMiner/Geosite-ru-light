package ruretired

import "testing"

func TestParkedTypedPolicy(t *testing.T) {
	if len(ParkedNames()) != 7 || len(ExcludedNames()) != 70 {
		t.Fatal("unexpected reviewed exclusions")
	}
	for _, name := range ParkedNames() {
		if !SuffixLossAllowed("domain:"+name) || SuffixLossAllowed("full:"+name) ||
			SuffixLossAllowed("domain:api."+name) {
			t.Fatal("incorrect typed exclusion:", name)
		}
	}
	for _, name := range []string{"domain:ru", "domain:com", "domain:whoer.net", "domain:showmyip.com", "domain:кредит.fun", "domain:metricreport.ispsystem.net", "domain:icq.net"} {
		if SuffixLossAllowed(name) {
			t.Fatal("unreviewed loss accepted:", name)
		}
	}
}
