package ruretired

import "testing"

func TestNonRUCleanupTypedPolicy(t *testing.T) {
	for _, name := range nonRUCleanupNames {
		if !SuffixLossAllowed("domain:"+name) || SuffixLossAllowed("full:"+name) {
			t.Errorf("incorrect typed cleanup exclusion: %s", name)
		}
	}
	for _, rule := range []string{
		"domain:unrelated.example",
		"domain:child.expressvpn.com",
		"full:drive.google.com",
	} {
		if SuffixLossAllowed(rule) {
			t.Errorf("unreviewed loss accepted: %s", rule)
		}
	}
}
