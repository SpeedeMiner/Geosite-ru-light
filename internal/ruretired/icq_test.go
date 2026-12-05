package ruretired

import "testing"

func TestICQTypedPolicy(t *testing.T) {
	names := ICQNames()
	if len(names) != 53 {
		t.Fatalf("unexpected ICQ inventory: %d", len(names))
	}
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] || !ICQSuffixLossAllowed("domain:"+name) || ICQSuffixLossAllowed("full:"+name) {
			t.Fatal(name)
		}
		seen[name] = true
	}
	for _, rule := range []string{"domain:com", "domain:ru", "domain:icq.ru", "domain:icq.net", "domain:noticq.com", "domain:mail.ru", "domain:ads.icq.com", "domain:xn--d1abkf4ap.fun"} {
		if ICQSuffixLossAllowed(rule) {
			t.Fatal("unreviewed loss authorized:", rule)
		}
	}
	names[0] = "example.com"
	if ICQSuffixLossAllowed("domain:example.com") {
		t.Fatal("policy mutated")
	}
}
