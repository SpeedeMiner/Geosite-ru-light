// Package ruretired contains reviewed service-retirement exceptions, not
// registration failures. Audit run 47557302532; ICQ shutdown 2024-06-26.
package ruretired

// Only published, attributed ICQ suffixes outside the 18 compact roots.
// Do not use substring rules, IP-based blocking, or unrelated shared roots.
var icqNames = [...]string{
	"ciciq.net",
	"goicq.org",
	"icq-download.com",
	"icq-mobile.com",
	"icq-online.com",
	"icq-phone.com",
	"icq-phone.org",
	"icq.asia",
	"icq.at",
	"icq.biz",
	"icq.com",
	"icq.de",
	"icq.eu",
	"icq.fr",
	"icq.im",
	"icq.lt",
	"icq.mobi",
	"icq.org",
	"icq.sg",
	"icq2mobile.com",
	"icq5.com",
	"icqanywhere.com",
	"icqbrasil.com",
	"icqbrazil.com",
	"icqchat.com",
	"icqflirting.com",
	"icqgame.com",
	"icqgames.com",
	"icqkids.com",
	"icqmail.com",
	"icqmail.net",
	"icqonline.com",
	"icqpassword.com",
	"icqpeople.com",
	"icqservers.com",
	"icqservice.com",
	"icqsupportteam.com",
	"icqsystem.com",
	"icqsystems.com",
	"icqtoday.com",
	"icqtutor.com",
	"icqvideo.com",
	"mailicq.org",
	"mirabilis.com",
	"mirandaicq.com",
	"mobile-icq.com",
	"mobileicq.com",
	"xn-----6kc7adj0c9esa.com",
	"xn----7sbaba0dc6cdn7cxcj.com",
	"xn----7sbabae2a0bnvtsfr4loc.com",
	"xn----7sbbab6bregnh7b8if5b.com",
	"xn----7sbbamm1bv2bh7i.com",
	"xn----8sbaroledu6bi7j.com",
	"xn----8sbeoy5bze.com",
	"xn--80aqcf7a6do.com",
}

func ICQNames() []string {
	return append([]string(nil), icqNames[:]...)
}

// ICQSuffixLossAllowed authorizes only these exact typed historical losses.
// Full losses, broad ancestors and arbitrary descendants remain unapproved.
func ICQSuffixLossAllowed(rule string) bool {
	for _, name := range icqNames {
		if rule == "domain:"+name {
			return true
		}
	}
	return false
}
