package ruretired

// Explicit reviewed suffix losses from two HTTPS audits and DNS/RDAP follow-up
// (runs 47557302532 and 47558305977). These are parked/expired-service
// registrations, not a claim of registry non-registration.
// The four Parity landers and the NIC.RU page returned strict HTTPS 200;
// the two finance IDNs are delegated to the registrar's expired nameservers.
var parkedNames = [...]string{
	"showmyip.biz",
	"showmyip.live",
	"showmyip.site",
	"t-atm.org",
	"whoer.live",
	"xn--90aifd0az.shop",
	"xn--b1aechhj6bof8g5a.site",
	"xn--d1abkf4ap.fun",
	"xn--h1ao.site",
}

// The twelve reviewed IDNs have an equivalent U-label spelling. Reject both
// spellings on import without authorizing unrelated Full or suffix losses.
var unicodeAliases = [...]string{
	"ай-си-кью.com",
	"аська-скачать.com",
	"аська-бесплатная.com",
	"мобильная-аська.com",
	"агент-аська.com",
	"клиент-аська.com",
	"в-аське.com",
	"айсикью.com",
	"взятькредит.site",
	"кредит.fun",
	"бизнес.shop",
	"ип.site",
}

func ParkedNames() []string {
	return append([]string(nil), parkedNames[:]...)
}

func ExcludedNames() []string {
	names := append(append(append(ICQNames(), parkedNames[:]...), unicodeAliases[:]...), nonRUCleanupNames[:]...)
	return names
}

// Only the reviewed published ASCII RootDomain rules may be lost.
func SuffixLossAllowed(rule string) bool {
	if ICQSuffixLossAllowed(rule) {
		return true
	}
	for _, name := range parkedNames {
		if rule == "domain:"+name {
			return true
		}
	}
	if nonRUCleanupSuffixLossAllowed(rule) {
		return true
	}
	return false
}
