package ruretired

// Explicitly reviewed rules removed from RU because they are blocked VPN or
// proxy services, unrelated or retired SDK hosts, or Google Drive services.
var nonRUCleanupNames = [...]string{
	"expressvpn.com",
	"torguard.net",
	"hideip.net",
	"404vpn.io",
	"vpnandprivacy.com",
	"proxyempire.io",
	"proxyhub.it",
	"webipv6tester.cern.ch",
	"talsec-dev.es.us-east-1.aws.found.io",
	"4ced22ca066d4ca4a7726c9afff8c039.us-east-1.aws.found.io",
	"drive-thirdparty.googleusercontent.com",
	"drive.google.com",
	"drive.usercontent.google.com",
	"drivefrontend-pa.clients6.google.com",
	"drivefrontend-pa.googleapis.com",
	"drivelabels.clients6.google.com",
	"drivelabels.googleapis.com",
	"googledrive.com",
}

func nonRUCleanupSuffixLossAllowed(rule string) bool {
	for _, name := range nonRUCleanupNames {
		if rule == "domain:"+name {
			return true
		}
	}
	return false
}
