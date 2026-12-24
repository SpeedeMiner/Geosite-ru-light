package discovery

import (
	"net"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

var discoveryDomainRE = regexp.MustCompile("^[a-z0-9-]+(?:\\.[a-z0-9-]+)+$")

func compactDiscoveryTarget(domain string) bool {
	parts := strings.Split(domain, ".")
	switch parts[len(parts)-1] {
	case "ru", "su", "by", "kz", "xn--90ais", "xn--80ao21a", "xn--p1ai", "moscow", "tatar", "xn--80adxhks", "xn--p1acf", "xn--d1acj3b", "xn--c1avg", "xn--j1aef", "xn--80aswg", "xn--80asehdb", "yandex", "sber":
		return true
	}
	return false
}
func validDiscoveryDomain(domain string) bool {
	if len(domain) > 253 || !discoveryDomainRE.MatchString(domain) || net.ParseIP(domain) != nil {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	return true
}
func safeMarkdown(s string) string {
	s = strings.ReplaceAll(s, "|", "/")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, string(rune(96)), "'")
	if len(s) > 240 {
		end := 240
		for end > 0 && !utf8.RuneStart(s[end]) {
			end--
		}
		s = s[:end] + "…"
	}
	return s
}
func candidateSuffix(host string, suffixes []string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	for _, suffix := range suffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}
func sortedCandidateSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for s := range m {
		if s != "" {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

var candidateCDN = strings.Fields("qrator.net qrator.ru ddos-guard.net ddos-guard.ru stormwall.pro stormwall.ru stormwall.network ngenix.net ngenix.ru edgecenter.ru edgecenter.net edgecdn.ru cloud.edgecore.ru yccdn.ru yccdn.cloud.yandex.net cdn.yandex.net mcs.mail.ru vkcloud-storage.ru cdn.vk.com selectel.ru selcdn.ru")
var candidateDNS = strings.Fields("reg.ru nic.ru timeweb.ru timeweb.com selectel.ru yandex.net beget.com beget.ru masterhost.ru")

type importedCandidate struct {
	Domain   string `json:"domain"`
	Source   string `json:"source"`
	AppID    string `json:"app_id"`
	Evidence string `json:"evidence"`
}
