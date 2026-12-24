package common

import (
	"regexp"
	"strings"
)

var commonHostnameRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

func NormalizeHostBase(raw string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(raw)), ".")
}

func IsValidHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	return commonHostnameRe.MatchString(host)
}
