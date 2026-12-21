package main

import (
	"regexp"
	"strings"
)

var geoBlockText = regexp.MustCompile(`(?is)not available in (?:your|this) (?:country|region)|(?:access|service|content) (?:is )?(?:blocked|restricted|prohibited) (?:in|from) (?:your|this) (?:country|region)|доступ (?:ограничен|запрещ[её]н)|роскомнадзор.{0,100}заблок`)
var providerBlockText = regexp.MustCompile(`(?is)(?:qrator|ddos-guard|cloudflare|stormwall).{0,120}(?:access denied|blocked|challenge|captcha|error 1020)|(?:access denied|blocked|challenge|captcha).{0,120}(?:qrator|ddos-guard|cloudflare|stormwall)`)

// A provider header alone is not evidence of blocking.
func wafSignature(status int, headers map[string]string, body string) string {
	if status == 451 || geoBlockText.MatchString(body) {
		return "geo_block"
	}
	if strings.EqualFold(headers["cf-mitigated"], "challenge") {
		return "cloudflare_challenge"
	}
	if providerBlockText.MatchString(body) {
		text := strings.ToLower(body)
		for _, provider := range []string{"qrator", "ddos-guard", "cloudflare", "stormwall"} {
			if strings.Contains(text, provider) {
				return provider + "_block"
			}
		}
	}
	return ""
}
