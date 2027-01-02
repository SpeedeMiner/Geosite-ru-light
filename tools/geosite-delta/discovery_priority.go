package main

import (
	"encoding/json"
	"strings"
)

// discoverySourceTier encodes the locked 6-tier discovery source priority order.
// Lower numbers represent higher priority.
type discoverySourceTier int

const (
	discoveryTierGeoIPRU     discoverySourceTier = 1
	discoveryTierOfficialAPI discoverySourceTier = 2
	discoveryTierCTTLSSAN    discoverySourceTier = 3
	discoveryTierHTMLCSP     discoverySourceTier = 4
	discoveryTierRuStore     discoverySourceTier = 5
	discoveryTierExternal    discoverySourceTier = 6
)

func discoveryTierName(tier discoverySourceTier) string {
	switch tier {
	case discoveryTierGeoIPRU:
		return "geoip_ru_server"
	case discoveryTierOfficialAPI:
		return "official_api"
	case discoveryTierCTTLSSAN:
		return "ct_tls_san"
	case discoveryTierHTMLCSP:
		return "html_csp"
	case discoveryTierRuStore:
		return "rustore"
	default:
		return "crux_tranco_external"
	}
}

func discoverySingleSourcePriority(raw string) discoverySourceTier {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "geoip-ru-server", "geoip_ru_server", "geoip-asn", "corporate-asn", "corporate_asn",
		"core_asn", "core_corporate", "asn-discovery", "asn_discovery", "ru_asn_ip",
		"asn_ptr_forward", "asn-ptr-forward", "shodan_ip_forward", "shodan-ip-forward",
		"shodan_asn_fallback", "shodan-asn-fallback":
		return discoveryTierGeoIPRU
	case "official_endpoints", "official-endpoints", "official_api", "official-api",
		"openapi", "openapi_json", "json_endpoints", "official_docs", "official_endpoint":
		return discoveryTierOfficialAPI
	case "discover-san", "discover_san", "tls-san", "tls_san",
		"ct-san", "ct_san", "corporate-ct", "corporate_ct", "ct":
		return discoveryTierCTTLSSAN
	case "discover-deps", "discover_deps", "html-csp", "html_csp", "html", "csp":
		return discoveryTierHTMLCSP
	case "discover-apk", "discover_apk", "discover-ip-leaks", "discover_ip_leaks",
		"rustore", "rustore-apk", "android_apk", "apk":
		return discoveryTierRuStore
	case "discover-crux", "discover_crux", "crux", "tranco",
		"discover-feeds", "discover_feeds", "external_feed", "external-feed",
		"external_inventory", "external_import":
		return discoveryTierExternal
	default:
		return discoveryTierExternal
	}
}

// discoverySourcePriority returns the highest priority (lowest tier number)
// among one or more comma-separated discovery source identifiers.
func discoverySourcePriority(source string) discoverySourceTier {
	best := discoveryTierExternal
	for _, part := range strings.Split(source, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if tier := discoverySingleSourcePriority(part); tier < best {
			best = tier
		}
	}
	return best
}

// discoveryRowPrimarySource inspects JSON evidence records (and signal tags as
// fallback) to determine the highest-priority source recorded for a queue row.
func discoveryRowPrimarySource(row discoveredDomainRow) (string, discoverySourceTier) {
	bestSource := ""
	bestTier := discoveryTierExternal
	found := false

	for _, part := range strings.Split(row.Evidence, "; ") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		var item importedCandidate
		if json.Unmarshal([]byte(part), &item) != nil {
			continue
		}
		src := strings.TrimSpace(item.Source)
		if src == "" {
			continue
		}
		tier := discoverySourcePriority(src)
		if !found || tier < bestTier || (tier == bestTier && src < bestSource) {
			bestSource = src
			bestTier = tier
			found = true
		}
	}

	if row.Signals != "" {
		for _, sig := range strings.Split(row.Signals, ",") {
			sig = strings.TrimSpace(sig)
			if sig == "" {
				continue
			}
			var tier discoverySourceTier
			switch sig {
			case "non_ru_tld_in_ru_asn", "ru_asn_ip", "ASN_PTR_FORWARD", "SHODAN_IP_FORWARD":
				tier = discoveryTierGeoIPRU
			case "OFFICIAL_ENDPOINT":
				tier = discoveryTierOfficialAPI
			case "TLS_SAN", "CT_SAN":
				tier = discoveryTierCTTLSSAN
			case "HTML", "CSP":
				tier = discoveryTierHTMLCSP
			case "RUSTORE", "ANDROID_APK":
				tier = discoveryTierRuStore
			default:
				continue
			}
			if !found || tier < bestTier {
				bestSource = sig
				bestTier = tier
				found = true
			}
		}
	}

	if !found {
		return "external_import", discoveryTierExternal
	}
	return bestSource, bestTier
}
