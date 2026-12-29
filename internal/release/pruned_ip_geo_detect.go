package release

import (
	_ "embed"
	"strings"
)

//go:embed pruned_ip_geo_detect.txt
var prunedIPGeoDetectRules string

func approvedIPGeoDetectPruneLoss(rule string) bool {
	if !strings.HasPrefix(rule, "domain:") {
		return false
	}
	for _, approved := range strings.Split(prunedIPGeoDetectRules, "\n") {
		if strings.TrimSpace(approved) == rule {
			return true
		}
	}
	return false
}
