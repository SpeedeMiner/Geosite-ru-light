package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
)

func corporateCoreFixture() ([]byte, []byte, []byte) {
	policy := "\ufeffASN\tEXCEPTION_CLASS\tCOMPANY_GROUP\tPOLICY_NOTE\r\n"
	for i := 100; i < 111; i++ {
		policy += fmt.Sprintf("AS%d\tCORE_CORPORATE\tGroup%d\tFirst-party\r\n", i, i%2)
	}
	policy += "AS201\tSHARED_INFRA\tShared\tNote\r\n"
	prefix := "# pinned origins\n8.8.8.0/24 # AS100,AS201\n8.8.8.8/32 # AS110,AS101\n2001:4860::/32 # AS102\n"
	assets := map[string]any{}
	for name, data := range map[string]string{"geoip_RU_company_asn_core_bgp_prefixes.txt": prefix, "geoip_RU_company_asn_policy.tsv": policy} {
		assets[name] = map[string]any{"size": len(data), "sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(data)))}
	}
	proof, _ := json.Marshal(map[string]any{"repository": "SpeedeMiner/Geoip-ru-server", "tag": "latest-geoip-client-v41", "assets": assets, "validated_core_prefixes": 3, "release_id": 1234567890123456789})
	return []byte(policy), []byte(prefix), proof
}
