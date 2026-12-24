package corporate

import (
	"net/netip"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
	"golang.org/x/net/idna"
)

var CTIDNA = idna.New(idna.MapForLookup(), idna.Transitional(true))

func VerifyCorporateCoreReceipt(raw, policy, prefix []byte) (*CorporateCoreInventory, error) {
	return verifyCorporateCoreReceipt(raw, policy, prefix)
}
func MatchCorporateCore(p CorporatePolicy, rows []CorporateCorePrefix, queries map[string][]string) (map[string]CorporateCoreMatch, error) {
	return matchCorporateCore(p, rows, queries)
}
func ReadASNInventory(policyFile, prefixFile string) (map[string][2]string, []ASNPrefix, error) {
	return readASNInventory(policyFile, prefixFile)
}
func OriginFor(ip netip.Addr, prefixes []ASNPrefix) ASNPrefix { return originFor(ip, prefixes) }
func ASNDenylist(raw string) []string                         { return asnDenylist(raw) }
func ASNDenied(host string, deny []string) bool               { return asnDenied(host, deny) }
func PublicASNIP(ip netip.Addr) bool                          { return common.PublicASNIP(ip) }
func RotateDiscoveryInventory(names []string, quota int, cursor string) ([]string, string) {
	return rotateDiscoveryInventory(names, quota, cursor)
}
func CTNormalize(s string) string           { return ctNormalize(s) }
func CTInt(v any) (int64, bool)             { return ctInt(v) }
func CTSorted(set map[string]bool) []string { return ctSorted(set) }
