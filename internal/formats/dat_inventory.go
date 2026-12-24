package formats

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
)

// Export the strict, original typed strings for remaining Python consumers.
// No canonicalization or coverage expansion; omit empty rule groups as before.
func datInventoryCommand(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: geosite-delta dat-inventory DAT")
	}
	categories, err := formatCategories(args[0])
	if err != nil {
		return err
	}
	out := make(map[string]map[string][]string, len(categories))
	for category, r := range categories {
		groups := make(map[string][]string, 2)
		for _, group := range []struct {
			field string
			hosts map[string]bool
		}{{"domain", r.Full}, {"domain_suffix", r.Roots}} {
			if len(group.hosts) == 0 {
				continue
			}
			hosts := make([]string, 0, len(group.hosts))
			for host := range group.hosts {
				hosts = append(hosts, host)
			}
			sort.Strings(hosts)
			groups[group.field] = hosts
		}
		out[category] = groups
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
func DatInventoryCommand(args []string) error { return datInventoryCommand(args) }
