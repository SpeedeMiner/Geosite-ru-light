package observability

import "github.com/SpeedeMiner/Geosite-ru-light/internal/common"

// Deps contains the small set of operations owned by the command package.
// Keeping these callbacks at the package boundary avoids importing tools/geosite-delta.
type Deps struct {
	ReadLogicalState func([]byte) (map[string]any, error)
	DiscoveryDeny    func(string) ([]string, error)
	DiscoveryShared  func(string, []string) bool
	Covered          func(RuleSet, string, bool) bool
	CompactTarget    func(string) bool
}

type RuleSet struct{ Roots, Full, Opaque map[string]bool }

func canonicalJSON(value any) ([]byte, error) { return common.CanonicalJSON(value) }

var defaultDeps Deps

func firstDeps(deps []Deps) Deps {
	if len(deps) == 0 {
		return defaultDeps
	}
	return deps[0]
}
