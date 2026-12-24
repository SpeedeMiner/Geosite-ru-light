package observability

import (
	"os"
	"strings"
)

func init() {
	defaultDeps = Deps{
		DiscoveryDeny: func(path string) ([]string, error) {
			raw, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			var out []string
			for _, line := range strings.Split(string(raw), "\n") {
				line = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(line), "."))
				if line != "" && !strings.HasPrefix(line, "#") {
					out = append(out, line)
				}
			}
			return out, nil
		},
		DiscoveryShared: func(host string, deny []string) bool {
			for _, suffix := range deny {
				if host == suffix || strings.HasSuffix(host, "."+suffix) {
					return true
				}
			}
			return false
		},
		Covered: func(ruleset RuleSet, domain string, _ bool) bool {
			for root := range ruleset.Roots {
				if domain == root || strings.HasSuffix(domain, "."+root) {
					return true
				}
			}
			return false
		},
		CompactTarget: func(domain string) bool {
			for _, suffix := range []string{"ru", "su", "by", "kz", "xn--90ais", "xn--80ao21a", "xn--p1ai", "moscow", "tatar", "xn--80adxhks", "xn--p1acf", "xn--d1acj3b", "xn--c1avg", "xn--j1aef", "xn--80aswg", "xn--80asehdb", "yandex", "sber"} {
				if strings.HasSuffix(domain, "."+suffix) {
					return true
				}
			}
			return false
		},
	}
}
