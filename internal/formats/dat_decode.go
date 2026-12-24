package formats

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
)

type Rules struct {
	Roots  map[string]bool
	Full   map[string]bool
	Opaque map[string]bool
}

type rules = Rules

// DecodeWithProto decodes a GeoSite DAT and returns its typed categories and protobuf.
func DecodeWithProto(path string) (map[string]Rules, *router.GeoSiteList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var db router.GeoSiteList
	if err := proto.Unmarshal(data, &db); err != nil {
		return nil, nil, err
	}
	out := make(map[string]Rules)
	for _, site := range db.Entry {
		if site == nil {
			continue
		}
		cat := strings.ToUpper(strings.TrimSpace(site.CountryCode))
		if cat == "" {
			return nil, nil, fmt.Errorf("empty category in %s", path)
		}
		if _, duplicate := out[cat]; duplicate {
			return nil, nil, fmt.Errorf("duplicate category %s in %s", cat, path)
		}
		r := Rules{Roots: make(map[string]bool), Full: make(map[string]bool), Opaque: make(map[string]bool)}
		for _, d := range site.Domain {
			if d == nil {
				continue
			}
			name := common.NormalizeHostBase(d.Value)
			if trimmed := strings.TrimSpace(d.Value); strings.HasSuffix(trimmed, "..") {
				name = strings.TrimSuffix(strings.ToLower(trimmed), ".")
			}
			switch d.Type {
			case router.Domain_RootDomain:
				r.Roots[name] = true
			case router.Domain_Full:
				r.Full[name] = true
			default:
				r.Opaque[fmt.Sprintf("%v:%s", d.Type, strings.TrimSpace(d.Value))] = true
			}
		}
		out[cat] = r
	}
	return out, &db, nil
}

func Decode(path string) (map[string]Rules, error) {
	indexed, _, err := DecodeWithProto(path)
	return indexed, err
}

func Covered(r Rules, domain string, isRoot bool) bool {
	if !isRoot && r.Full[domain] {
		return true
	}
	for {
		if r.Roots[domain] {
			return true
		}
		ix := strings.IndexByte(domain, '.')
		if ix < 0 {
			return false
		}
		domain = domain[ix+1:]
	}
}

func Differences(from, to Rules) []string {
	var out []string
	for d := range from.Roots {
		if !Covered(to, d, true) {
			out = append(out, "domain:"+d)
		}
	}
	for d := range from.Full {
		if !Covered(to, d, false) {
			out = append(out, "full:"+d)
		}
	}
	for d := range from.Opaque {
		if !to.Opaque[d] {
			out = append(out, "Opaque:"+d)
		}
	}
	sort.Strings(out)
	return out
}

func RejectedSubtreeConflict(r Rules, zone string) string {
	if Covered(r, zone, false) {
		return "parent or apex covers " + zone
	}
	suffix := "." + zone
	for root := range r.Roots {
		if strings.HasSuffix(root, suffix) {
			return "domain:" + root
		}
	}
	for full := range r.Full {
		if strings.HasSuffix(full, suffix) {
			return "full:" + full
		}
	}
	return ""
}

func RuleCoveredByCandidate(candidate Rules, rule string) bool {
	if strings.HasPrefix(rule, "domain:") {
		return Covered(candidate, strings.TrimPrefix(rule, "domain:"), true)
	}
	if strings.HasPrefix(rule, "full:") {
		return Covered(candidate, strings.TrimPrefix(rule, "full:"), false)
	}
	return false
}
