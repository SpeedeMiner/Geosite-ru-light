package geosite

import (
	"fmt"
	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/proto"
	"os"
	"strings"
)

type Rules struct {
	Roots  map[string]bool
	Full   map[string]bool
	Opaque map[string]bool
}

// DecodeWithProto returns both views from the same immutable input bytes.
func DecodeWithProto(path string) (map[string]Rules, *router.GeoSiteList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var db router.GeoSiteList
	if err = proto.Unmarshal(data, &db); err != nil {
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
			name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d.Value)), ".")
			switch d.Type {
			case router.Domain_RootDomain:
				r.Roots[name] = true
			case router.Domain_Full:
				r.Full[name] = true
			default:
				// Regex / Plain / future types cannot be reduced to suffix semantics.
				// Preserve their exact original encoding as a conservative regression gate.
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
	v := domain
	for {
		if r.Roots[v] {
			return true
		}
		ix := strings.IndexByte(v, '.')
		if ix < 0 {
			return false
		}
		v = v[ix+1:]
	}
}
