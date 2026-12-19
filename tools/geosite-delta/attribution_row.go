package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"sort"
	"strings"
)

// Keep the attribution oracle independent of the semantic gate's indexed
// coverage calculation. Do not normalize the original typed DAT strings.
func attributionDifference(from, to rules) []string {
	out := []string{}
	covered := func(host string, root bool) bool {
		if !root && to.full[host] {
			return true
		}
		for suffix := range to.roots {
			if host == suffix || strings.HasSuffix(host, "."+suffix) {
				return true
			}
		}
		return false
	}
	for host := range from.roots {
		if !covered(host, true) {
			out = append(out, "domain:"+host)
		}
	}
	for host := range from.full {
		if !covered(host, false) {
			out = append(out, "full:"+host)
		}
	}
	sort.Strings(out)
	return out
}

func attributionRow(baseline, candidate string) (map[string]any, error) {
	oldRaw, err := os.ReadFile(baseline)
	if err != nil {
		return nil, err
	}
	newRaw, err := os.ReadFile(candidate)
	if err != nil {
		return nil, err
	}
	old, err := decodeTypedData(oldRaw, false)
	if err != nil {
		return nil, err
	}
	if err := checkPublishedCategories(old); err != nil {
		return nil, err
	}
	now, err := decodeTypedData(newRaw, false)
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"RU", "BLOCK"} {
		if _, ok := now[name]; !ok {
			return nil, fmt.Errorf("GeoSite Light DAT must contain RU and BLOCK")
		}
	}
	protected := len(old) == len(now)
	for name, r := range old {
		if name != "RU" {
			other, ok := now[name]
			protected = protected && ok && maps.Equal(r.roots, other.roots) && maps.Equal(r.full, other.full)
		}
	}
	lost, added := attributionDifference(old["RU"], now["RU"]), attributionDifference(now["RU"], old["RU"])
	return map[string]any{
		"ru_rules": len(old["RU"].full) + len(old["RU"].roots),
		"lost":     lost, "added": added, "ru_lost": len(lost), "ru_added": len(added),
		"protected_identical": protected,
		"typed_identical":     protected && maps.Equal(old["RU"].roots, now["RU"].roots) && maps.Equal(old["RU"].full, now["RU"].full),
		"dat_identical":       bytes.Equal(oldRaw, newRaw),
		"sha256":              fmt.Sprintf("%x", sha256.Sum256(newRaw)),
	}, nil
}

func attributionRowCommand(baseline, candidate string) error {
	row, err := attributionRow(baseline, candidate)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(row)
}
