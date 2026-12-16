package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/language"
	"google.golang.org/protobuf/encoding/protowire"
)

// Upstream PRIVATE is not a published Light category: attributes are opaque,
// unsupported kinds and duplicate singular rule fields do not contribute.
func arpaPrivate(data []byte) (rules, error) {
	r := rules{full: map[string]bool{}, roots: map[string]bool{}}
	found := false
	lower := cases.Lower(language.Und)
	for len(data) > 0 {
		site, tail, err := candidateBytes(data, 1)
		if err != nil {
			return r, err
		}
		data = tail
		var names []string
		var domains [][]byte
		for len(site) > 0 {
			num, _, n := protowire.ConsumeTag(site)
			if n < 0 || (num != 1 && num != 2) {
				return r, fmt.Errorf("unexpected upstream category field")
			}
			value, rest, err := candidateBytes(site, num)
			if err != nil {
				return r, err
			}
			site = rest
			if num == 1 {
				for _, b := range value {
					if b > 127 {
						return r, fmt.Errorf("non-ASCII upstream category")
					}
				}
				names = append(names, strings.ToLower(string(value)))
			} else {
				domains = append(domains, value)
			}
		}
		if len(names) != 1 || names[0] != "private" {
			continue
		}
		if found {
			return r, fmt.Errorf("duplicate PRIVATE source category")
		}
		found = true
		for _, domain := range domains {
			var kinds []uint64
			var hosts []string
			for len(domain) > 0 {
				num, typ, n := protowire.ConsumeTag(domain)
				if n < 0 {
					return r, fmt.Errorf("invalid upstream rule tag")
				}
				switch {
				case num == 1 && typ == protowire.VarintType:
					kind, m := protowire.ConsumeVarint(domain[n:])
					if m < 0 {
						return r, fmt.Errorf("invalid upstream rule type")
					}
					kinds = append(kinds, kind)
					domain = domain[n+m:]
				case num == 2 || num == 3:
					value, rest, err := candidateBytes(domain, num)
					if err != nil {
						return r, err
					}
					if num == 2 {
						if !utf8.Valid(value) {
							return r, fmt.Errorf("invalid upstream rule UTF-8")
						}
						hosts = append(hosts, lower.String(string(value)))
					}
					domain = rest
				default:
					return r, fmt.Errorf("unexpected upstream rule field")
				}
			}
			if len(kinds) == 1 && len(hosts) == 1 {
				switch kinds[0] {
				case 2:
					r.roots[hosts[0]] = true
				case 3:
					r.full[hosts[0]] = true
				}
			}
		}
	}
	if !found {
		return r, fmt.Errorf("missing PRIVATE source category")
	}
	return r, nil
}

func arpaInventory(args []string) error {
	if len(args) != 5 {
		return fmt.Errorf("usage: geosite-delta attribution arpa ROLLING FLOOR HYDRA YULARZHI OUTPUT")
	}
	inputs := map[string]string{}
	var sets [4]rules
	for i, name := range []string{"rolling", "floor", "hydra", "yularzhi"} {
		raw, err := os.ReadFile(args[i])
		if err != nil {
			return err
		}
		inputs[name] = fingerprintSHA(raw)
		if i < 2 {
			categories, err := decodeTypedData(raw, false)
			if err != nil {
				return err
			}
			if err := checkPublishedCategories(categories); err != nil {
				return err
			}
			sets[i] = categories["RU"]
		} else {
			sets[i], err = arpaPrivate(raw)
			if err != nil {
				return err
			}
		}
	}
	rows := []map[string]any{}
	floorExact, floorCoverage := 0, 0
	sourceNames := []string{"hydra|private", "yularzhi|private"}
	var counts [2][3]int
	for _, root := range []bool{false, true} {
		typed := func(r rules) map[string]bool {
			if root {
				return r.roots
			}
			return r.full
		}
		var hosts []string
		for host := range typed(sets[0]) {
			if host == "arpa" || strings.HasSuffix(host, ".arpa") {
				hosts = append(hosts, host)
			}
		}
		slices.Sort(hosts)
		for _, host := range hosts {
			prefix := "full:"
			if root {
				prefix = "domain:"
			}
			exact, effective := typed(sets[1])[host], covered(sets[1], host, root)
			if exact {
				floorExact++
			}
			if effective {
				floorCoverage++
			}
			sourceExact, sourceSame, sourceEffective := []string{}, []string{}, []string{}
			for i, name := range sourceNames {
				s := sets[i+2]
				if typed(s)[host] {
					sourceExact = append(sourceExact, name)
					counts[i][0]++
				}
				if s.roots[host] || s.full[host] {
					sourceSame = append(sourceSame, name)
					counts[i][1]++
				}
				if covered(s, host, root) {
					sourceEffective = append(sourceEffective, name)
					counts[i][2]++
				}
			}
			rows = append(rows, map[string]any{"rule": prefix + host, "floor_exact_typed": exact,
				"floor_effective_coverage": effective, "source_exact_typed": sourceExact,
				"source_same_name": sourceSame, "source_effective_coverage": sourceEffective})
		}
	}
	report := map[string]any{"schema_version": 1, "production_authorization": false, "reference_count": 96,
		"observed_count": len(rows), "floor_exact_typed": floorExact, "floor_effective_coverage": floorCoverage,
		"rows": rows, "inputs": inputs, "note": "Source membership from this build's upstream inputs, not historical attribution of the published bytes. No deletion proposed."}
	compact, err := fingerprintJSON(report)
	if err != nil {
		return err
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, compact, "", "  "); err != nil {
		return err
	}
	pretty.WriteByte('\n')
	if err := os.WriteFile(args[4], pretty.Bytes(), 0644); err != nil {
		return err
	}
	fmt.Println("ARPA inventory:", len(rows), "floor:", floorCoverage, "floor_exact:", floorExact)
	for i, name := range sourceNames {
		fmt.Println("ARPA source:", name, "typed:", counts[i][0], "same_name:", counts[i][1], "effective:", counts[i][2])
	}
	return nil
}
