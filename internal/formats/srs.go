package formats

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"unicode/utf8"
)

const srsChecksum = "geosite_srs.sha256sum"

func srsName(category string) string { return "geosite_" + category + ".srs" }

func srsFields(r rules) map[string][]string {
	out := map[string][]string{}
	for field, hosts := range map[string]map[string]bool{"domain": r.Full, "domain_suffix": r.Roots} {
		for host := range hosts {
			out[field] = append(out[field], host)
		}
		sort.Strings(out[field])
	}
	return out
}

func srsRoundTrip(name string, expected rules, decoded []byte) (rules, error) {
	actual := rules{Full: map[string]bool{}, Roots: map[string]bool{}}
	var doc struct {
		Version int                          `json:"version"`
		Rules   []map[string]json.RawMessage `json:"rules"`
	}
	if !utf8.Valid(decoded) || json.Unmarshal(decoded, &doc) != nil || doc.Version != 1 || len(doc.Rules) != 1 {
		return actual, fmt.Errorf("%s: unexpected rule-set structure", name)
	}
	fields := srsFields(expected)
	if len(doc.Rules[0]) != len(fields) {
		return actual, fmt.Errorf("%s: changed match types", name)
	}
	for field, hosts := range fields {
		raw, ok := doc.Rules[0][field]
		if !ok {
			return actual, fmt.Errorf("%s: changed match types", name)
		}
		var observed []string
		if len(raw) > 0 && raw[0] == '"' {
			var one string
			if err := json.Unmarshal(raw, &one); err != nil {
				return actual, err
			}
			observed = []string{one}
		} else if err := json.Unmarshal(raw, &observed); err != nil {
			return actual, err
		}
		sort.Strings(observed)
		if len(observed) != len(hosts) {
			return actual, fmt.Errorf("%s: %s changed after decompilation", name, field)
		}
		target := actual.Full
		if field == "domain_suffix" {
			target = actual.Roots
		}
		for i, host := range observed {
			if host != hosts[i] {
				return actual, fmt.Errorf("%s: %s changed after decompilation", name, field)
			}
			target[host] = true
		}
	}
	return actual, nil
}

func compileSRS(compiler, work, category string, expected rules) error {
	name := srsName(category)
	binary, source, decoded := filepath.Join(work, name), filepath.Join(work, "source.json"), filepath.Join(work, "decompiled.json")
	data, err := json.Marshal(map[string]any{"version": 1, "rules": []map[string][]string{srsFields(expected)}})
	if err != nil {
		return err
	}
	if err = os.WriteFile(source, append(data, '\n'), 0644); err != nil {
		return err
	}
	if err = runFormatCompiler(compiler, "rule-set", "compile", "-o", binary, source); err != nil {
		return err
	}
	if _, err = formatBinary(binary); err != nil {
		return err
	}
	if err = runFormatCompiler(compiler, "rule-set", "decompile", "-o", decoded, binary); err != nil {
		return err
	}
	data, err = os.ReadFile(decoded)
	if err != nil {
		return err
	}
	observed, err := srsRoundTrip(name, expected, data)
	if err != nil {
		return err
	}
	if path := os.Getenv("GEOSITE_ROUTING_ASSERTIONS"); category == "RU" && path != "" {
		if err = checkFormatAssertions(path, observed, name); err != nil {
			return err
		}
	}
	fmt.Printf("%s: %d exact, %d suffix\n", name, len(expected.Full), len(expected.Roots))
	return nil
}

func srsCommand(args []string) error {
	flags := flag.NewFlagSet("srs-build", flag.ContinueOnError)
	dat := flags.String("dat", "", "validated DAT")
	output := flags.String("output-dir", ".", "output directory")
	compiler := flags.String("sing-box", "sing-box", "pinned sing-box binary")
	workers := flags.Int("workers", 2, "parallel workers (1..4)")
	compare := flags.Bool("compare-sequential", false, "compare with sequential build")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dat == "" || *compiler == "" || flags.NArg() != 0 {
		return fmt.Errorf("srs-build requires --dat and --sing-box")
	}
	categories, err := formatCategories(*dat)
	if err != nil {
		return err
	}
	return buildFormat(categories, *compiler, *output, *workers, *compare, ".srs", srsChecksum, compileSRS)
}

func SRSCommand(args []string) error { return srsCommand(args) }
