package formats

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const mrsChecksum = "geosite_mrs.sha256sum"

func mrsName(category string) string { return "geosite_" + category + ".mrs" }

func formatCategories(path string) (map[string]rules, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	categories, err := decodeTypedData(raw, false)
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"RU", "BLOCK"} {
		if _, ok := categories[name]; !ok {
			return nil, fmt.Errorf("GeoSite Light DAT must contain RU and BLOCK")
		}
	}
	return categories, nil
}

func mrsHost(host string) error {
	for _, label := range strings.Split(host, ".") {
		if label == "" {
			return fmt.Errorf("unrepresentable MRS domain: %q", host)
		}
		for _, ch := range label {
			if !unicode.IsLetter(ch) && !unicode.IsDigit(ch) && ch != '-' && ch != '_' {
				return fmt.Errorf("unrepresentable MRS domain: %q", host)
			}
		}
	}
	return nil
}

func mrsLines(r rules) (string, error) {
	var lines []string
	for _, group := range []struct {
		hosts  map[string]bool
		prefix string
	}{{r.Full, ""}, {r.Roots, "+."}} {
		names := make([]string, 0, len(group.hosts))
		for host := range group.hosts {
			if err := mrsHost(host); err != nil {
				return "", err
			}
			names = append(names, host)
		}
		sort.Strings(names)
		for _, host := range names {
			lines = append(lines, group.prefix+host+"\n")
		}
	}
	return strings.Join(lines, ""), nil
}

// Match Python splitlines(), including CRLF and empty interior lines. No
// normalization of host strings or match types is allowed.
var formatLineBreaks = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\v", "\n", "\f", "\n", "\x1c", "\n", "\x1d", "\n", "\x1e", "\n", "\u0085", "\n", "\u2028", "\n", "\u2029", "\n")

func mrsRoundTrip(name string, expected rules, decoded string) (rules, error) {
	actual := rules{Full: map[string]bool{}, Roots: map[string]bool{}}
	if !utf8.ValidString(decoded) {
		return actual, fmt.Errorf("invalid MRS decoded UTF-8")
	}
	normalized := formatLineBreaks.Replace(decoded)
	if normalized != "" {
		for _, line := range strings.Split(strings.TrimSuffix(normalized, "\n"), "\n") {
			host := line
			target, kind := actual.Full, "domain"
			if strings.HasPrefix(line, "+.") {
				host = line[2:]
				target, kind = actual.Roots, "domain_suffix"
			}
			if err := mrsHost(host); err != nil {
				return actual, err
			}
			if target[host] {
				return actual, fmt.Errorf("%s: duplicate decoded %s %q", name, kind, host)
			}
			target[host] = true
		}
	}
	missing, extra := 0, 0
	for _, pair := range [][2]map[string]bool{{expected.Full, actual.Full}, {expected.Roots, actual.Roots}} {
		for host := range pair[0] {
			if !pair[1][host] {
				missing++
			}
		}
		for host := range pair[1] {
			if !pair[0][host] {
				extra++
			}
		}
	}
	if missing != 0 || extra != 0 {
		return actual, fmt.Errorf("%s: round-trip mismatch: %d missing, %d unexpected", name, missing, extra)
	}
	return actual, nil
}

var assertionHost = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)*$`)

// Golden matching is deliberately independent of the semantic gate's index.
func matchesFormatAssertion(host string, r rules) bool {
	if r.Full[host] {
		return true
	}
	for root := range r.Roots {
		if host == root || strings.HasSuffix(host, "."+root) {
			return true
		}
	}
	return false
}

func checkFormatAssertions(path string, r rules, label string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var groups map[string][]string
	if err = json.Unmarshal(raw, &groups); err != nil {
		return err
	}
	positive, negative := groups["must_match_ru"], groups["must_not_match_ru"]
	if len(groups) != 2 || len(positive) == 0 || len(negative) == 0 {
		return fmt.Errorf("invalid or empty routing assertions")
	}
	seen := map[string]bool{}
	for _, group := range [][]string{positive, negative} {
		for _, host := range group {
			if !assertionHost.MatchString(host) || seen[host] {
				return fmt.Errorf("invalid or duplicate assertion hostname")
			}
			seen[host] = true
		}
	}
	if len(seen) < 50 || len(seen) > 100 {
		return fmt.Errorf("expected 50–100 distinct routing assertions")
	}
	var missing, forbidden []string
	for _, host := range positive {
		if !matchesFormatAssertion(host, r) {
			missing = append(missing, host)
		}
	}
	for _, host := range negative {
		if matchesFormatAssertion(host, r) {
			forbidden = append(forbidden, host)
		}
	}
	if len(missing)+len(forbidden) != 0 {
		return fmt.Errorf("%s: missing RU coverage=%v; forbidden RU coverage=%v", label, missing, forbidden)
	}
	fmt.Printf("%s: %d golden routing assertions passed\n", label, len(seen))
	return nil
}

func formatBinary(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, fmt.Errorf("invalid staged format binary: %s", filepath.Base(path))
	}
	return os.ReadFile(path)
}

func runFormatCompiler(compiler string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, compiler, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("format compiler: %w", err)
	}
	return nil
}

func compileMRS(compiler, work, category string, expected rules) error {
	name := mrsName(category)
	binary, source, decoded := filepath.Join(work, name), filepath.Join(work, "source.txt"), filepath.Join(work, "decoded.txt")
	lines, err := mrsLines(expected)
	if err != nil {
		return err
	}
	if err = os.WriteFile(source, []byte(lines), 0644); err != nil {
		return err
	}
	if err = runFormatCompiler(compiler, "convert-ruleset", "domain", "text", source, binary); err != nil {
		return err
	}
	if _, err = formatBinary(binary); err != nil {
		return err
	}
	if err = runFormatCompiler(compiler, "convert-ruleset", "domain", "mrs", binary, decoded); err != nil {
		return err
	}
	text, err := os.ReadFile(decoded)
	if err != nil {
		return err
	}
	observed, err := mrsRoundTrip(name, expected, string(text))
	if err != nil {
		return err
	}
	if path := os.Getenv("GEOSITE_ROUTING_ASSERTIONS"); category == "RU" && path != "" {
		if err = checkFormatAssertions(path, observed, name); err != nil {
			return err
		}
	}
	if err = os.Remove(decoded); err != nil {
		return err
	}
	fmt.Printf("%s: %d exact, %d suffix\n", name, len(expected.Full), len(expected.Roots))
	return nil
}

func buildMRS(categories map[string]rules, compiler, output string, workers int, compare bool) error {
	return buildFormat(categories, compiler, output, workers, compare, ".mrs", mrsChecksum, compileMRS)
}

func buildFormat(categories map[string]rules, compiler, output string, workers int, compare bool, extension, manifest string, compile func(string, string, string, rules) error) error {
	nameFor := func(category string) string { return "geosite_" + category + extension }
	if workers < 1 || workers > 4 {
		return fmt.Errorf("format workers must be in 1..4")
	}
	if err := os.MkdirAll(output, 0755); err != nil {
		return err
	}
	names := make([]string, 0, len(categories))
	allowed := map[string]bool{}
	for category := range categories {
		if !candidateCategory.MatchString(category) {
			return fmt.Errorf("invalid format category")
		}
		names = append(names, category)
		allowed[nameFor(category)] = true
	}
	if len(names) == 0 {
		return fmt.Errorf("invalid format category")
	}
	sort.Strings(names)
	existing, err := os.ReadDir(output)
	if err != nil {
		return err
	}
	for _, entry := range existing {
		if strings.HasPrefix(entry.Name(), "geosite_") && strings.HasSuffix(entry.Name(), extension) && !allowed[entry.Name()] {
			return fmt.Errorf("use a clean output directory, found stale rule-set: %s", entry.Name())
		}
	}
	work, err := os.MkdirTemp(output, ".geosite-"+extension[1:]+"-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	batch := func(label string, count int) (time.Duration, error) {
		base := filepath.Join(work, label)
		if err := os.Mkdir(base, 0755); err != nil {
			return 0, err
		}
		start := time.Now()
		jobs := make(chan int)
		failures := make([]error, len(names))
		var wg sync.WaitGroup
		for i := 0; i < count; i++ {
			wg.Go(func() {
				for j := range jobs {
					category := names[j]
					dir := filepath.Join(base, category)
					e := os.Mkdir(dir, 0755)
					if e == nil {
						e = compile(compiler, dir, category, categories[category])
					}
					failures[j] = e
				}
			})
		}
		for j := range names {
			jobs <- j
		}
		close(jobs)
		wg.Wait()
		for _, e := range failures {
			if e != nil {
				return 0, e
			}
		}
		elapsed := time.Since(start)
		fmt.Printf("FORMAT_TIMING %s workers=%d categories=%d seconds=%.3f\n", label, count, len(names), elapsed.Seconds())
		return elapsed, nil
	}
	elapsed, err := batch("primary", workers)
	if err != nil {
		return err
	}
	if compare {
		serial, err := batch("reference", 1)
		if err != nil {
			return err
		}
		for _, category := range names {
			name := nameFor(category)
			first, e := formatBinary(filepath.Join(work, "primary", category, name))
			if e != nil {
				return e
			}
			second, e := formatBinary(filepath.Join(work, "reference", category, name))
			if e != nil {
				return e
			}
			if string(first) != string(second) {
				return fmt.Errorf("parallel format bytes differ from reference: %s", name)
			}
		}
		fmt.Printf("FORMAT_EQUIVALENT %d/%d binaries; speedup=%.3f\n", len(names), len(names), serial.Seconds()/max(elapsed.Seconds(), 1e-9))
	}
	var checksum strings.Builder
	for _, category := range names {
		name := nameFor(category)
		path := filepath.Join(work, "primary", category, name)
		data, err := formatBinary(path)
		if err != nil {
			return err
		}
		fmt.Fprintf(&checksum, "%x  %s\n", sha256.Sum256(data), name)
	}
	if err = os.WriteFile(filepath.Join(work, manifest), []byte(checksum.String()), 0644); err != nil {
		return err
	}
	// No final output is touched until every compiler and round-trip check passes.
	for _, category := range names {
		name := nameFor(category)
		if err = os.Rename(filepath.Join(work, "primary", category, name), filepath.Join(output, name)); err != nil {
			return err
		}
	}
	return os.Rename(filepath.Join(work, manifest), filepath.Join(output, manifest))
}

func mrsCommand(args []string) error {
	flags := flag.NewFlagSet("mrs-build", flag.ContinueOnError)
	dat := flags.String("dat", "", "validated DAT")
	output := flags.String("output-dir", ".", "output directory")
	compiler := flags.String("mihomo", "", "pinned mihomo binary")
	workers := flags.Int("workers", 2, "parallel workers (1..4)")
	compare := flags.Bool("compare-sequential", false, "compare with sequential build")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dat == "" || *compiler == "" || flags.NArg() != 0 {
		return fmt.Errorf("mrs-build requires --dat and --mihomo")
	}
	categories, err := formatCategories(*dat)
	if err != nil {
		return err
	}
	return buildMRS(categories, *compiler, *output, *workers, *compare)
}

func FormatCategories(path string) (map[string]Rules, error) { return formatCategories(path) }

var FormatLineBreaks = formatLineBreaks

func MRSCommand(args []string) error           { return mrsCommand(args) }
func FormatBinary(path string) ([]byte, error) { return formatBinary(path) }
func CheckFormatAssertions(path string, r Rules, label string) error {
	return checkFormatAssertions(path, r, label)
}
