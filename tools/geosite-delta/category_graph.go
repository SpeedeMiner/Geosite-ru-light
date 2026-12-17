package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

var categoryTarget = regexp.MustCompile(`^[A-Za-z0-9_.!+-]+$`)
var categoryBan = regexp.MustCompile(`(^|[-_.])ban([-_.]|$)`)

type categoryGraphResult struct {
	Selected []string `json:"selected"`
	Missing  []string `json:"missing"`
	Suffixes []string `json:"suffixes"`
}

func categorySpace(r rune) bool {
	return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f
}

func categoryLineBreak(r rune) bool {
	return strings.ContainsRune("\n\r\v\f\x1c\x1d\x1e\u0085\u2028\u2029", r)
}

func excludedV2flyCategory(name string) bool {
	switch name {
	case "", "private", "tld-ru", "category-geoblock-ru":
		return true
	}
	return negativeCategoryName(name)
}

func negativeCategoryName(name string) bool {
	for _, marker := range []string{"blocked", "geoblock", "re-filter", "refilter"} {
		if strings.Contains(name, marker) {
			return true
		}
	}
	return categoryBan.MatchString(name)
}

// Preserve the Python lower mapping for dotted capital I before ASCII prefix checks.
func categoryLower(value string) string {
	return strings.ToLower(strings.ReplaceAll(value, "İ", "i\u0307"))
}

// Selection accepts an unqualified include with optional space after the
// colon. The legacy direct-extraction grammar is a subset of this grammar.
func categorySelectionChild(line string) string {
	if !strings.HasPrefix(categoryLower(line), "include:") {
		return ""
	}
	parts := strings.FieldsFunc(line[len("include:"):], categorySpace)
	if len(parts) == 1 && categoryTarget.MatchString(parts[0]) {
		return strings.ToLower(parts[0])
	}
	return ""
}

func categorySuffix(line string) string {
	parts := strings.FieldsFunc(line, categorySpace)
	if len(parts) == 0 {
		return ""
	}
	for _, prefix := range []string{"full:", "regexp:", "keyword:", "include:"} {
		if strings.HasPrefix(categoryLower(parts[0]), prefix) {
			return ""
		}
	}
	for _, attr := range parts[1:] {
		if strings.ToLower(attr) != "@ru" {
			return ""
		}
	}
	return strings.TrimPrefix(parts[0], "domain:")
}

func categoryGraph(data string, roots []string) (categoryGraphResult, error) {
	result := categoryGraphResult{Selected: []string{}, Missing: []string{}, Suffixes: []string{}}
	seen := map[string]bool{}
	suffixes := map[string]bool{}
	var visit func(string) error
	visit = func(name string) error {
		if seen[name] || excludedV2flyCategory(name) {
			return nil
		}
		seen[name] = true
		// Root names are normalized before traversal. Include names
		// are restricted to the legacy ASCII grammar before reaching here.
		if filepath.Base(name) != name {
			return fmt.Errorf("invalid v2fly category name %q", name)
		}
		path := filepath.Join(data, name)
		info, err := os.Stat(path)
		if os.IsNotExist(err) || err == nil && !info.Mode().IsRegular() {
			result.Missing = append(result.Missing, name)
			return nil
		}
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil || !utf8.Valid(raw) {
			return fmt.Errorf("failed to read v2fly category %s: invalid UTF-8 or read error: %v", name, err)
		}
		result.Selected = append(result.Selected, name)
		for _, rawLine := range strings.FieldsFunc(string(raw), categoryLineBreak) {
			line, _, _ := strings.Cut(rawLine, "#")
			line = strings.TrimFunc(line, categorySpace)
			if child := categorySelectionChild(line); child != "" {
				if err := visit(child); err != nil {
					return err
				}
			}
			// The old extraction visited every selected category, not only
			// direct-child edges. No direct child can be outside selection.
			if suffix := categorySuffix(line); suffix != "" {
				suffixes[suffix] = true
			}
		}
		return nil
	}
	for _, root := range roots {
		if err := visit(root); err != nil {
			return result, err
		}
	}
	for suffix := range suffixes {
		result.Suffixes = append(result.Suffixes, suffix)
	}
	sort.Strings(result.Selected)
	sort.Strings(result.Missing)
	sort.Strings(result.Suffixes)
	return result, nil
}

// Discover the same dynamic roots as the legacy Python Path.iterdir/is_file
// scan. Test the original name before trimming and follow file symlinks.
func categoryDynamicRoots(data string) ([]string, error) {
	entries, err := os.ReadDir(data)
	if err != nil {
		return nil, err
	}
	roots := []string{}
	lower := cases.Lower(language.Und)
	for _, entry := range entries {
		name := entry.Name()
		info, err := os.Stat(filepath.Join(data, name))
		if os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EBADF) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || strings.HasPrefix(name, ".") {
			continue
		}
		// The old JSON handoff replaces surrogate-escaped filename bytes
		// with RuneError; valid UTF-8 keeps its original code points.
		name = string([]rune(name))
		if strings.HasSuffix(lower.String(name), "-ru") {
			roots = append(roots, lower.String(strings.TrimFunc(name, categorySpace)))
		}
	}
	return roots, nil
}

// ASCII names need only the legacy strip/lower, label-size and final
// grammar checks. Non-ASCII names still use Python's IDNA 2003 codec:
// IDNA 2008/UTS #46 is not an equivalent replacement (e.g. sharp s).
func normalizeCategorySuffixes(tokens []string, python string) ([]string, error) {
	var normalized, unicodeTokens []string
	for _, token := range tokens {
		ascii := true
		for i := 0; i < len(token); i++ {
			if token[i] >= utf8.RuneSelf {
				ascii = false
				break
			}
		}
		if !ascii {
			unicodeTokens = append(unicodeTokens, token)
			continue
		}
		token = strings.ToLower(strings.Trim(token, "."))
		if !manifestDomain.MatchString(token) {
			continue
		}
		valid := true
		for _, label := range strings.Split(token, ".") {
			if len(label) > 63 {
				valid = false
				break
			}
		}
		if valid {
			normalized = append(normalized, token)
		}
	}
	if len(unicodeTokens) == 0 {
		return normalized, nil
	}
	// Preserve the exact legacy Unicode mapping, including rejection of
	// invalid tokens. A failed interpreter is fatal, not a partial manifest.
	const codec = `import json, sys
normalized = []
for token in json.load(sys.stdin):
    try:
        normalized.append(token.strip(".").lower().encode("idna").decode("ascii"))
    except UnicodeError:
        continue
json.dump(normalized, sys.stdout)
`
	raw, err := json.Marshal(unicodeTokens)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(python, "-c", codec)
	cmd.Stdin = bytes.NewReader(raw)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("IDNA 2003 normalization: %w", err)
	}
	var extra []string
	if err := json.Unmarshal(out, &extra); err != nil {
		return nil, fmt.Errorf("IDNA 2003 normalization: %w", err)
	}
	return append(normalized, extra...), nil
}

func categoryGraphCommand(args []string) error {
	if len(args) == 5 && args[0] == "generate" {
		roots, err := categoryDynamicRoots(args[1])
		if err != nil {
			return err
		}
		graph, err := categoryManifest(args[1], roots)
		if err != nil {
			return err
		}
		if len(graph.Missing) == 0 {
			graph.Suffixes, err = normalizeCategorySuffixes(graph.Suffixes, args[4])
			if err != nil {
				return err
			}
		}
		return writeCategoryManifest(graph, args[2], args[3], "v2fly-corporate-extra-domains.txt", os.Stdout)
	}

	if len(args) == 2 && args[0] == "manifest-auto" {
		roots, err := categoryDynamicRoots(args[1])
		if err != nil {
			return err
		}
		result, err := categoryManifest(args[1], roots)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	}
	if len(args) == 3 && args[0] == "write" {
		var graph categoryManifestResult
		if err := json.NewDecoder(os.Stdin).Decode(&graph); err != nil {
			return err
		}
		return writeCategoryManifest(graph, args[1], args[2], "v2fly-corporate-extra-domains.txt", os.Stdout)
	}

	manifest := len(args) == 2 && args[0] == "manifest"
	if manifest {
		args = args[1:]
	}
	if len(args) != 1 {
		return fmt.Errorf("category-graph requires a v2fly data directory")
	}
	var roots []string
	if err := json.NewDecoder(os.Stdin).Decode(&roots); err != nil {
		return err
	}
	if manifest {
		result, err := categoryManifest(args[0], roots)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	}
	result, err := categoryGraph(args[0], roots)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

// categoryManifest owns the fixed category inventory and keeps the legacy
// ordering. Dynamic -ru roots are normalized before calling categoryManifest.
var optionalRUCategories = strings.Fields("2gis aviasales autoru avito dzen kinopoisk mailru mailru-group max mosmetro mts ok okko ozon rutube sokolov wildberries wb wink x5 yandex beget carrotquest cdek comssone drweb envybox habr gismeteo group-ib headhunter ideco-ru kaspersky kontur mindbox myoffice-ru netcraze nic-ru positive-technologies regru selectel servicepipe skyeng smena tilda timeweb ucoz whoosh megafon mts-ru rostelecom t2-ru vk sberbank tinkoff alfabank vtb gazprombank")

var externalRUCategories = map[string]string{
	"hydra":    "whitelist private category-ru",
	"mvrvntn":  "category-ru",
	"yularzhi": "category-ru private",
	"kirill":   "category-ru",
	"grimbird": "category-ru-whitelist ozon ru-analytics ru-cdn ru-finance ru-medical ru-retail-extra ru-transport ru-tv ru-whitelist-extended swift",
}

var hydraAppendCategories = strings.Fields("apple epicgames escapefromtarkov faceit github google-deepmind google-play microsoft pinterest riot steam telegram twitch twitch-ads youtube win-spy")

type categoryManifestResult struct {
	categoryGraphResult
	Manifest         []string `json:"manifest"`
	OptionalMissing  []string `json:"optional_missing"`
	OptionalTotal    int      `json:"optional_total"`
	HydraAppend      []string `json:"hydra_append"`
	ExcludedExternal []string `json:"excluded_external"`
}

func categoryManifest(data string, dynamicRoots []string) (categoryManifestResult, error) {
	result := categoryManifestResult{OptionalMissing: []string{}, ExcludedExternal: []string{}, OptionalTotal: len(optionalRUCategories)}
	roots := append([]string{"category-ru", "category-ip-geo-detect"}, dynamicRoots...)
	optional := append([]string(nil), optionalRUCategories...)
	sort.Strings(optional)
	for _, name := range optional {
		info, err := os.Stat(filepath.Join(data, name))
		if os.IsNotExist(err) || err == nil && !info.Mode().IsRegular() {
			result.OptionalMissing = append(result.OptionalMissing, name)
			continue
		}
		if err != nil {
			return result, err
		}
		roots = append(roots, name)
	}
	graph, err := categoryGraph(data, roots)
	if err != nil {
		return result, err
	}
	result.categoryGraphResult = graph
	for _, name := range graph.Selected {
		result.Manifest = append(result.Manifest, "runetfreedom|"+name)
	}
	for source, names := range externalRUCategories {
		for _, name := range strings.Fields(names) {
			// External private is intentionally retained; only negative-name
			// patterns are forbidden (not the v2fly-specific exclusions).
			if negativeCategoryName(name) {
				result.ExcludedExternal = append(result.ExcludedExternal, source+"|"+name)
				continue
			}
			result.Manifest = append(result.Manifest, source+"|"+name)
		}
	}
	sort.Strings(result.Manifest)
	result.Manifest = slices.Compact(result.Manifest)
	sort.Strings(result.ExcludedExternal)
	for _, name := range hydraAppendCategories {
		result.HydraAppend = append(result.HydraAppend, "hydra|"+name)
	}
	return result, nil
}

// The compatibility caller supplies IDNA-2003-normalized suffix tokens.
// Keep the legacy ASCII validation, exact sorted output and diagnostic order.
var manifestDomain = regexp.MustCompile(`^[a-z0-9-]+(?:\.[a-z0-9-]+)+$`)

func writeCategoryManifest(graph categoryManifestResult, output, appendOutput, directOutput string, stdout io.Writer) error {
	if len(graph.Missing) != 0 {
		fmt.Fprintln(stdout, "\nERROR: required v2fly include categories are missing:")
		for _, name := range graph.Missing {
			fmt.Fprintf(stdout, "  - %s\n", name)
		}
		return fmt.Errorf("missing required v2fly include categories")
	}
	fmt.Fprintf(stdout, "\nOptional standalone categories present: %d/%d\n", graph.OptionalTotal-len(graph.OptionalMissing), graph.OptionalTotal)
	if len(graph.OptionalMissing) != 0 {
		fmt.Fprintln(stdout, "Optional standalone categories absent in current v2fly data (not fatal):")
		for _, name := range graph.OptionalMissing {
			fmt.Fprintf(stdout, "  - %s\n", name)
		}
	}
	var domains []string
	for _, token := range graph.Suffixes {
		if manifestDomain.MatchString(token) {
			domains = append(domains, token)
		}
	}
	sort.Strings(domains)
	domains = slices.Compact(domains)
	if len(domains) == 0 {
		return fmt.Errorf("empty direct v2fly corporate domain extraction")
	}
	var direct strings.Builder
	direct.WriteString("# Generated positive v2fly suffix rules\n")
	for _, domain := range domains {
		fmt.Fprintf(&direct, "domain:%s\n", domain)
	}
	if err := os.WriteFile(directOutput, []byte(direct.String()), 0666); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Direct v2fly positive RU-tree suffix rules: %d\n", len(domains))
	for _, item := range graph.ExcludedExternal {
		fmt.Fprintf(stdout, "Excluded negative external category: %s\n", item)
	}
	if err := os.WriteFile(output, []byte(strings.Join(graph.Manifest, "\n")+"\n"), 0666); err != nil {
		return err
	}
	if err := os.WriteFile(appendOutput, []byte(strings.Join(graph.HydraAppend, "\n")+"\n"), 0666); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "\n========================================\nRU CATEGORY MANIFEST\n========================================\nManifest entries: %d\nManifest written to: %s\nExcluded v2fly categories: 3 fixed names + negative-name patterns\nExcluded negative external categories: %d\n", len(graph.Manifest), output, len(graph.ExcludedExternal))
	return nil
}
