package discovery

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/geosite"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const discoverFeedMaxBytes = 64 << 20

type discoverFeedSpec struct {
	Name   string
	Target string
}

var defaultDiscoverFeeds = []discoverFeedSpec{
	{
		Name:   "itdog_outside",
		Target: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Russia/outside-raw.lst",
	},
	{
		Name:   "hxehex_whitelist",
		Target: "https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/main/whitelist.txt",
	},
	{
		Name:   "golukon_ru_inside",
		Target: "https://raw.githubusercontent.com/golukon/domains-only-russia/main/ru-available-only-inside",
	},
}

type feedSpecFlag []discoverFeedSpec

func (f *feedSpecFlag) String() string {
	parts := make([]string, 0, len(*f))
	for _, spec := range *f {
		parts = append(parts, spec.Name+"="+spec.Target)
	}
	return strings.Join(parts, ",")
}

func (f *feedSpecFlag) Set(value string) error {
	name, target, ok := strings.Cut(value, "=")
	name = strings.TrimSpace(name)
	target = strings.TrimSpace(target)
	if !ok || name == "" || target == "" {
		return fmt.Errorf("invalid --feed %q: expected name=url_or_path", value)
	}
	if strings.ContainsAny(name, ", \t\r\n|") {
		return fmt.Errorf("invalid feed name %q", name)
	}
	*f = append(*f, discoverFeedSpec{Name: name, Target: target})
	return nil
}

type discoverFeedStats struct {
	Name             string
	Target           string
	TotalLines       int
	EmptyOrComment   int
	Invalid          int
	Filtered18TLD    int
	FilteredExcluded int
	FilteredCovered  int
	DuplicateInFeed  int
	UniqueCandidates int
	NewUnique        int
}

type discoverFeedsSummary struct {
	Feeds              []discoverFeedStats
	TotalLines         int
	EmptyOrComment     int
	Invalid            int
	Filtered18TLD      int
	FilteredExcluded   int
	FilteredCovered    int
	DuplicateInFeed    int
	CrossFeedDuplicate int
	FinalUnique        int
	Warnings           []string
}

// normalizeFeedHost extracts and normalizes a domain hostname from a raw feed line.
// It strips comments, rule prefixes, URL schemes/ports/paths, converts IDN to ASCII
// punycode, and rejects invalid names, IP addresses, reserved TLDs, and wildcard garbage.
func normalizeFeedHost(raw string) (string, bool) {
	s := strings.TrimPrefix(raw, "\uFEFF")
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		s = s[:idx]
	}
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "//") || strings.HasPrefix(s, ";") || strings.HasPrefix(s, "!") {
		return "", false
	}
	// Strip inline "//" comment only when preceded by whitespace so URL schemes stay intact.
	if idx := strings.Index(s, " //"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if idx := strings.Index(s, "\t//"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}

	// Handle Clash/Surge/v2ray rule prefixes if present in external lists.
	upper := strings.ToUpper(s)
	switch {
	case strings.HasPrefix(upper, "DOMAIN-SUFFIX,"),
		strings.HasPrefix(upper, "DOMAIN-FULL,"),
		strings.HasPrefix(upper, "DOMAIN,"):
		parts := strings.Split(s, ",")
		if len(parts) < 2 {
			return "", false
		}
		s = strings.TrimSpace(parts[1])
	case strings.HasPrefix(upper, "IP-CIDR,"),
		strings.HasPrefix(upper, "IP-CIDR6,"),
		strings.HasPrefix(upper, "GEOIP,"),
		strings.HasPrefix(upper, "PROCESS-NAME,"),
		strings.HasPrefix(upper, "DOMAIN-KEYWORD,"),
		strings.HasPrefix(upper, "REGEXP:"),
		strings.HasPrefix(upper, "KEYWORD:"),
		strings.HasPrefix(upper, "INCLUDE:"):
		return "", false
	case strings.HasPrefix(strings.ToLower(s), "domain:"):
		s = strings.TrimSpace(s[len("domain:"):])
	case strings.HasPrefix(strings.ToLower(s), "full:"):
		s = strings.TrimSpace(s[len("full:"):])
	}

	if s == "" || strings.ContainsAny(s, "* \t\r\n@") {
		return "", false
	}

	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.User != nil || u.Host == "" {
			return "", false
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "ws", "wss", "ftp":
		default:
			return "", false
		}
		if u.Port() != "" {
			port, err := strconv.Atoi(u.Port())
			if err != nil || port < 1 || port > 65535 {
				return "", false
			}
		}
		s = u.Hostname()
	} else {
		if idx := strings.IndexAny(s, "/?"); idx >= 0 {
			s = s[:idx]
		}
		if strings.Contains(s, ":") {
			host, port, err := net.SplitHostPort(s)
			if err != nil {
				return "", false
			}
			n, err := strconv.Atoi(port)
			if err != nil || n < 1 || n > 65535 {
				return "", false
			}
			s = host
		}
	}

	s = strings.ToLower(strings.TrimSpace(s))
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, "..") {
		return "", false
	}
	s = strings.TrimSuffix(s, ".")
	if s == "" || strings.ContainsAny(s, "*[]") {
		return "", false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}

	ascii, err := idna.Lookup.ToASCII(s)
	if err != nil || !validDiscoveryDomain(ascii) {
		return "", false
	}
	if _, err := netip.ParseAddr(ascii); err == nil {
		return "", false
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(ascii); err != nil {
		return "", false
	}
	last := ascii[strings.LastIndexByte(ascii, '.')+1:]
	if strings.Trim(last, "0123456789") == "" {
		return "", false
	}
	switch last {
	case "local", "localhost", "internal", "invalid", "test", "example", "onion", "arpa":
		return "", false
	}
	return ascii, true
}

func isFeedCommentOrBlank(raw string) bool {
	s := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	return s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "//") || strings.HasPrefix(s, ";") || strings.HasPrefix(s, "!")
}

func loadCurrentCoverage(path string) (rules, rules, error) {
	info, err := os.Stat(path)
	if err != nil {
		return rules{}, rules{}, err
	}
	if info.IsDir() {
		entries, err := os.ReadDir(path)
		if err != nil {
			return rules{}, rules{}, err
		}
		ru := rules{Roots: map[string]bool{}, Full: map[string]bool{}, Opaque: map[string]bool{}}
		var files []string
		for _, e := range entries {
			if !e.IsDir() && strings.EqualFold(filepath.Ext(e.Name()), ".txt") {
				files = append(files, filepath.Join(path, e.Name()))
			}
		}
		sort.Strings(files)
		if len(files) == 0 {
			return rules{}, rules{}, fmt.Errorf("no .txt coverage files found in %s", path)
		}
		for _, f := range files {
			if err := loadTextCoverageInto(f, &ru); err != nil {
				return rules{}, rules{}, err
			}
		}
		return ru, rules{}, nil
	}

	if strings.EqualFold(filepath.Ext(path), ".dat") {
		cats, err := geosite.Decode(path)
		if err != nil {
			return rules{}, rules{}, err
		}
		ru, ok := cats["RU"]
		if !ok {
			return rules{}, rules{}, fmt.Errorf("current geosite DAT %s missing RU category", path)
		}
		return ru, cats["BLOCK"], nil
	}

	ru := rules{Roots: map[string]bool{}, Full: map[string]bool{}, Opaque: map[string]bool{}}
	if err := loadTextCoverageInto(path, &ru); err != nil {
		return rules{}, rules{}, err
	}
	return ru, rules{}, nil
}

func loadTextCoverageInto(path string, target *rules) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 65536), 4<<20)
	for sc.Scan() {
		line := strings.TrimPrefix(sc.Text(), "\uFEFF")
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Strip optional v2ray attribute markers (e.g. "domain:example.com @cn").
		if idx := strings.Index(line, " @"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}

		isFull := false
		rawHost := line
		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "DOMAIN-SUFFIX,"):
			parts := strings.Split(line, ",")
			if len(parts) < 2 {
				continue
			}
			rawHost = strings.TrimSpace(parts[1])
		case strings.HasPrefix(upper, "DOMAIN-FULL,"), strings.HasPrefix(upper, "DOMAIN,"):
			parts := strings.Split(line, ",")
			if len(parts) < 2 {
				continue
			}
			isFull = true
			rawHost = strings.TrimSpace(parts[1])
		case strings.HasPrefix(strings.ToLower(line), "domain:"):
			rawHost = strings.TrimSpace(line[len("domain:"):])
		case strings.HasPrefix(strings.ToLower(line), "full:"):
			isFull = true
			rawHost = strings.TrimSpace(line[len("full:"):])
		case strings.HasPrefix(strings.ToLower(line), "regexp:"),
			strings.HasPrefix(strings.ToLower(line), "keyword:"),
			strings.HasPrefix(strings.ToLower(line), "include:"):
			continue
		}

		rawHost = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawHost)), ".")
		if rawHost == "" {
			continue
		}
		ascii, err := idna.Lookup.ToASCII(rawHost)
		if err != nil || ascii == "" {
			continue
		}
		if isFull {
			target.Full[ascii] = true
		} else {
			target.Roots[ascii] = true
		}
	}
	return sc.Err()
}

type boundedFeedReader struct {
	*io.LimitedReader
	io.Closer
	limit int64
}

func newBoundedFeedReader(r io.ReadCloser, limit int64) *boundedFeedReader {
	return &boundedFeedReader{LimitedReader: &io.LimitedReader{R: r, N: limit + 1}, Closer: r, limit: limit}
}

func (r *boundedFeedReader) Read(p []byte) (int, error) {
	n, err := r.LimitedReader.Read(p)
	if r.N == 0 {
		return n, fmt.Errorf("feed exceeds %d bytes", r.limit)
	}
	return n, err
}

func openFeedReader(ctx context.Context, client *http.Client, target string) (io.ReadCloser, error) {
	lower := strings.ToLower(target)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "geosite-delta/discover-feeds")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("HTTP %d fetching %s", resp.StatusCode, target)
		}
		return newBoundedFeedReader(resp.Body, discoverFeedMaxBytes), nil
	}
	f, err := os.Open(target)
	if err != nil {
		return nil, err
	}
	return newBoundedFeedReader(f, discoverFeedMaxBytes), nil
}

func DiscoverFeedsCommand(args []string, deps Deps) error {
	fs := flag.NewFlagSet("discover-feeds", flag.ContinueOnError)
	var feeds feedSpecFlag
	fs.Var(&feeds, "feed", "repeatable feed specification name=url_or_path")
	useDefault := fs.Bool("default-feeds", false, "include default external RU domain feeds")
	currentGeosite := fs.String("current-geosite", "", "path to current GeoSite DAT or local coverage list")
	outJSONL := fs.String("out-jsonl", "", "path to output candidate JSONL")
	reportMD := fs.String("report-md", "", "optional path to markdown summary report")
	timeout := fs.Duration("timeout", 30*time.Second, "HTTP timeout per remote feed")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *currentGeosite == "" || *outJSONL == "" {
		return fmt.Errorf("usage: discover-feeds [--default-feeds] [--feed name=url_or_path ...] --current-geosite PATH --out-jsonl FILE.jsonl [--report-md FILE.md]")
	}
	if *timeout < time.Second || *timeout > 5*time.Minute {
		return fmt.Errorf("timeout must be between 1s and 5m")
	}

	var allFeeds []discoverFeedSpec
	if *useDefault {
		allFeeds = append(allFeeds, defaultDiscoverFeeds...)
	}
	allFeeds = append(allFeeds, feeds...)
	if len(allFeeds) == 0 {
		return fmt.Errorf("at least one --feed or --default-feeds is required")
	}

	seenNames := make(map[string]bool, len(allFeeds))
	for _, spec := range allFeeds {
		if seenNames[spec.Name] {
			return fmt.Errorf("duplicate feed name %q", spec.Name)
		}
		seenNames[spec.Name] = true
	}

	if err := ensureOutputsDistinct([]string{*outJSONL, *reportMD}, append([]string{*currentGeosite}, localFeedTargets(allFeeds)...)); err != nil {
		return err
	}

	client := &http.Client{Timeout: *timeout}
	summary, err := runDiscoverFeeds(deps, context.Background(), client, allFeeds, *currentGeosite, *outJSONL, *reportMD)
	if err != nil {
		return err
	}

	fmt.Printf("DISCOVER_FEEDS feeds=%d total_lines=%d filtered_18tld=%d filtered_excluded=%d already_covered=%d unique_candidates=%d out_jsonl=%s auto_direct=NO\n",
		len(summary.Feeds), summary.TotalLines, summary.Filtered18TLD, summary.FilteredExcluded, summary.FilteredCovered, summary.FinalUnique, *outJSONL)
	for _, warning := range summary.Warnings {
		fmt.Printf("::warning::discover-feeds %s\n", warning)
	}
	return nil
}

func localFeedTargets(feeds []discoverFeedSpec) []string {
	var paths []string
	for _, spec := range feeds {
		lower := strings.ToLower(spec.Target)
		if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
			paths = append(paths, spec.Target)
		}
	}
	return paths
}

func ensureOutputsDistinct(outputs, inputs []string) error {
	for _, out := range outputs {
		if out == "" {
			continue
		}
		outAbs, err := filepath.Abs(out)
		if err != nil {
			return err
		}
		for _, in := range inputs {
			if in == "" {
				continue
			}
			inAbs, err := filepath.Abs(in)
			if err != nil {
				return err
			}
			if strings.EqualFold(outAbs, inAbs) {
				return fmt.Errorf("output path %s must differ from input %s", out, in)
			}
			if a, errA := os.Stat(outAbs); errA == nil {
				if b, errB := os.Stat(inAbs); errB == nil && os.SameFile(a, b) {
					return fmt.Errorf("output path %s aliases input %s", out, in)
				}
			}
		}
	}
	return nil
}

func runDiscoverFeeds(deps Deps, ctx context.Context, client *http.Client, feeds []discoverFeedSpec, currentGeosite, outJSONL, reportMD string) (discoverFeedsSummary, error) {
	ru, block, err := loadCurrentCoverage(currentGeosite)
	if err != nil {
		return discoverFeedsSummary{}, err
	}

	var summary discoverFeedsSummary
	// Map host -> ordered unique feed names where it appeared.
	candidates := make(map[string][]string)

	for _, spec := range feeds {
		rc, err := openFeedReader(ctx, client, spec.Target)
		if err != nil {
			summary.Warnings = append(summary.Warnings, fmt.Sprintf("feed %s failed: %v", spec.Name, err))
			continue
		}
		st := discoverFeedStats{Name: spec.Name, Target: spec.Target}
		seenInFeed := make(map[string]bool)
		feedCandidates := make(map[string]bool)

		sc := bufio.NewScanner(rc)
		sc.Buffer(make([]byte, 65536), 4<<20)
		for sc.Scan() {
			line := sc.Text()
			st.TotalLines++
			if isFeedCommentOrBlank(line) {
				st.EmptyOrComment++
				continue
			}
			host, ok := normalizeFeedHost(line)
			if !ok {
				st.Invalid++
				continue
			}
			if compactDiscoveryTarget(host) {
				st.Filtered18TLD++
				continue
			}
			if deps.Excluded(host) {
				st.FilteredExcluded++
				continue
			}
			if geosite.Covered(ru, host, false) || geosite.Covered(block, host, false) {
				st.FilteredCovered++
				continue
			}
			if seenInFeed[host] {
				st.DuplicateInFeed++
				continue
			}
			seenInFeed[host] = true
			st.UniqueCandidates++
			feedCandidates[host] = true
		}
		scanErr := sc.Err()
		closeErr := rc.Close()
		if scanErr != nil {
			summary.Warnings = append(summary.Warnings, fmt.Sprintf("feed %s failed while reading: %v", spec.Name, scanErr))
			continue
		}
		if closeErr != nil {
			summary.Warnings = append(summary.Warnings, fmt.Sprintf("feed %s failed while closing: %v", spec.Name, closeErr))
			continue
		}
		for host := range feedCandidates {
			if prev, exists := candidates[host]; exists {
				summary.CrossFeedDuplicate++
				candidates[host] = append(prev, spec.Name)
			} else {
				st.NewUnique++
				candidates[host] = []string{spec.Name}
			}
		}

		summary.Feeds = append(summary.Feeds, st)
		summary.TotalLines += st.TotalLines
		summary.EmptyOrComment += st.EmptyOrComment
		summary.Invalid += st.Invalid
		summary.Filtered18TLD += st.Filtered18TLD
		summary.FilteredExcluded += st.FilteredExcluded
		summary.FilteredCovered += st.FilteredCovered
		summary.DuplicateInFeed += st.DuplicateInFeed
	}

	hosts := make([]string, 0, len(candidates))
	for host := range candidates {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	summary.FinalUnique = len(hosts)
	if len(feeds) > 0 && len(summary.Feeds) == 0 {
		return summary, fmt.Errorf("all configured feeds failed")
	}

	if err := writeDiscoverFeedsJSONL(outJSONL, hosts, candidates); err != nil {
		return discoverFeedsSummary{}, err
	}
	if reportMD != "" {
		if err := writeDiscoverFeedsReport(reportMD, summary); err != nil {
			return discoverFeedsSummary{}, err
		}
	}
	return summary, nil
}

func writeDiscoverFeedsJSONL(path string, hosts []string, sourcesByHost map[string][]string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".discover-feeds-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)

	bw := bufio.NewWriter(f)
	for _, host := range hosts {
		sources := append([]string(nil), sourcesByHost[host]...)
		sort.Strings(sources)
		joined := strings.Join(sources, ",")
		rec := importedCandidate{
			Domain:   host,
			Source:   joined,
			AppID:    "",
			Evidence: "discover-feeds:" + joined,
		}
		line, err := json.Marshal(rec)
		if err != nil {
			f.Close()
			return err
		}
		if _, err := bw.Write(line); err != nil {
			f.Close()
			return err
		}
		if err := bw.WriteByte('\n'); err != nil {
			f.Close()
			return err
		}
	}
	if err := bw.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		// On Windows, os.Rename may fail if destination exists in some environments; fall back cleanly.
		if errors.Is(err, os.ErrExist) {
			if rmErr := os.Remove(path); rmErr != nil {
				return err
			}
			return os.Rename(tmp, path)
		}
		return err
	}
	return nil
}

func writeDiscoverFeedsReport(path string, summary discoverFeedsSummary) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintln(&b, "# External Feed Candidate Discovery Report")
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "Audit-only output compatible with `geosite-delta import-candidates`. No rules or DAT files were modified.")
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "## Totals")
	fmt.Fprintln(&b, "")
	fmt.Fprintf(&b, "- Total lines read: **%d**\n", summary.TotalLines)
	fmt.Fprintf(&b, "- Blank / comment lines: **%d**\n", summary.EmptyOrComment)
	fmt.Fprintf(&b, "- Invalid / IP / wildcard lines: **%d**\n", summary.Invalid)
	fmt.Fprintf(&b, "- Filtered by 18 compact RU-family TLDs: **%d**\n", summary.Filtered18TLD)
	fmt.Fprintf(&b, "- Filtered by project exclusions: **%d**\n", summary.FilteredExcluded)
	fmt.Fprintf(&b, "- Already covered by current geosite: **%d**\n", summary.FilteredCovered)
	fmt.Fprintf(&b, "- Intra-feed duplicates: **%d**\n", summary.DuplicateInFeed)
	fmt.Fprintf(&b, "- Cross-feed duplicates: **%d**\n", summary.CrossFeedDuplicate)
	fmt.Fprintf(&b, "- Final unique new candidates: **%d**\n", summary.FinalUnique)
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "## Per-source breakdown")
	fmt.Fprintln(&b, "")
	fmt.Fprintln(&b, "| Source | Total lines | Blank/comment | Invalid | Filtered (18 TLD) | Filtered (excluded) | Already covered | Unique in feed | New unique candidates |")
	fmt.Fprintln(&b, "|---|---:|---:|---:|---:|---:|---:|---:|---:|")
	for _, st := range summary.Feeds {
		fmt.Fprintf(&b, "| `%s` | %d | %d | %d | %d | %d | %d | %d | %d |\n",
			safeMarkdown(st.Name), st.TotalLines, st.EmptyOrComment, st.Invalid,
			st.Filtered18TLD, st.FilteredExcluded, st.FilteredCovered, st.UniqueCandidates, st.NewUnique)
	}
	if len(summary.Warnings) > 0 {
		fmt.Fprintln(&b, "")
		fmt.Fprintln(&b, "## Warnings")
		for _, warning := range summary.Warnings {
			fmt.Fprintf(&b, "- %s\n", safeMarkdown(warning))
		}
	}
	return os.WriteFile(path, []byte(b.String()), 0644)
}
