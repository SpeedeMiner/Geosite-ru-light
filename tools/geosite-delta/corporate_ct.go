package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const ctMaxBytes = 2 * 1024 * 1024
const ctMaxNames = 100
const ctMaxRoots = 50

var ctIDNA = idna.New(idna.MapForLookup(), idna.Transitional(true))
var ctStamp = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?$`)
var ctLines = regexp.MustCompile(`\r\n|[\n\r\v\f\x1c-\x1e\x{0085}\x{2028}\x{2029}]`)

func ctNormalize(s string) string {
	s = strings.ToLower(strings.Trim(strings.TrimSpace(s), "."))
	if strings.ContainsAny(s, "* /\\\t\n\r") {
		return ""
	}
	if !isCTASCII(s) {
		var err error
		s, err = ctIDNA.ToASCII(s)
		if err != nil {
			return ""
		}
	}
	if !validDiscoveryDomain(s) {
		return ""
	}
	return s
}

func isCTASCII(s string) bool {
	for _, c := range s {
		if c >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func ctSorted(set map[string]bool) []string {
	names := make([]string, 0, len(set))
	for s := range set {
		names = append(names, s)
	}
	sort.Strings(names)
	return names
}

// Wildcards count towards co-tenancy but never become candidates. Use the
// full public suffix list (including private hosting suffixes).
func ctOversized(raw []string) bool {
	roots := map[string]bool{}
	for _, s := range raw {
		name := ctNormalize(strings.TrimPrefix(s, "*."))
		if name == "" {
			continue
		}
		root, err := publicsuffix.EffectiveTLDPlusOne(name)
		if err != nil {
			root = name
		}
		roots[root] = true
		if len(roots) > ctMaxRoots {
			return true
		}
	}
	return false
}

func ctAccepted(raw, seed string) []string {
	lines := ctLines.Split(raw, -1)
	names := map[string]bool{}
	for _, line := range lines {
		if s := ctNormalize(line); s != "" {
			names[s] = true
		}
	}
	if !names[seed] || ctOversized(lines) {
		return []string{}
	}
	delete(names, seed)
	return ctSorted(names)
}

func ctParse(rows []any, seed string) []string {
	found := map[string]bool{}
	for _, v := range rows[:min(len(rows), 500)] {
		row, ok := v.(map[string]any)
		if !ok {
			continue
		}
		raw, ok := row["name_value"].(string)
		if !ok || utf8.RuneCountInString(raw) > 16384 {
			continue
		}
		for _, s := range ctAccepted(raw, seed) {
			found[s] = true
		}
	}
	names := ctSorted(found)
	return names[:min(len(names), ctMaxNames)]
}

func ctInt(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := strconv.ParseInt(string(n), 10, 64)
	return i, err == nil
}

func ctDigest(names []string) string {
	digest := sha256.Sum256([]byte(strings.Join(names, "\n")))
	return hex.EncodeToString(digest[:])
}

func ctIncremental(rows []any, seed string, previous map[string]any, limit int) ([]string, map[string]any, error) {
	if limit < 1 || limit > ctMaxNames {
		return nil, nil, fmt.Errorf("invalid CT page quota")
	}
	last := int64(0)
	if v, exists := previous["entry_id"]; exists {
		var ok bool
		last, ok = ctInt(v)
		if !ok || last < 0 {
			return nil, nil, fmt.Errorf("invalid CT cursor or response")
		}
	}
	fresh := map[int64]map[string]any{}
	for _, v := range rows {
		row, ok := v.(map[string]any)
		if !ok {
			return nil, nil, fmt.Errorf("invalid CT row")
		}
		entry, ok := ctInt(row["id"])
		stamp, stampOK := row["not_before"].(string)
		raw, rawOK := row["name_value"].(string)
		if !ok || entry <= 0 || !stampOK || !ctStamp.MatchString(stamp) || !rawOK || utf8.RuneCountInString(raw) > 16384 {
			return nil, nil, fmt.Errorf("incomplete CT row")
		}
		if entry > last {
			if old, exists := fresh[entry]; exists && !reflect.DeepEqual(old, row) {
				return nil, nil, fmt.Errorf("conflicting CT entry")
			}
			fresh[entry] = row
		}
	}
	pending, offset := int64(0), int64(0)
	if v := previous["pending_id"]; v != nil {
		var ok bool
		pending, ok = ctInt(v)
		if !ok || pending <= last || fresh[pending] == nil {
			return nil, nil, fmt.Errorf("invalid or missing pending CT entry")
		}
		if v, exists := previous["pending_offset"]; exists {
			offset, ok = ctInt(v)
			if !ok || offset < 0 {
				return nil, nil, fmt.Errorf("invalid or missing pending CT entry")
			}
		}
	}
	committed := map[string]any{}
	for k, v := range previous {
		committed[k] = v
	}
	if len(fresh) == 0 {
		return []string{}, committed, nil
	}
	for _, k := range []string{"pending_id", "pending_offset", "pending_sha256"} {
		delete(committed, k)
	}
	ids := make([]int64, 0, len(fresh))
	for id := range fresh {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	names := map[string]bool{}
	for _, entry := range ids {
		accepted := ctAccepted(fresh[entry]["name_value"].(string), seed)
		digest := ctDigest(accepted)
		begin := 0
		if pending == entry {
			if previous["pending_sha256"] != digest || offset >= int64(len(accepted)) {
				return nil, nil, fmt.Errorf("pending CT entry changed; cursor retained")
			}
			begin = int(offset)
		}
		for index := begin; index < len(accepted); index++ {
			name := accepted[index]
			if len(names) >= limit && !names[name] {
				committed["pending_id"], committed["pending_offset"], committed["pending_sha256"] = entry, index, digest
				return ctSorted(names), committed, nil
			}
			names[name] = true
		}
		committed = map[string]any{"entry_id": entry, "not_before": fresh[entry]["not_before"]}
	}
	return ctSorted(names), committed, nil
}

func ctDailySeeds(seeds []string, day time.Time) []string {
	set := map[string]bool{}
	for _, seed := range seeds {
		set[seed] = true
	}
	names := ctSorted(set)
	sort.SliceStable(names, func(i, j int) bool { return ctDigest([]string{names[i]}) < ctDigest([]string{names[j]}) })
	result := []string{}
	for i := (int(day.Weekday()) + 6) % 7; i < len(names); i += 7 {
		result = append(result, names[i])
	}
	return result
}

func ctDecode(r io.Reader, out any) error {
	d := json.NewDecoder(r)
	d.UseNumber()
	if err := d.Decode(out); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return fmt.Errorf("trailing CT JSON")
	}
	return nil
}

func ctClient() *http.Client {
	transport := &http.Transport{DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, TLSHandshakeTimeout: 3 * time.Second, DisableCompression: true}
	return &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func ctQuery(client *http.Client, seed string) ([]any, error) {
	if !vpnValidHost(seed) || ctNormalize(seed) != seed {
		return nil, fmt.Errorf("invalid exact CT seed")
	}
	q := url.Values{"q": {seed}, "output": {"json"}}
	response, err := client.Get("https://crt.sh/?" + q.Encode())
	if err != nil {
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			return nil, fmt.Errorf("CT request timeout")
		}
		return nil, fmt.Errorf("CT network failure")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", response.StatusCode)
	}
	if response.ContentLength > ctMaxBytes {
		return nil, fmt.Errorf("response too large")
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, ctMaxBytes+1))
	if err != nil {
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			return nil, fmt.Errorf("CT response timeout")
		}
		return nil, fmt.Errorf("incomplete CT response")
	}
	if len(raw) > ctMaxBytes {
		return nil, fmt.Errorf("response too large")
	}
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("invalid CT response encoding")
	}
	var rows []any
	if err := ctDecode(strings.NewReader(string(raw)), &rows); err != nil || rows == nil {
		return nil, fmt.Errorf("invalid CT response")
	}
	return rows, nil
}

func corporateCTCommand(args []string) error {
	if len(args) == 1 && (args[0] == "schedule" || args[0] == "schedule-replay") {
		return corporateCTScheduleCommand(args)
	}
	if len(args) != 1 {
		return fmt.Errorf("usage: geosite-delta corporate-ct query|parse|incremental|oversized|shard")
	}
	var input struct {
		Seed, Day string
		Rows      []any
		Names     []string
		Previous  map[string]any
		Limit     int
	}
	if err := ctDecode(io.LimitReader(os.Stdin, 16*1024*1024+1), &input); err != nil {
		return fmt.Errorf("invalid CT request")
	}
	var output any
	switch args[0] {
	case "query":
		rows, err := ctQuery(ctClient(), input.Seed)
		if err != nil {
			return err
		}
		output = rows
	case "parse":
		if input.Rows == nil {
			return fmt.Errorf("invalid CT response")
		}
		output = ctParse(input.Rows, input.Seed)
	case "incremental":
		if input.Rows == nil {
			return fmt.Errorf("invalid CT cursor or response")
		}
		names, cursor, err := ctIncremental(input.Rows, input.Seed, input.Previous, input.Limit)
		if err != nil {
			return err
		}
		output = []any{names, cursor}
	case "oversized":
		output = ctOversized(input.Names)
	case "shard":
		day, err := time.Parse(time.DateOnly, input.Day)
		if err != nil {
			return err
		}
		output = ctDailySeeds(input.Names, day)
	default:
		return fmt.Errorf("unknown CT operation")
	}
	return json.NewEncoder(os.Stdout).Encode(output)
}
