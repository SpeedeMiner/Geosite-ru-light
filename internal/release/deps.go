package release

import (
	"context"
	"fmt"
	"regexp"
	"sync"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/formats"
)

type rules struct{ roots, full, opaque map[string]bool }
type reviewDecision struct{ status, rationale string }

type ReviewDecision struct{ Status, Rationale string }
type Rules = formats.Rules

var liveSHA = regexp.MustCompile(`^[0-9a-f]{64}$`)
var numberedTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+(\.[0-9]+)?$`)
var publishedCategoryNames = formats.PublishedCategoryNames

const numberedReceipt = "geosite_numbered_recovery.json"
const numberedRegistry = "data/geosite-recovery-releases.json"
const numberedLock = "data/geosite-inputs.lock.json"

func fingerprintSHA(b []byte) string { return common.SHA256Hex(b) }
func runGHAPI(ctx context.Context, endpoint string) ([]byte, error) { return common.RunGHAPI(ctx, endpoint) }
func formatRules(r rules) formats.Rules { return formats.Rules{Roots: r.roots, Full: r.full, Opaque: r.opaque} }
func releaseRules(r formats.Rules) rules { return rules{roots: r.Roots, full: r.Full, opaque: r.Opaque} }
func formatRuleMap(src map[string]rules) map[string]formats.Rules {
	out := make(map[string]formats.Rules, len(src)); for k, v := range src { out[k] = formatRules(v) }; return out
}
func releaseRuleMap(src map[string]formats.Rules) map[string]rules {
	out := make(map[string]rules, len(src)); for k, v := range src { out[k] = releaseRules(v) }; return out
}

// Deps contains the compact application callbacks needed at the package boundary.
type Deps struct {
	DecodeCandidate         func(string) (map[string]formats.Rules, error)
	LoadReviewDecisions     func(string) (map[string]ReviewDecision, error)
	VerifyReviewedAdditions func(string, []string, formats.Rules) error
	PendingReviewRules      func(error) ([]string, bool)
	RejectedSubtreeConflict func(formats.Rules, string) string
	DynamicConflict         func(formats.Rules) error
	DynamicLossAllowed      func(string) bool
	Decode                  func(string) (map[string]formats.Rules, error)
	Differences             func(formats.Rules, formats.Rules) []string
	Covered                 func(formats.Rules, string, bool) bool
	AuthorizePublication    func(string, string, map[string]string) error
	RecoveryCheck           func(string, string, string, map[string]string) (string, error)
	VerifyNumberedReceipt   func(string, string, string, string, string, string, string, string) error
}

var depsMu sync.RWMutex
var activeDeps Deps
func runWithDeps(d Deps, run func() error) error {
	depsMu.Lock(); previous := activeDeps; activeDeps = d; depsMu.Unlock()
	defer func() { depsMu.Lock(); activeDeps = previous; depsMu.Unlock() }()
	return run()
}
func currentDeps() Deps { depsMu.RLock(); defer depsMu.RUnlock(); return activeDeps }
func decode(path string) (map[string]rules, error) {
	d := currentDeps(); if d.Decode != nil { m, err := d.Decode(path); return releaseRuleMap(m), err }
	m, err := formats.Decode(path); return releaseRuleMap(m), err
}
func decodeCandidate(path string) (map[string]rules, error) {
	d := currentDeps(); if d.DecodeCandidate != nil { m, err := d.DecodeCandidate(path); return releaseRuleMap(m), err }
	m, err := formats.DecodeCandidate(path); return releaseRuleMap(m), err
}
func differences(a, b rules) []string {
	d := currentDeps(); if d.Differences != nil { return d.Differences(formatRules(a), formatRules(b)) }
	return formats.Differences(formatRules(a), formatRules(b))
}
func covered(r rules, host string, root bool) bool {
	d := currentDeps(); if d.Covered != nil { return d.Covered(formatRules(r), host, root) }
	return formats.Covered(formatRules(r), host, root)
}
func rejectedSubtreeConflict(r rules, zone string) string {
	d := currentDeps(); if d.RejectedSubtreeConflict == nil { return "" }; return d.RejectedSubtreeConflict(formatRules(r), zone)
}
func verifyReviewedAdditions(path string, actual []string, candidate rules) error {
	d := currentDeps(); if d.VerifyReviewedAdditions == nil { return fmt.Errorf("review dependency unavailable") }
	return d.VerifyReviewedAdditions(path, actual, formatRules(candidate))
}
func loadReviewDecisions(path string) (map[string]reviewDecision, error) {
	d := currentDeps(); if d.LoadReviewDecisions == nil { return nil, fmt.Errorf("review dependency unavailable") }
	rows, err := d.LoadReviewDecisions(path); if err != nil { return nil, err }
	out := make(map[string]reviewDecision, len(rows)); for k, v := range rows { out[k] = reviewDecision{status: v.Status, rationale: v.Rationale} }; return out, nil
}
func formatBinary(path string) ([]byte, error) { return formats.FormatBinary(path) }
func formatCategories(path string) (map[string]rules, error) {
	m, err := formats.FormatCategories(path); return releaseRuleMap(m), err
}
func checkPublishedCategories(m map[string]rules) error { return formats.CheckPublishedCategories(formatRuleMap(m)) }
func verifyFormatAssets(dat, folder, format string) ([]string, error) { return formats.VerifyFormatAssets(dat, folder, format) }
