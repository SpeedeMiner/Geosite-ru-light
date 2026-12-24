package corporate

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/formats"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/observability"
)

// Deps contains the small set of application-owned policies and callbacks
// needed by the corporate commands. The corporate package never imports the
// geosite-delta command package.
type Deps struct {
	ValidDomain               func(string) bool
	VPNValidHost              func(string) bool
	CompactTarget             func(string) bool
	ExcludedPolicy            func(string) bool
	DiscoveryShared           func(string, []string) bool
	DiscoveryFields           func([]byte, []string, ...string) (map[string]json.RawMessage, error)
	CursorValidSeed           func(string) bool
	CursorJSON                func([]byte) (map[string]any, error)
	CursorSeeds               func(string) (map[string]bool, error)
	CursorPrune               func(map[string]any, map[string]bool) error
	CursorWrite               func(string, map[string]any) error
	ProduceDiscoveryGraph     func(json.RawMessage) (json.RawMessage, error)
	Decode                    func(string) (map[string]formats.Rules, error)
	LoadReviewDecisions       func(string) (map[string]string, error)
	Covered                   func(formats.Rules, string, bool) bool
	LoadMaintenanceExclusions func(string) ([]string, error)
	LoadOfficialClassifier    func(string, string, string) (func(string) string, error)
	AtomicWriteFile           func(string, []byte) error
	OfficialBody              func(*http.Response, int) ([]byte, error)
	OfficialFailure           func(string) error
	CorporateIntake           func(json.RawMessage) (json.RawMessage, error)
}

var depsMu sync.RWMutex
var activeDeps Deps

func runWithDeps(d Deps, run func() error) error {
	depsMu.Lock()
	previous := activeDeps
	activeDeps = d
	depsMu.Unlock()
	defer func() { depsMu.Lock(); activeDeps = previous; depsMu.Unlock() }()
	return run()
}

func CorporateDiscoverCommand(args []string, d Deps) error {
	return runWithDeps(d, func() error { return corporateDiscoverCommand(args) })
}
func CorporateAuditReportCommand(args []string, d Deps) error {
	return runWithDeps(d, func() error { return corporateAuditReportCommand(args) })
}
func CorporateShodanCommand(args []string, d Deps) error {
	return runWithDeps(d, func() error { return corporateShodanCommand(args) })
}
func ASNDiscoveryCommand(args []string, d Deps) error {
	return runWithDeps(d, func() error { return asnDiscoveryCommand(args) })
}
func CorporateCoreCommand(args []string, d Deps) error {
	return runWithDeps(d, func() error { return corporateCoreCommand(args) })
}
func CorporateSourceCommand(args []string, d Deps) error {
	return runWithDeps(d, func() error { return corporateSourceCommand(args) })
}
func CorporateCTCommand(args []string, d Deps) error {
	return runWithDeps(d, func() error { return corporateCTCommand(args) })
}
func CorporateCTScheduleCommand(args []string, d Deps) error {
	return runWithDeps(d, func() error { return corporateCTScheduleCommand(args) })
}
func CorporateObservationCommand(operation string, d Deps) error {
	return runWithDeps(d, func() error { return corporateObservationCommand(operation) })
}

func currentDeps() Deps {
	depsMu.RLock()
	defer depsMu.RUnlock()
	return activeDeps
}

func validDomain(host string) bool {
	d := currentDeps()
	if d.ValidDomain != nil {
		return d.ValidDomain(host)
	}
	return common.IsValidHostname(host) && net.ParseIP(host) == nil
}
func vpnValidHost(host string) bool {
	d := currentDeps()
	if d.VPNValidHost != nil {
		return d.VPNValidHost(host)
	}
	return common.IsValidHostname(host) && net.ParseIP(host) == nil
}
func compactDiscoveryTarget(host string) bool {
	d := currentDeps()
	return d.CompactTarget != nil && d.CompactTarget(host)
}
func excludedDiscoveryPolicy(host string) bool {
	d := currentDeps()
	return d.ExcludedPolicy != nil && d.ExcludedPolicy(host)
}
func discoveryShared(host string, deny []string) bool {
	d := currentDeps()
	if d.DiscoveryShared != nil {
		return d.DiscoveryShared(host, deny)
	}
	for _, suffix := range deny {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}
func discoveryFields(raw []byte, required []string, optional ...string) (map[string]json.RawMessage, error) {
	d := currentDeps()
	if d.DiscoveryFields != nil {
		return d.DiscoveryFields(raw, required, optional...)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, fmt.Errorf("invalid discovery object")
	}
	known := append(append([]string{}, required...), optional...)
	for _, k := range required {
		if _, ok := m[k]; !ok {
			return nil, fmt.Errorf("missing discovery field: %s", k)
		}
	}
	for k := range m {
		for _, x := range known {
			if k != x && strings.EqualFold(k, x) {
				return nil, fmt.Errorf("noncanonical discovery field: %s", k)
			}
		}
	}
	return m, nil
}
func cursorValidSeed(host string) bool {
	d := currentDeps()
	if d.CursorValidSeed != nil {
		return d.CursorValidSeed(host)
	}
	return vpnValidHost(host)
}
func cursorJSON(raw []byte) (map[string]any, error) {
	d := currentDeps()
	if d.CursorJSON == nil {
		return nil, fmt.Errorf("discovery cursor dependency unavailable")
	}
	return d.CursorJSON(raw)
}
func cursorSeeds(path string) (map[string]bool, error) {
	d := currentDeps()
	if d.CursorSeeds == nil {
		return nil, fmt.Errorf("discovery seed dependency unavailable")
	}
	return d.CursorSeeds(path)
}
func cursorPrune(m map[string]any, seeds map[string]bool) error {
	d := currentDeps()
	if d.CursorPrune == nil {
		return fmt.Errorf("discovery cursor dependency unavailable")
	}
	return d.CursorPrune(m, seeds)
}
func cursorWrite(path string, m map[string]any) error {
	d := currentDeps()
	if d.CursorWrite == nil {
		return fmt.Errorf("discovery cursor dependency unavailable")
	}
	return d.CursorWrite(path, m)
}
func produceDiscoveryGraph(in graphProducerInput) (graphProducerOutput, error) {
	var out graphProducerOutput
	d := currentDeps()
	if d.ProduceDiscoveryGraph == nil {
		return out, fmt.Errorf("discovery producer dependency unavailable")
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return out, err
	}
	result, err := d.ProduceDiscoveryGraph(raw)
	if err != nil {
		return out, err
	}
	err = json.Unmarshal(result, &out)
	return out, err
}
func decode(path string) (map[string]formats.Rules, error) {
	d := currentDeps()
	if d.Decode == nil {
		return nil, fmt.Errorf("format decoder dependency unavailable")
	}
	return d.Decode(path)
}
func loadReviewDecisions(path string) (map[string]string, error) {
	d := currentDeps()
	if d.LoadReviewDecisions == nil {
		return nil, fmt.Errorf("review dependency unavailable")
	}
	return d.LoadReviewDecisions(path)
}
func covered(r formats.Rules, host string, root bool) bool {
	d := currentDeps()
	if d.Covered != nil {
		return d.Covered(r, host, root)
	}
	return formats.Covered(r, host, root)
}
func loadMaintenanceExclusions(root string) ([]string, error) {
	d := currentDeps()
	if d.LoadMaintenanceExclusions == nil {
		return nil, fmt.Errorf("maintenance exclusions dependency unavailable")
	}
	return d.LoadMaintenanceExclusions(root)
}
func loadOfficialClassifier(rolling, reviews, root string) (func(string) string, error) {
	d := currentDeps()
	if d.LoadOfficialClassifier == nil {
		return nil, fmt.Errorf("official policy dependency unavailable")
	}
	return d.LoadOfficialClassifier(rolling, reviews, root)
}
func atomicWriteFile(path string, b []byte) error {
	d := currentDeps()
	if d.AtomicWriteFile == nil {
		return fmt.Errorf("atomic write dependency unavailable")
	}
	return d.AtomicWriteFile(path, b)
}
func officialBody(resp *http.Response, cap int) ([]byte, error) {
	d := currentDeps()
	if d.OfficialBody == nil {
		return nil, fmt.Errorf("official body dependency unavailable")
	}
	return d.OfficialBody(resp, cap)
}
func officialFailure(s string) error {
	d := currentDeps()
	if d.OfficialFailure != nil {
		return d.OfficialFailure(s)
	}
	return errors.New(s)
}

var telemetryAllFields = observability.TelemetryAllFields

const metricsNotInstrumented = observability.MetricsNotInstrumented

func scheduleDecodeJSON(raw []byte) (any, error) { return observability.ScheduleDecodeJSON(raw) }
func corporateIntake(raw json.RawMessage) (map[string]map[string]any, error) {
	d := currentDeps()
	var out map[string]map[string]any
	if d.CorporateIntake == nil {
		return nil, fmt.Errorf("corporate intake dependency unavailable")
	}
	result, err := d.CorporateIntake(raw)
	if err == nil {
		err = json.Unmarshal(result, &out)
	}
	return out, err
}
