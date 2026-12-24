package vpntunnel

import (
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
)

// AdmissionRow is the JSON object used by the scheduler and DNS prefilter.
type AdmissionRow = map[string]any
type vpnAdmissionRow = AdmissionRow

// PrescreenRequest is the request accepted by Prescreen.
type PrescreenRequest = vpnPrescreenRequest

// PrescreenObservation is one bounded probe result returned by Prescreen.
type PrescreenObservation = vpnPrescreenObservation

// RuntimeDeps contains the small set of domain callbacks owned by the CLI.
// vpntunnel never imports tools/geosite-delta.
type RuntimeDeps struct {
	ValidHost     func(string) bool
	CompactTarget func(string) bool
	CanaryHosts   []string
}

// EvidencePlan is the part of the CLI evidence plan consumed by measurement.
type EvidencePlan struct {
	SHA     string
	Batches []EvidenceBatch
}

type EvidenceBatch struct {
	Rows    []MeasureTarget
	Binding EvidenceBinding
}

type MeasureTarget struct {
	Host string
	URL  string
	Rule string
	Type string
}

type EvidenceBinding struct {
	Version  int
	Batch    int
	PlanSHA  string
	BatchSHA string
}

// MeasureDeps supplies domain logic that remains in the command package.
type MeasureDeps struct {
	Runtime                 RuntimeDeps
	ReadEvidencePlan        func(string, bool) (EvidencePlan, error)
	EvaluateCanary          func(map[string]any) (map[string]any, error)
	BuildObservationRecords func(map[string]any) (map[string]any, error)
}

func vpnAdmissionSet(values []string) map[string]bool {
	out := make(map[string]bool, len(values))
	for _, value := range values {
		out[value] = true
	}
	return out
}

func vpnValidHost(host string) bool { return common.IsValidHostname(host) }

func vpnPublicExit(value string) bool {
	ip, err := netip.ParseAddr(value)
	if err != nil || !ip.Is4() || ip.String() != value || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	if value == "192.0.0.9" || value == "192.0.0.10" {
		return true
	}
	return common.PublicASNIP(ip)
}

func vpnJSONLLines(raw string) []string {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	out := lines[:0]
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) != "" {
			out = append(out, line)
		}
	}
	return out
}

func vpnEvidenceInt(value any) (int64, bool) {
	n, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := strconv.ParseInt(string(n), 10, 64)
	return i, err == nil
}
