package journal

import (
	"context"
	"encoding/json"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/common"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/lockcas"
	"github.com/SpeedeMiner/Geosite-ru-light/internal/release"
)

const stateCodecMax = 16 * 1024 * 1024

var officialOID = regexp.MustCompile(`^[0-9a-f]{40}$`)
var liveSHA = regexp.MustCompile(`^[a-f0-9]{64}$`)
var vpnNumeric = regexp.MustCompile(`^[0-9]+$`)
var journalDeps Deps

func publicASNIP(ip netip.Addr) bool             { return common.PublicASNIP(ip) }
func canonicalJSONLine(v any) ([]byte, error)    { return common.CanonicalJSONLine(v) }
func decodeStrictJSON(raw []byte, dst any) error { return common.DecodeStrictJSON(raw, dst) }
func sha256Hex(raw []byte) string                { return common.SHA256Hex(raw) }
func fingerprintSHA(raw []byte) string           { return lockcas.FingerprintSHA(raw) }
func fingerprintJSON(v any) ([]byte, error)      { return lockcas.FingerprintJSON(v) }
func runGHAPI(ctx context.Context, endpoint string) ([]byte, error) {
	return common.RunGHAPI(ctx, endpoint)
}

func vpnAdmissionSet(values []string) map[string]bool {
	out := make(map[string]bool, len(values))
	for _, value := range values {
		out[value] = true
	}
	return out
}
func vpnAdmissionList(v any) []any {
	switch values := v.(type) {
	case []any:
		return values
	case []string:
		out := make([]any, len(values))
		for i, value := range values {
			out[i] = value
		}
		return out
	default:
		return nil
	}
}
func vpnAdmissionText(v any) string {
	switch value := v.(type) {
	case string:
		return value
	case json.Number:
		return string(value)
	default:
		return ""
	}
}
func vpnAdmissionTruthy(v any) bool {
	switch value := v.(type) {
	case nil:
		return false
	case bool:
		return value
	case string:
		return value != ""
	case json.Number:
		n, err := value.Float64()
		return err == nil && n != 0
	case []any:
		return len(value) > 0
	case []string:
		return len(value) > 0
	case map[string]any:
		return len(value) > 0
	default:
		return false
	}
}
func vpnPythonSpace(r rune) bool  { return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f) }
func vpnTrim(value string) string { return strings.TrimFunc(value, vpnPythonSpace) }
func vpnValidHost(host string) bool {
	if !common.IsValidHostname(host) {
		return false
	}
	last := host[strings.LastIndexByte(host, '.')+1:]
	return !vpnNumeric.MatchString(last) && last != "local" && last != "localhost" && last != "internal" && last != "arpa"
}
func compactDiscoveryTarget(domain string) bool {
	parts := strings.Split(domain, ".")
	if len(parts) == 0 {
		return false
	}
	switch parts[len(parts)-1] {
	case "ru", "su", "by", "kz", "xn--90ais", "xn--80ao21a", "xn--p1ai", "moscow", "tatar", "xn--80adxhks", "xn--p1acf", "xn--d1acj3b", "xn--c1avg", "xn--j1aef", "xn--80aswg", "xn--80asehdb", "yandex", "sber":
		return true
	default:
		return false
	}
}

// Delivery helpers stay owned by internal/release; these wrappers only adapt the
// package's existing API to the journal's original local names.
type deliveryEntry = release.DeliveryEntry
type deliveryJob = release.DeliveryJob

var releaseSealName = release.ReleaseSealName()

func deliveryManifest(path, expected string) ([]deliveryEntry, error) {
	return release.DeliveryManifest(path, expected, release.DefaultDeps())
}
func deliveryManifestBytes(raw []byte, expected string) ([]deliveryEntry, error) {
	return release.DeliveryManifestBytes(raw, expected, release.DefaultDeps())
}
func deliveryJobs(entries []deliveryEntry, repo string) ([]deliveryJob, []deliveryJob, error) {
	return release.DeliveryJobs(entries, repo)
}
func deliveryInventory() map[string]bool    { return release.DeliveryInventory() }
func deliveryDownload(job deliveryJob) bool { return release.DeliveryDownload(job) }
func deliveryPurge(job deliveryJob) bool    { return release.DeliveryPurge(job) }
func deliveryPublish(bundle, root string, env map[string]string) error {
	return release.DeliveryPublish(bundle, root, env, release.DefaultDeps())
}
func deliveryVerify(entries []deliveryEntry, repo, summary string, repair bool, baseline map[string]string, check, purge func(deliveryJob) bool, now func() time.Time, sleep func(time.Duration)) error {
	return release.DeliveryVerify(entries, repo, summary, repair, baseline, check, purge, now, sleep, release.DefaultDeps())
}

var parkingWeak = vpnAdmissionSet([]string{"default_hosting", "lander_script", "shutdown_ru", "icq_shutdown", "lander_path"})
