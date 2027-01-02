package vpntunnel

import (
	"errors"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// Catalog rows remain in the caller. Only scheduling identities cross this
// boundary, so OpenVPN profiles and credentials never enter the merge output.
type vpnCatalogIdentity struct {
	IP   string `json:"ip"`
	Host string `json:"host"`
}

var vpnShortHost = regexp.MustCompile(`^vpn[0-9]+$`)

type vpnExitAdmissionRequest struct {
	ASN      int64    `json:"asn"`
	IP       string   `json:"ip"`
	Excluded []int64  `json:"excluded"`
	Accepted []int64  `json:"accepted"`
	Degraded []int64  `json:"degraded"`
	IPs      []string `json:"ips"`
}

type vpnCompletionRequest struct {
	State        string `json:"state"`
	QuorumMode   string `json:"quorum_mode,omitempty"`
	Measurements int    `json:"measurements"`
	Attempted    int    `json:"attempted"`
	ExitsWanted  int    `json:"exits_wanted"`
	URLsWanted   int    `json:"urls_wanted"`
	Exits        []struct {
		ASN  int64  `json:"asn"`
		IP   string `json:"ip"`
		URLs int    `json:"urls"`
	} `json:"exits"`
}

// CompletionRequest is the minimal receipt summary checked by VPNComplete.
type CompletionRequest = vpnCompletionRequest

// A complete negative scan is valid evidence when every requested target
// was measured over distinct verified exits. HTTP success is not required.
func vpnComplete(req vpnCompletionRequest) bool {
	requiredExits := req.ExitsWanted
	if req.QuorumMode == "single_ru_asn" && req.ExitsWanted >= 2 {
		requiredExits = 1
	}
	if req.State != "COMPLETE" || req.ExitsWanted < 1 || req.URLsWanted < 1 ||
		req.Measurements != requiredExits*req.URLsWanted || req.Attempted != req.URLsWanted ||
		len(req.Exits) != requiredExits {
		return false
	}
	asns, ips := map[int64]bool{}, map[string]bool{}
	for _, exit := range req.Exits {
		if exit.ASN <= 0 || !vpnPublicExit(exit.IP) || exit.URLs != req.URLsWanted ||
			asns[exit.ASN] || ips[exit.IP] {
			return false
		}
		asns[exit.ASN], ips[exit.IP] = true, true
	}
	return true
}

// VPNComplete reports whether the requested distinct exit and URL partition completed.
func VPNComplete(req CompletionRequest) bool { return vpnComplete(req) }

// Admission only decides whether to run the two canaries. The caller still
// owns the independent metadata checks and commits a healthy exit after both.
func vpnExitAdmission(req vpnExitAdmissionRequest) (string, error) {
	if req.ASN <= 0 || !vpnPublicExit(req.IP) {
		return "", errors.New("invalid VPN exit")
	}
	for _, asn := range req.Degraded {
		if asn == req.ASN {
			return "degraded_asn", nil
		}
	}
	for _, group := range [][]int64{req.Excluded, req.Accepted} {
		for _, asn := range group {
			if asn == req.ASN {
				return "already_used_asn", nil
			}
		}
	}
	for _, ip := range req.IPs {
		if ip == req.IP {
			return "already_used_asn", nil
		}
	}
	return "measure", nil
}

func vpnCatalogIndices(rows []vpnCatalogIdentity) ([]int, error) {
	indices := make([]int, 0, len(rows))
	ips, hosts := map[netip.Addr]bool{}, map[string]bool{}
	for i, row := range rows {
		ip, err := netip.ParseAddr(row.IP)
		if err != nil || !ip.Is4() || ip.String() != row.IP {
			return nil, errors.New("invalid VPN catalog address")
		}
		host := strings.ToLower(strings.TrimRight(row.Host, "."))
		if vpnShortHost.MatchString(host) {
			host += ".opengw.net"
		}
		if !vpnPublicExit(row.IP) || ips[ip] || hosts[host] {
			continue
		}
		ips[ip], hosts[host] = true, true
		indices = append(indices, i)
	}
	return indices, nil
}

// Only fixed labels may leave the OpenVPN log boundary.
func vpnTunnelDiagnostics(raw []byte) []string {
	if len(raw) > 65536 {
		raw = raw[len(raw)-65536:]
	}
	text := string(raw)
	labels := map[string]string{
		"Initialization Sequence Completed": "TUN_INITIALIZED",
		"VERIFY ERROR":                      "CERTIFICATE_REJECTED", "AUTH_FAILED": "AUTH_REJECTED",
		"TLS Error": "TLS_ERROR", "TLS handshake failed": "TLS_ERROR",
		"TLS key negotiation failed": "TLS_ERROR", "Connection reset": "TRANSPORT_RESET",
		"SIGTERM": "TERMINATED",
	}
	found := map[string]bool{}
	for marker, label := range labels {
		if strings.Contains(text, marker) {
			found[label] = true
		}
	}
	out := make([]string, 0, len(found))
	for label := range found {
		out = append(out, label)
	}
	sort.Strings(out)
	return out
}
