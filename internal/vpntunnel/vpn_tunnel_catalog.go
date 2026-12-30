package vpntunnel

import (
	"encoding/base64"
	"encoding/csv"
	"errors"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

type vpnTunnelServer struct {
	Hostname         string            `json:"hostname"`
	ServerIP         string            `json:"server_ip"`
	CountryLong      string            `json:"country_long"`
	CountryShort     string            `json:"country_short"`
	Score            int               `json:"score"`
	Ping             int               `json:"ping_ms"`
	Speed            int               `json:"speed_bps"`
	Sessions         int               `json:"vpn_sessions"`
	Uptime           string            `json:"uptime"`
	Config           string            `json:"config"`
	Profile          vpnTunnelProfile  `json:"profile"`
	FallbackConfig   string            `json:"fallback_config,omitempty"`
	FallbackProfile  *vpnTunnelProfile `json:"fallback_profile,omitempty"`
	FallbackServerIP string            `json:"fallback_server_ip,omitempty"`
}

var vpnTunnelCatalogHost = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)

// Parse the official CSV in one native call, retaining the upstream's
// last-row-per-host selection and stable score/speed/ping ordering.
func vpnTunnelCatalog(input string) ([]vpnTunnelServer, error) {
	lines := strings.Split(strings.ReplaceAll(input, "\r\n", "\n"), "\n")
	start := -1
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimLeft(line, " \t"), "#HostName,") {
			start = i
			break
		}
	}
	if start < 0 {
		return nil, errors.New("missing VPN catalog header")
	}
	lines[start] = strings.TrimPrefix(strings.TrimLeft(lines[start], " \t"), "#")
	reader := csv.NewReader(strings.NewReader(strings.Join(lines[start:], "\n")))
	reader.FieldsPerRecord = -1
	reader.LazyQuotes = true
	header, err := reader.Read()
	if err != nil {
		return nil, err
	}
	columns := map[string]int{}
	for i, name := range header {
		columns[strings.TrimSpace(name)] = i
	}
	for _, name := range []string{"HostName", "IP", "Score", "Ping", "Speed", "CountryLong", "CountryShort",
		"NumVpnSessions", "Uptime", "OpenVPN_ConfigData_Base64"} {
		if _, ok := columns[name]; !ok {
			return nil, errors.New("missing VPN catalog column")
		}
	}
	servers := map[string]vpnTunnelServer{}
	for {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		get := func(name string) string {
			index := columns[name]
			if index >= len(row) {
				return ""
			}
			return strings.TrimSpace(row[index])
		}
		host, ip := get("HostName"), get("IP")
		if !strings.EqualFold(get("CountryShort"), "RU") || !vpnTunnelCatalogHost.MatchString(host) || !vpnPublicExit(ip) {
			continue
		}
		encoded := get("OpenVPN_ConfigData_Base64")
		if encoded == "" || strings.ContainsAny(encoded, "\r\n") {
			continue
		}
		config, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(config) > 64000 || !utf8.Valid(config) {
			continue
		}
		profile, err := vpnTunnelInspect(string(config))
		if err != nil {
			continue
		}
		number := func(name string) int {
			n, err := strconv.Atoi(get(name))
			if err != nil {
				return 0
			}
			return n
		}
		servers[host] = vpnTunnelServer{Hostname: host, ServerIP: ip, CountryLong: get("CountryLong"),
			CountryShort: "RU", Score: number("Score"), Ping: number("Ping"), Speed: number("Speed"),
			Sessions: number("NumVpnSessions"), Uptime: get("Uptime"), Config: string(config), Profile: profile}
	}
	out := make([]vpnTunnelServer, 0, len(servers))
	for _, server := range servers {
		out = append(out, server)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.Speed != b.Speed {
			return a.Speed > b.Speed
		}
		if a.Ping != b.Ping {
			return a.Ping < b.Ping
		}
		return a.Hostname < b.Hostname
	})
	return out, nil
}
