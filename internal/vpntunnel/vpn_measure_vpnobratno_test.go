package vpntunnel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func vpnObratnoTestOVPN(remote string, proto string, port int) string {
	return fmt.Sprintf("client\ndev tun\nproto %s\nremote %s %d\n<ca>\n-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n</ca>\n", proto, remote, port)
}

func TestVPNObratnoParseListingOrderingAndSecurity(t *testing.T) {
	html := `
<html><body>
  <a href="https://evil.example/servers/vpn1.opengw.net/vpn1.opengw.net_ip_udp.ovpn">evil</a>
  <a href="/servers/vpn1.opengw.net/vpn2.opengw.net_ip_udp.ovpn">mismatch</a>
  <a href="/servers/vpn1.opengw.net/vpn1.opengw.net_ip_udp.ovpn?x=1">query</a>
  <a href="/servers/vpn100.opengw.net/vpn100.opengw.net_ddns_tcp.ovpn">100 ddns tcp</a>
  <a href="/servers/vpn100.opengw.net/vpn100.opengw.net_ip_udp.ovpn">100 ip udp</a>
  <a href="https://vpnobratno.info/servers/vpn200.opengw.net/vpn200.opengw.net_ddns_udp.ovpn">200 ddns udp</a>
  <a href="/servers/vpn200.opengw.net/vpn200.opengw.net_ip_udp.ovpn">200 ip udp</a>
  <a href="/servers/vpn100.opengw.net/vpn100.opengw.net_ip_udp.ovpn">dup</a>
</body></html>`
	links := vpnObratnoParseListing(html)
	if len(links) != 4 {
		t.Fatalf("expected 4 valid links, got %d: %+v", len(links), links)
	}
	want := []string{
		"vpn100.opengw.net:ip_udp",
		"vpn200.opengw.net:ip_udp",
		"vpn200.opengw.net:ddns_udp",
		"vpn100.opengw.net:ddns_tcp",
	}
	for i, w := range want {
		got := links[i].Hostname + ":" + links[i].Variant
		if got != w {
			t.Fatalf("link[%d] = %q, want %q", i, got, w)
		}
	}
}

func TestVPNObratnoDiscoverIPAndDDNS(t *testing.T) {
	listing := `
<a href="/servers/vpn101.opengw.net/vpn101.opengw.net_ip_udp.ovpn">ip</a>
<a href="/servers/vpn102.opengw.net/vpn102.opengw.net_ddns_udp.ovpn">ddns</a>
<a href="/servers/vpn103.opengw.net/vpn103.opengw.net_ip_udp.ovpn">private</a>`
	files := map[string]string{
		vpnObratnoListURL: listing,
		"https://vpnobratno.info/servers/vpn101.opengw.net/vpn101.opengw.net_ip_udp.ovpn":   vpnObratnoTestOVPN("91.200.14.1", "udp", 1194),
		"https://vpnobratno.info/servers/vpn102.opengw.net/vpn102.opengw.net_ddns_udp.ovpn": vpnObratnoTestOVPN("vpn102.opengw.net", "udp", 1194),
		"https://vpnobratno.info/servers/vpn103.opengw.net/vpn103.opengw.net_ip_udp.ovpn":   vpnObratnoTestOVPN("10.0.0.1", "udp", 1194),
	}
	fetch := func(_ context.Context, rawURL string, _ int64) ([]byte, error) {
		body, ok := files[rawURL]
		if !ok {
			return nil, errors.New("not found")
		}
		return []byte(body), nil
	}
	lookup := func(_ context.Context, host string) ([]string, error) {
		if host == "vpn102.opengw.net" {
			return []string{"91.200.15.2"}, nil
		}
		return nil, errors.New("nxdomain")
	}
	servers, err := vpnMeasureDiscoverVPNObratnoWith(context.Background(), 5, fetch, lookup)
	if err != nil {
		t.Fatalf("discover failed: %v", err)
	}
	if len(servers) != 2 {
		t.Fatalf("expected 2 usable servers (private IP rejected), got %d: %+v", len(servers), servers)
	}
	if servers[0].ServerIP != "91.200.14.1" || servers[1].ServerIP != "91.200.15.2" {
		t.Fatalf("unexpected server IPs: %q, %q", servers[0].ServerIP, servers[1].ServerIP)
	}
}

func TestVPNObratnoDiscoverAttachesOppositeTransportOncePerHost(t *testing.T) {
	listing := `<a href="/servers/vpn201.opengw.net/vpn201.opengw.net_ddns_tcp.ovpn">ddns tcp</a>
<a href="/servers/vpn201.opengw.net/vpn201.opengw.net_ip_tcp.ovpn">ip tcp</a>
<a href="/servers/vpn201.opengw.net/vpn201.opengw.net_ip_udp.ovpn">ip udp</a>`
	files := map[string]string{
		vpnObratnoListURL: listing,
		"https://vpnobratno.info/servers/vpn201.opengw.net/vpn201.opengw.net_ip_udp.ovpn":   vpnObratnoTestOVPN("91.201.1.1", "udp", 1194),
		"https://vpnobratno.info/servers/vpn201.opengw.net/vpn201.opengw.net_ip_tcp.ovpn":   vpnObratnoTestOVPN("91.201.1.1", "tcp-client", 443),
		"https://vpnobratno.info/servers/vpn201.opengw.net/vpn201.opengw.net_ddns_tcp.ovpn": vpnObratnoTestOVPN("vpn201.opengw.net", "tcp-client", 443),
	}
	var fetched []string
	fetch := func(_ context.Context, rawURL string, _ int64) ([]byte, error) {
		fetched = append(fetched, rawURL)
		body, ok := files[rawURL]
		if !ok {
			return nil, errors.New("not found")
		}
		return []byte(body), nil
	}
	servers, err := vpnMeasureDiscoverVPNObratnoWith(context.Background(), 5, fetch, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 1 || servers[0].Hostname != "vpn201.opengw.net" {
		t.Fatalf("expected one host entry, got %+v", servers)
	}
	if servers[0].FallbackProfile == nil || servers[0].FallbackProfile.Proto != "tcp-client" || servers[0].FallbackServerIP != "91.201.1.1" {
		t.Fatalf("missing resolved TCP fallback: %+v", servers[0])
	}
	if len(fetched) != 3 || !strings.HasSuffix(fetched[2], "_ip_tcp.ovpn") {
		t.Fatalf("did not prefer ip_tcp fallback: %v", fetched)
	}
}

func TestVPNMeasureSupplementsAndFallsBackToVPNObratno(t *testing.T) {
	root := wave1RepoRoot(t)
	_, batchPath, _ := vpnMeasureTestPlan(t, []string{"service-one.example.com"})
	invPath := filepath.Join(t.TempDir(), "inventory.tsv")
	if err := os.WriteFile(invPath, []byte("category\tprefix\nru\t91.200.12.0/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("UTLS_PROBE", "/mock/utls-probe")
	t.Setenv("UTLS_RU_PREFIXES", "/mock/prefixes.txt")

	ovpn2 := vpnObratnoTestOVPN("91.200.16.2", "udp", 1194)
	prof2, err := vpnTunnelInspect(ovpn2)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	voServer := vpnTunnelServer{
		Hostname: "vpn999.opengw.net", ServerIP: "91.200.16.2",
		CountryLong: "Russian Federation", CountryShort: "RU",
		Config: ovpn2, Profile: prof2,
	}

	// Case 1: VPN Gate has only 1 server -> supplemented with VPNObratno to reach 2/2 distinct RU exits.
	baseTime := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	var tick int64
	nextTime := func() time.Time {
		n := atomic.AddInt64(&tick, 1)
		return baseTime.Add(time.Duration(n) * time.Second)
	}
	vgCSV := vpnMeasureTestCatalog(t, [][2]string{{"vpn1", "91.200.12.1"}})
	exits := []vpnMeasureExitInfo{
		{IP: "91.200.12.1", ASN: 2001, Country: "RU", VerifiedBySources: 2},
		{IP: "91.200.16.2", ASN: 2002, Country: "RU", VerifiedBySources: 2},
	}
	idx := 0
	deps := vpnMeasureDeps{
		requireNamespace: func() error { return nil },
		fetchCatalog:     func(_ context.Context) (string, error) { return vgCSV, nil },
		fetchVPNObratno: func(_ context.Context, _ int) ([]vpnTunnelServer, error) {
			return []vpnTunnelServer{voServer}, nil
		},
		firewallEnter:   func(_, _, _ string, _ int) error { return nil },
		firewallRestore: func(_ string) error { return nil },
		startTunnel: func(_ context.Context, _, _, _ string, _ time.Duration) (string, func(), error) {
			return "tun0", func() {}, nil
		},
		verifyExit: func(_ context.Context, _ string) (vpnMeasureExitInfo, error) {
			e := exits[idx]
			idx++
			return e, nil
		},
		probeHealth: func(_ context.Context, _, _ string) (bool, map[string]any) {
			return true, map[string]any{"healthy": true, "ru_https": true, "global_https": true, "doh": true}
		},
		probeNames: func(_ context.Context, _, _, _, _ string, names []string, _ bool) (map[string]map[string]any, map[string]any, error) {
			ts := nextTime()
			out := make(map[string]map[string]any, len(names))
			for _, n := range names {
				out[n] = vpnMeasureMockObs(n, ts)
			}
			return out, nil, nil
		},
		parkingRegPath: filepath.Join(root, "data", "parking-fingerprints.json"),
		now:            nextTime,
	}
	out1 := filepath.Join(t.TempDir(), "out-supp")
	if err := vpnMeasureRun([]string{batchPath, invPath, "/unused", out1, "--exits", "2", "--attempts", "4"}, testMeasureDeps(deps)); err != nil {
		t.Fatalf("supplemented vpnMeasureRun failed: %v", err)
	}

	// Case 2: VPN Gate fetch fails completely -> fallback to VPNObratno succeeds for 1 exit.
	idx = 1
	deps.fetchCatalog = func(_ context.Context) (string, error) { return "", errors.New("vpngate unavailable") }
	out2 := filepath.Join(t.TempDir(), "out-fallback")
	if err := vpnMeasureRun([]string{batchPath, invPath, "/unused", out2, "--exits", "1", "--attempts", "2"}, testMeasureDeps(deps)); err != nil {
		t.Fatalf("fallback vpnMeasureRun failed: %v", err)
	}
}

func TestVPNMeasurePreAdmissionFailuresAndDuplicateASNDoNotExhaustBudget(t *testing.T) {
	root := wave1RepoRoot(t)
	_, batchPath, _ := vpnMeasureTestPlan(t, []string{"service-one.example.com"})
	tmp := t.TempDir()
	invPath := filepath.Join(tmp, "inventory.tsv")
	if err := os.WriteFile(invPath, []byte("category\tprefix\nru\t91.200.12.0/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	hintsPath := filepath.Join(tmp, "hints.txt")
	hintsBody := "91.200.11.0/24 # AS12389\n91.200.12.0/24 # AS12389\n91.200.13.0/24 # AS25591\n"
	if err := os.WriteFile(hintsPath, []byte(hintsBody), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("UTLS_PROBE", "/mock/utls-probe")
	t.Setenv("UTLS_RU_PREFIXES", "/mock/prefixes.txt")

	// 6 dead VPN Gate servers + 1 Rostelecom VPN Gate + 1 duplicate Rostelecom VPNObratno + 1 BCLan VPNObratno.
	vgCSV := vpnMeasureTestCatalog(t, [][2]string{
		{"vpn1", "91.201.1.1"},
		{"vpn2", "91.202.1.1"},
		{"vpn3", "91.203.1.1"},
		{"vpn4", "91.204.1.1"},
		{"vpn5", "91.205.1.1"},
		{"vpn6", "91.206.1.1"},
		{"vpn7", "91.200.11.1"},
	})
	makeVO := func(host, ip string) vpnTunnelServer {
		ovpn := vpnObratnoTestOVPN(ip, "udp", 1194)
		prof, err := vpnTunnelInspect(ovpn)
		if err != nil {
			t.Fatalf("inspect %s: %v", host, err)
		}
		return vpnTunnelServer{
			Hostname: host, ServerIP: ip,
			CountryLong: "Russian Federation", CountryShort: "RU",
			Config: ovpn, Profile: prof,
		}
	}
	voServers := []vpnTunnelServer{
		makeVO("vpn101.opengw.net", "91.200.12.1"), // AS12389 (duplicate if 91.200.11.1 succeeded)
		makeVO("vpn102.opengw.net", "91.200.13.1"), // AS25591 (distinct!)
	}

	baseTime := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	var tick int64
	nextTime := func() time.Time {
		n := atomic.AddInt64(&tick, 1)
		return baseTime.Add(time.Duration(n) * time.Second)
	}
	var currentIP string
	deps := vpnMeasureDeps{
		requireNamespace: func() error { return nil },
		fetchCatalog:     func(_ context.Context) (string, error) { return vgCSV, nil },
		fetchVPNObratno:  func(_ context.Context, _ int) ([]vpnTunnelServer, error) { return voServers, nil },
		firewallEnter: func(_, ip, _ string, _ int) error {
			currentIP = ip
			return nil
		},
		firewallRestore: func(_ string) error { return nil },
		startTunnel: func(_ context.Context, _, _, _ string, _ time.Duration) (string, func(), error) {
			// All 91.201..91.206 VPN Gate nodes fail pre-admission tunnel connect.
			if currentIP != "91.200.11.1" && currentIP != "91.200.12.1" && currentIP != "91.200.13.1" {
				return "", nil, errors.New("tunnel timeout")
			}
			return "tun0", func() {}, nil
		},
		verifyExit: func(_ context.Context, _ string) (vpnMeasureExitInfo, error) {
			if currentIP == "91.200.13.1" {
				return vpnMeasureExitInfo{IP: currentIP, ASN: 25591, Country: "RU", Org: "BCLan LLC", VerifiedBySources: 2}, nil
			}
			return vpnMeasureExitInfo{IP: currentIP, ASN: 12389, Country: "RU", Org: "PJSC Rostelecom", VerifiedBySources: 2}, nil
		},
		probeHealth: func(_ context.Context, _, _ string) (bool, map[string]any) {
			return true, map[string]any{"healthy": true, "ru_https": true, "global_https": true, "doh": true}
		},
		probeNames: func(_ context.Context, _, _, _, _ string, names []string, _ bool) (map[string]map[string]any, map[string]any, error) {
			ts := nextTime()
			out := make(map[string]map[string]any, len(names))
			for _, n := range names {
				out[n] = vpnMeasureMockObs(n, ts)
			}
			return out, nil, nil
		},
		parkingRegPath: filepath.Join(root, "data", "parking-fingerprints.json"),
		hintsPath:      hintsPath,
		now:            nextTime,
	}
	outDir := filepath.Join(tmp, "out")
	if err := vpnMeasureRun([]string{batchPath, invPath, "/unused", outDir, "--exits", "2", "--attempts", "6"}, testMeasureDeps(deps)); err != nil {
		t.Fatalf("expected COMPLETE despite pre-admission failures & duplicate ASN: %v", err)
	}
}

func TestVPNMeasureVerifyExitUpstreamEndpoints(t *testing.T) {
	fetch := func(_ context.Context, rawURL string) (map[string]any, error) {
		switch rawURL {
		case "https://4.ident.me/json":
			return map[string]any{
				"ip": "90.154.72.166", "cc": "RU", "asn": float64(42610), "aso": "PJSC Rostelecom",
			}, nil
		case "https://ipleak.net/json/":
			return nil, errors.New("rate limited")
		case "https://ipinfo.io/json":
			return map[string]any{
				"ip": "90.154.72.166", "country": "RU", "org": "AS42610 OJSC National Cable Networks",
			}, nil
		case "https://stat.ripe.net/data/network-info/data.json?resource=90.154.72.166":
			return map[string]any{
				"data": map[string]any{"asns": []any{"42610"}, "prefix": "90.154.72.0/23"},
			}, nil
		default:
			return nil, errors.New("unexpected URL: " + rawURL)
		}
	}
	// Note: ctDecode produces json.Number for integers; test with json.Number too.
	fetchNum := func(ctx context.Context, rawURL string) (map[string]any, error) {
		m, err := fetch(ctx, rawURL)
		if err != nil {
			return nil, err
		}
		if conn, ok := m["connection"].(map[string]any); ok {
			conn["asn"] = "AS42610"
		}
		return m, nil
	}
	info, err := vpnMeasureVerifyExitWith(context.Background(), fetchNum)
	if err != nil {
		t.Fatalf("vpnMeasureVerifyExitWith failed: %v", err)
	}
	if info.IP != "90.154.72.166" || info.ASN != 42610 || info.Country != "RU" || info.VerifiedBySources != 2 || info.ASNConflict {
		t.Fatalf("unexpected exit info: %+v", info)
	}
}
