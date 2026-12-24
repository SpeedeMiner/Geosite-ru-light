package vpntunnel

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVpnTunnelProfileAndCatalog(t *testing.T) {
	config := "remote example.org 443\nproto tcp4-client\nup /ignored\n" +
		"cipher AES-256-CBC\nverify-x509-name \"Example Name\" subject\n" +
		"remote-cert-ku 0x80 0x08\n<ca>\n-----BEGIN CERTIFICATE-----\nabc\n</ca>\n"
	p, err := vpnTunnelInspect(config)
	if err != nil || p.RemoteHost != "example.org" || p.Proto != "tcp-client" ||
		p.VerifyX509Name != "Example Name" || len(p.RemoteCertKU) != 2 {
		t.Fatalf("profile: %+v %v", p, err)
	}
	rendered, err := vpnTunnelConfig(p, "8.8.8.8", "/tmp/auth")
	if err != nil || strings.Contains(rendered, "/ignored") {
		t.Fatalf("unsafe output: %v", err)
	}
	for _, bad := range []string{
		strings.Replace(config, "<ca>", "<ca>\n<ca>", 1),
		strings.Replace(config, "</ca>", "", 1),
		config + "tls-auth /external\n",
		strings.Replace(config, "443", "65536", 1),
		strings.Replace(config, "abc", "abc<evil>", 1),
	} {
		if _, err := vpnTunnelInspect(bad); err == nil {
			t.Error("accepted invalid profile")
		}
	}
	header := "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,OpenVPN_ConfigData_Base64\n"
	encoded := base64.StdEncoding.EncodeToString([]byte(config))
	csv := header + fmt.Sprintf("a,8.8.8.8,10,4,20,Russia,RU,2,1d,%s\n", encoded) +
		fmt.Sprintf("b,8.8.4.4,30,5,10,Russia,RU,3,1d,%s\n", encoded) +
		fmt.Sprintf("a,8.8.8.8,40,3,20,Russia,RU,2,1d,%s\n", encoded) +
		fmt.Sprintf("private,10.0.0.1,99,3,20,Russia,RU,2,1d,%s\n", encoded)
	rows, err := vpnTunnelCatalog(csv)
	if err != nil || len(rows) != 2 || rows[0].Hostname != "a" || rows[0].Score != 40 || rows[1].Hostname != "b" {
		t.Fatalf("catalog: %+v %v", rows, err)
	}
}

func TestVpnTunnelConfig(t *testing.T) {
	p := vpnTunnelProfile{Proto: "tcp-client", Port: 443, Cipher: "AES-256-CBC", Auth: "SHA256",
		KeyDirection: "1", TLSVersionMin: "1.2", RemoteCertEKU: "TLS Web Server Authentication",
		RemoteCertKU: []string{"0x80", "0x08"}, VerifyX509Name: "example", VerifyX509NameMode: "name",
		Blocks: map[string]string{"ca": "<ca>\n-----BEGIN CERTIFICATE-----\nabc\n</ca>",
			"tls-auth": "<tls-auth>\nkey\n</tls-auth>"}}
	got, err := vpnTunnelConfig(p, "8.8.8.8", "/tmp/auth.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"remote 8.8.8.8 443", "proto tcp-client", "route-nopull",
		"remote-cert-tls server", "auth-user-pass /tmp/auth.txt", "cipher AES-256-CBC",
		"data-ciphers-fallback AES-256-CBC", "remote-cert-eku \"TLS Web Server Authentication\"",
		"remote-cert-ku 0x80 0x08", "verify-x509-name \"example\" name", "key-direction 1"} {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("missing %q", line)
		}
	}
	for _, mutate := range []func(*vpnTunnelProfile){
		func(p *vpnTunnelProfile) { p.Proto = "tcp\nscript-security 3" },
		func(p *vpnTunnelProfile) { p.Port = 0 },
		func(p *vpnTunnelProfile) { p.Auth = "SHA256\nup evil" },
		func(p *vpnTunnelProfile) { p.VerifyX509Name = "x\"\nup evil" },
		func(p *vpnTunnelProfile) {
			p.Blocks = map[string]string{"ca": "<ca>\n-----BEGIN CERTIFICATE-----\n</ca>\nup evil\n</ca>"}
		},
	} {
		bad := p
		mutate(&bad)
		if _, err := vpnTunnelConfig(bad, "8.8.8.8", "/tmp/auth"); err == nil {
			t.Error("accepted unsafe profile")
		}
	}
	if _, err := vpnTunnelConfig(p, "::1", "/tmp/auth"); err == nil {
		t.Error("accepted IPv6 endpoint")
	}
	if _, err := vpnTunnelConfig(p, "8.8.8.8", "/tmp/auth\nup evil"); err == nil {
		t.Error("accepted unsafe auth path")
	}
}

func TestVpnTunnelFirewallInitializesEmptyTables(t *testing.T) {
	dir := t.TempDir()
	initialized := map[string]bool{}
	var calls []string
	run := func(_ string, cmd string, args ...string) (string, error) {
		calls = append(calls, cmd+" "+strings.Join(args, " "))
		if strings.HasSuffix(cmd, "-save") {
			if !initialized[strings.TrimSuffix(cmd, "-save")] {
				if cmd == "ip6tables-save" {
					return "*mangle\nCOMMIT\n", nil
				}
				return "", nil
			}
			return "*filter\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n", nil
		}
		if strings.Join(args, " ") == "-t filter -P OUTPUT ACCEPT" {
			initialized[cmd] = true
		}
		return "", nil
	}
	if err := vpnTunnelFirewallEnter(dir, "8.8.8.8", "udp", 1194, run); err != nil {
		t.Fatal(err)
	}
	for _, family := range []string{"iptables", "ip6tables"} {
		if !initialized[family] {
			t.Errorf("%s was not initialized: %v", family, calls)
		}
		data, err := os.ReadFile(filepath.Join(dir, family))
		if err != nil || !strings.Contains(string(data), ":OUTPUT ACCEPT") {
			t.Errorf("missing %s snapshot: %v", family, err)
		}
	}
}

func TestVpnTunnelFirewallRejectsUninitializedSnapshot(t *testing.T) {
	dir := t.TempDir()
	var calls []string
	run := func(_ string, cmd string, args ...string) (string, error) {
		calls = append(calls, cmd+" "+strings.Join(args, " "))
		return "", nil
	}
	if err := vpnTunnelFirewallEnter(dir, "8.8.8.8", "udp", 1194, run); err == nil {
		t.Fatal("accepted an empty snapshot after initialization")
	}
	if _, err := os.Stat(filepath.Join(dir, "snapshots-ready")); !os.IsNotExist(err) {
		t.Fatalf("unexpected ready marker: %v", err)
	}
	if len(calls) != 3 || calls[1] != "iptables -t filter -P OUTPUT ACCEPT" {
		t.Fatalf("unexpected commands before snapshot failure: %v", calls)
	}
}

func TestVpnTunnelFirewallRollback(t *testing.T) {
	for failure := 0; failure < 12; failure++ {
		dir := t.TempDir()
		var calls []string
		n := 0
		run := func(input, cmd string, args ...string) (string, error) {
			calls = append(calls, cmd+" "+strings.Join(args, " "))
			index := n
			n++
			if index == failure {
				return "", errors.New("injected")
			}
			if strings.HasSuffix(cmd, "-save") {
				return "*filter\nCOMMIT\n", nil
			}
			if strings.HasSuffix(cmd, "-restore") && input != "*filter\nCOMMIT\n" {
				t.Error("wrong snapshot")
			}
			return "", nil
		}
		err := vpnTunnelFirewallEnter(dir, "8.8.8.8", "udp", 1194, run)
		if err == nil {
			t.Fatalf("failure %d accepted", failure)
		}
		restored := false
		for _, call := range calls {
			if strings.HasPrefix(call, "iptables-restore") {
				restored = true
			}
		}
		if restored != (failure >= 2) {
			t.Errorf("failure %d: restored=%v calls=%v", failure, restored, calls)
		}
	}
}

func TestVpnTunnelFirewallRestoreBothFamilies(t *testing.T) {
	dir := t.TempDir()
	for _, family := range []string{"iptables", "ip6tables"} {
		if err := os.WriteFile(filepath.Join(dir, family), []byte("snapshot"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var calls []string
	err := vpnTunnelFirewallRestore(dir, func(input, cmd string, _ ...string) (string, error) {
		calls = append(calls, cmd)
		if cmd == "iptables-restore" {
			return "", errors.New("injected")
		}
		return "", nil
	})
	if err == nil || len(calls) != 2 {
		t.Fatalf("restore did not attempt both families: %v %v", calls, err)
	}
}

func TestVpnTunnelLogFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	if err := os.WriteFile(path, []byte("normal\nAUTH_FAILED private details\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := vpnTunnelLogFailure(path); got != "AUTH_FAILED" {
		t.Fatalf("unexpected marker %q", got)
	}
}
