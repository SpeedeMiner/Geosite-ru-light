package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type vpnTunnelProfile struct {
	RemoteHost         string            `json:"remote_host"`
	Proto              string            `json:"proto"`
	Port               int               `json:"port"`
	Cipher             string            `json:"cipher"`
	Auth               string            `json:"auth"`
	KeyDirection       string            `json:"key_direction"`
	TLSVersionMin      string            `json:"tls_version_min"`
	TLSVersionMax      string            `json:"tls_version_max"`
	TLSCipher          string            `json:"tls_cipher"`
	TLSCiphersuites    string            `json:"tls_ciphersuites"`
	TLSCertProfile     string            `json:"tls_cert_profile"`
	RemoteCertEKU      string            `json:"remote_cert_eku"`
	RemoteCertKU       []string          `json:"remote_cert_ku"`
	VerifyX509Name     string            `json:"verify_x509_name"`
	VerifyX509NameMode string            `json:"verify_x509_name_mode"`
	Blocks             map[string]string `json:"blocks"`
}

func vpnTunnelConfig(p vpnTunnelProfile, ip, auth string) (string, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() || p.Port < 1 || p.Port > 65535 ||
		(p.Proto != "udp" && p.Proto != "tcp-client") || auth == "" || strings.ContainsAny(auth, "\r\n\x00") {
		return "", errors.New("invalid tunnel endpoint or authentication path")
	}
	valid := func(value, pattern string) bool {
		return value == "" || regexp.MustCompile("^(?:"+pattern+")$").MatchString(value)
	}
	for _, field := range [][2]string{
		{p.Cipher, `[A-Za-z0-9_.:+-]{1,80}`}, {p.Auth, `[A-Za-z0-9_.:+-]{1,80}`},
		{p.KeyDirection, `[01]`}, {p.TLSVersionMin, `1\.[0-3]|or-highest|default`},
		{p.TLSVersionMax, `1\.[0-3]|or-highest|default`},
		{p.TLSCipher, `[-A-Za-z0-9_:.!@,+=/]{1,256}`}, {p.TLSCiphersuites, `[-A-Za-z0-9_:.!@,+=/]{1,256}`},
		{p.TLSCertProfile, `legacy|preferred`}, {p.RemoteCertEKU, `[A-Za-z0-9_.: -]{1,120}`},
		{p.VerifyX509Name, `[A-Za-z0-9_.:,=/+ -]{1,200}`}, {p.VerifyX509NameMode, `name|subject`},
	} {
		if !valid(field[0], field[1]) {
			return "", errors.New("invalid tunnel profile option")
		}
	}
	if len(p.RemoteCertKU) > 4 {
		return "", errors.New("invalid tunnel key usage")
	}
	for _, ku := range p.RemoteCertKU {
		if ku == "" || !valid(ku, `0x[0-9A-Fa-f]{1,8}`) {
			return "", errors.New("invalid tunnel key usage")
		}
	}
	if !strings.Contains(p.Blocks["ca"], "-----BEGIN CERTIFICATE-----") {
		return "", errors.New("missing tunnel CA")
	}
	lines := []string{"client", "dev tun", "proto " + p.Proto, fmt.Sprintf("remote %s %d", ip, p.Port),
		"nobind", "persist-key", "persist-tun", "remote-cert-tls server", "auth-user-pass " + auth,
		"auth-nocache", "resolv-retry infinite", "route-nopull", "redirect-gateway def1",
		"connect-retry 2 5", "verb 4", "mute 10", "data-ciphers AES-256-GCM:AES-128-GCM:AES-128-CBC"}
	if p.Cipher != "" {
		lines = append(lines, "cipher "+p.Cipher, "data-ciphers-fallback "+p.Cipher)
	}
	if p.Auth != "" {
		lines = append(lines, "auth "+p.Auth)
	}
	for _, option := range [][2]string{{"tls-version-min", p.TLSVersionMin}, {"tls-version-max", p.TLSVersionMax},
		{"tls-cipher", p.TLSCipher}, {"tls-ciphersuites", p.TLSCiphersuites}, {"tls-cert-profile", p.TLSCertProfile},
		{"remote-cert-eku", p.RemoteCertEKU}} {
		if option[1] == "" {
			continue
		}
		value := option[1]
		if option[0] == "remote-cert-eku" {
			value = strconv.Quote(value)
		}
		lines = append(lines, option[0]+" "+value)
	}
	if len(p.RemoteCertKU) > 0 {
		lines = append(lines, "remote-cert-ku "+strings.Join(p.RemoteCertKU, " "))
	}
	if p.VerifyX509Name != "" {
		line := "verify-x509-name \"" + p.VerifyX509Name + "\""
		if p.VerifyX509NameMode != "" {
			line += " " + p.VerifyX509NameMode
		}
		lines = append(lines, line)
	}
	if p.KeyDirection != "" && p.Blocks["tls-auth"] != "" {
		lines = append(lines, "key-direction "+p.KeyDirection)
	}
	for _, name := range []string{"ca", "tls-auth", "tls-crypt", "tls-crypt-v2"} {
		block, ok := p.Blocks[name]
		if !ok {
			continue
		}
		parts := strings.Split(block, "\n")
		if len(block) > 64000 || len(parts) < 3 || !strings.EqualFold(parts[0], "<"+name+">") || parts[len(parts)-1] != "</"+name+">" {
			return "", errors.New("invalid tunnel inline block")
		}
		for _, line := range parts[1 : len(parts)-1] {
			if strings.Contains(line, "<") || strings.ContainsAny(line, "\r\x00") {
				return "", errors.New("invalid tunnel inline block")
			}
		}
		lines = append(lines, block)
	}
	return strings.Join(lines, "\n") + "\n", nil
}

var vpnTunnelFatal = []string{"TLS key negotiation failed to occur", "TLS handshake failed", "TLS Error:", "VERIFY ERROR:", "AUTH_FAILED", "Exiting due to fatal error"}

func vpnTunnelLogFailure(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return ""
	}
	if stat.Size() > 65536 {
		_, _ = f.Seek(-65536, io.SeekEnd)
	}
	data, _ := io.ReadAll(io.LimitReader(f, 65536))
	lines := strings.Split(string(data), "\n")
	if len(lines) > 31 {
		lines = lines[len(lines)-31:]
	}
	tail := strings.Join(lines, "\n")
	for _, marker := range vpnTunnelFatal {
		if strings.Contains(tail, marker) {
			return marker
		}
	}
	return ""
}

var vpnTunnelDevice = regexp.MustCompile(`\bdev\s+(tun[^\s]*)`)
var vpnTunnelNamespace = regexp.MustCompile(`^geoip-vpn-[0-9]+-[0-9]+$`)

// The pinned runner requires this namespace before changing firewall rules
// or starting OpenVPN. Enforce the same boundary for direct CLI invocations.
func vpnTunnelRequireNamespace() error {
	if os.Geteuid() != 0 {
		return errors.New("VPN tunnel requires root in the isolated namespace")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ip", "netns", "identify", strconv.Itoa(os.Getpid())).Output()
	name := strings.TrimSpace(string(out))
	if err != nil || !vpnTunnelNamespace.MatchString(name) {
		return errors.New("isolated VPN namespace required")
	}
	active, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		return err
	}
	named, err := os.Stat("/run/netns/" + name)
	if err != nil || !os.SameFile(active, named) {
		return errors.New("VPN namespace identity mismatch")
	}
	return nil
}

func vpnTunnelRouteDevice() string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ip", "-4", "route", "get", "1.1.1.1").Output()
	if err != nil {
		return ""
	}
	match := vpnTunnelDevice.FindSubmatch(out)
	if len(match) != 2 {
		return ""
	}
	return string(match[1])
}

// The caller owns the firewall scope. This process owns OpenVPN until it has
// exited, including when the caller terminates the supervisor.
func vpnTunnelSupervise(config, logPath, ready string, timeout time.Duration) error {
	cmd := exec.Command("openvpn", "--config", config, "--verb", "3")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stdout
	vpnTunnelSetDeathSignal(cmd)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	stop := func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(8 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			return fmt.Errorf("OpenVPN exited before readiness: %v", err)
		case <-signals:
			stop()
			return errors.New("tunnel interrupted")
		case <-timer.C:
			stop()
			return errors.New("tunnel route deadline exceeded")
		case <-tick.C:
			if marker := vpnTunnelLogFailure(logPath); marker != "" {
				stop()
				return fmt.Errorf("OpenVPN reported %s", marker)
			}
			if vpnTunnelRouteDevice() == "" {
				continue
			}
			f, err := os.OpenFile(ready, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				stop()
				return err
			}
			defer os.Remove(ready)
			if err = f.Close(); err != nil {
				stop()
				return err
			}
			timer.Stop()
			tick.Stop()
			select {
			case err := <-done:
				return fmt.Errorf("OpenVPN exited: %v", err)
			case <-signals:
				stop()
				return nil
			}
		}
	}
}

func vpnTunnelCommand(args []string) error {
	if len(args) == 1 && (args[0] == "merge" || args[0] == "diagnostics" || args[0] == "route" || args[0] == "admit" || args[0] == "complete") {
		return vpnTunnelRuntimeCommand(args[0])
	}
	if len(args) > 0 && (args[0] == "firewall-enter" || args[0] == "firewall-restore" || args[0] == "supervise") {
		if err := vpnTunnelRequireNamespace(); err != nil {
			return err
		}
	}
	if len(args) == 1 && args[0] == "catalog" {
		data, err := io.ReadAll(io.LimitReader(os.Stdin, (32<<20)+1))
		if err != nil || len(data) > 32<<20 {
			return errors.New("VPN catalog too large")
		}
		servers, err := vpnTunnelCatalog(string(data))
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(servers)
	}
	if len(args) == 1 && args[0] == "inspect" {
		data, err := io.ReadAll(io.LimitReader(os.Stdin, 64001))
		if err != nil || len(data) > 64000 {
			return errors.New("invalid tunnel profile size")
		}
		profile, err := vpnTunnelInspect(string(data))
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(profile)
	}
	if len(args) == 5 && args[0] == "firewall-enter" {
		port, err := strconv.Atoi(args[4])
		if err != nil {
			return errors.New("invalid tunnel port")
		}
		return vpnTunnelFirewallEnter(args[1], args[2], args[3], port, vpnTunnelRun)
	}
	if len(args) == 2 && args[0] == "firewall-restore" {
		return vpnTunnelFirewallRestore(args[1], vpnTunnelRun)
	}
	if len(args) == 1 && args[0] == "config" {
		var request struct {
			Profile vpnTunnelProfile `json:"profile"`
			IP      string           `json:"ip"`
			Auth    string           `json:"auth"`
		}
		if err := json.NewDecoder(io.LimitReader(os.Stdin, 256*1024)).Decode(&request); err != nil {
			return err
		}
		config, err := vpnTunnelConfig(request.Profile, request.IP, request.Auth)
		if err != nil {
			return err
		}
		_, err = io.WriteString(os.Stdout, config)
		return err
	}
	if len(args) == 5 && args[0] == "supervise" {
		seconds, err := strconv.Atoi(args[4])
		if err != nil || seconds < 1 || seconds > 300 {
			return errors.New("invalid tunnel timeout")
		}
		return vpnTunnelSupervise(args[1], args[2], args[3], time.Duration(seconds)*time.Second)
	}
	return errors.New("usage: vpn-tunnel config | supervise CONFIG LOG READY SECONDS")
}
