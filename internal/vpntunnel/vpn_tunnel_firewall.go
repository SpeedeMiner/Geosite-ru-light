package vpntunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type vpnTunnelCommandRunner func(string, string, ...string) (string, error)

func vpnTunnelRun(input, command string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, command, args...)
	vpnTunnelSetDeathSignal(cmd)
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && len(exitErr.Stderr) > 0 {
			detail := strings.Join(strings.Fields(string(exitErr.Stderr)), " ")
			if len(detail) > 300 {
				detail = detail[:300]
			}
			return "", fmt.Errorf("%s failed: %w (%s)", command, err, detail)
		}
		return "", fmt.Errorf("%s failed: %w", command, err)
	}
	if len(out) > 8<<20 {
		return "", errors.New("firewall snapshot too large")
	}
	return string(out), nil
}

func vpnTunnelFirewallRestore(dir string, run vpnTunnelCommandRunner) error {
	var failures []string
	for _, family := range []string{"iptables", "ip6tables"} {
		f, err := os.Open(filepath.Join(dir, family))
		if err != nil {
			failures = append(failures, family)
			continue
		}
		data, err := io.ReadAll(io.LimitReader(f, (8<<20)+1))
		f.Close()
		if err != nil || len(data) == 0 || len(data) > 8<<20 {
			failures = append(failures, family)
			continue
		}
		if _, err = run(string(data), family+"-restore"); err != nil {
			failures = append(failures, family)
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("firewall restore failed: %s", strings.Join(failures, ","))
	}
	return nil
}

// The caller supplies a private, freshly created directory. Both snapshots
// must be durable before any OUTPUT rule is changed.
func vpnTunnelFirewallEnter(dir, ip, proto string, port int, run vpnTunnelCommandRunner) error {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() || port < 1 || port > 65535 || (proto != "udp" && proto != "tcp-client") {
		return errors.New("invalid tunnel firewall endpoint")
	}
	for _, family := range []string{"iptables", "ip6tables"} {
		data, err := run("", family+"-save")
		if err == nil && !strings.Contains("\n"+data, "\n*filter\n") {
			// A fresh namespace may lack a filter table. Commit the default
			// OUTPUT policy so iptables-nft creates it before the snapshot.
			if _, err = run("", family, "-t", "filter", "-P", "OUTPUT", "ACCEPT"); err != nil {
				return fmt.Errorf("cannot initialize %s filter table: %w", family, err)
			}
			data, err = run("", family+"-save")
		}
		if err != nil {
			return fmt.Errorf("cannot snapshot %s: %w", family, err)
		}
		if !strings.Contains("\n"+data, "\n*filter\n") {
			return fmt.Errorf("cannot snapshot %s", family)
		}
		f, err := os.OpenFile(filepath.Join(dir, family), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, err = io.WriteString(f, data)
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	// A partial snapshot must never be used for recovery.
	marker, err := os.OpenFile(filepath.Join(dir, "snapshots-ready"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if err = marker.Close(); err != nil {
		return err
	}
	wireProto := "udp"
	if proto == "tcp-client" {
		wireProto = "tcp"
	}
	rules := [][]string{
		{"iptables", "-F", "OUTPUT"}, {"iptables", "-P", "OUTPUT", "DROP"},
		{"iptables", "-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"},
		{"iptables", "-A", "OUTPUT", "-o", "tun+", "-j", "ACCEPT"},
		{"iptables", "-A", "OUTPUT", "-d", ip, "-p", wireProto, "--dport", strconv.Itoa(port), "-j", "ACCEPT"},
		{"iptables", "-A", "OUTPUT", "-j", "REJECT"},
		{"ip6tables", "-F", "OUTPUT"}, {"ip6tables", "-P", "OUTPUT", "DROP"},
		{"ip6tables", "-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"},
		{"ip6tables", "-A", "OUTPUT", "-j", "REJECT"},
	}
	for _, rule := range rules {
		if _, err := run("", rule[0], rule[1:]...); err != nil {
			if restoreErr := vpnTunnelFirewallRestore(dir, run); restoreErr != nil {
				return fmt.Errorf("firewall setup: %v; %w", err, restoreErr)
			}
			return err
		}
	}
	return nil
}
