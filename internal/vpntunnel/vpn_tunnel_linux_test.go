//go:build linux

package vpntunnel

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestVpnTunnelSupervisorHelper(t *testing.T) {
	if os.Getenv("VPN_TUNNEL_TEST_HELPER") != "1" {
		return
	}
	dir := os.Getenv("VPN_TUNNEL_TEST_DIR")
	err := vpnTunnelSupervise("unused", filepath.Join(dir, "log"), filepath.Join(dir, "ready"), 5*time.Second)
	if err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

func TestVpnTunnelSupervisorLifecycle(t *testing.T) {
	dir := t.TempDir()
	for name, source := range map[string]string{
		"openvpn": "#!/bin/sh\ntrap 'echo stopped > \"$VPN_TUNNEL_TEST_DIR/stopped\"; exit 0' TERM\nwhile :; do sleep 1; done\n",
		"ip":      "#!/bin/sh\necho '1.1.1.1 dev tun0'\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(source), 0700); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestVpnTunnelSupervisorHelper$")
	cmd.Env = append(os.Environ(), "VPN_TUNNEL_TEST_HELPER=1", "VPN_TUNNEL_TEST_DIR="+dir, "PATH="+dir+":"+os.Getenv("PATH"))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill() }()
	ready := filepath.Join(dir, "ready")
	deadline := time.Now().Add(8 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("supervisor did not become ready")
		}
		time.Sleep(30 * time.Millisecond)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(12 * time.Second):
		t.Fatal("supervisor did not stop")
	}
	if _, err := os.Stat(ready); !os.IsNotExist(err) {
		t.Fatal("readiness marker survived shutdown")
	}
	if _, err := os.Stat(filepath.Join(dir, "stopped")); err != nil {
		t.Fatal("OpenVPN did not receive termination")
	}
}
