//go:build linux

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestVPNNetnsSignalWaitsForChild(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("#!/bin/bash\n"+body+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("id", "echo 0")
	write("ip", `if [[ "$1 $2 $3" == "-4 route get" ]]; then echo '1.1.1.1 dev eth0'; elif [[ "$1 $2" == "netns exec" ]]; then shift 3; exec "$@"; fi`)
	write("sysctl", `if [[ "$1" == "-n" ]]; then echo 1; fi`)
	for _, name := range []string{"iptables", "iptables-save", "iptables-restore"} {
		write(name, "exit 0")
	}
	worker := write("worker", `trap 'sleep 2; echo done > "$SIGNAL_TEST_DIR/stopped"; exit 0' TERM; echo ready > "$SIGNAL_TEST_DIR/ready"; while :; do sleep 0.1; done`)
	var output bytes.Buffer
	cmd := exec.Command("bash", "../weekly_vpn_netns_exec.sh", "--", worker)
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "SIGNAL_TEST_DIR="+dir, "GEOIP_VPN_NETNS_CONFIG_ROOT="+dir, "GITHUB_RUN_ID=123", "GITHUB_RUN_ATTEMPT=1")
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "ready")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("worker did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	if _, err := os.Stat(filepath.Join(dir, "stopped")); err != nil {
		t.Fatalf("cleanup interrupted child shutdown: %v; %s", err, strings.TrimSpace(output.String()))
	}
}
