//go:build linux

package main

import (
	"os/exec"
	"syscall"
)

func vpnTunnelSetDeathSignal(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}
