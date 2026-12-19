//go:build !linux

package main

import "os/exec"

func vpnTunnelSetDeathSignal(cmd *exec.Cmd) {}
