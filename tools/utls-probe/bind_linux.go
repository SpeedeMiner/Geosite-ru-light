package main

import (
	"golang.org/x/sys/unix"
	"syscall"
)

func bindInterface(iface string) func(string, string, syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var bind error
		if err := c.Control(func(fd uintptr) { bind = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface) }); err != nil {
			return err
		}
		return bind
	}
}
