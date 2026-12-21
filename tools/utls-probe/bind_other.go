//go:build !linux

package main

import (
	"errors"
	"syscall"
)

func bindInterface(iface string) func(string, string, syscall.RawConn) error {
	return func(string, string, syscall.RawConn) error { return errors.New("interface binding requires Linux") }
}
