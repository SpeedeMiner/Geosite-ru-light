package common

import (
	"context"
	"errors"
	"net"
)

func IsConfirmedDNSNotFound(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout || dnsErr.IsTemporary {
			return false
		}
		return dnsErr.IsNotFound
	}
	return false
}
