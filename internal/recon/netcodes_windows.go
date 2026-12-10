//go:build windows

package recon

import (
	"errors"
	"syscall"

	"golang.org/x/sys/windows"
)

// On Windows the syscall.E* constants are invented values (APPLICATION_ERROR+n) and Errno.Is does not map the
// Winsock codes to them, so a real WSAECONNREFUSED (10061) never matches syscall.ECONNREFUSED: test both.
func isConnRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, windows.WSAECONNREFUSED)
}

// isNetUnreachable also takes WSAETIMEDOUT (10060): Errno.Timeout() on Windows only knows the invented ETIMEDOUT,
// so a raw Winsock timeout would otherwise not read as a loss.
func isNetUnreachable(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETDOWN) ||
		errors.Is(err, windows.WSAENETUNREACH) || errors.Is(err, windows.WSAEHOSTUNREACH) || errors.Is(err, windows.WSAENETDOWN) ||
		errors.Is(err, windows.WSAETIMEDOUT)
}
