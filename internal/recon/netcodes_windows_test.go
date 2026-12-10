//go:build windows

package recon

import (
	"net"
	"syscall"
	"testing"
)

// Winsock codes as Windows really returns them (10061, 10051, 10065, 10050, 10060); the syscall.E* names are
// invented values on Windows and never equal them.
func TestNetCodeHelpersWindowsWinsockCodes(t *testing.T) {
	refused := &net.OpError{Op: "dial", Err: syscall.Errno(10061)}
	if !isConnRefused(refused) || isNetLoss(refused) {
		t.Fatal("WSAECONNREFUSED debe ser un rechazo, no una pérdida")
	}
	for _, c := range []syscall.Errno{10051, 10065, 10050, 10060} {
		e := &net.OpError{Op: "dial", Err: c}
		if !isNetUnreachable(e) || !isNetLoss(e) {
			t.Fatalf("WSA %d debe ser pérdida", c)
		}
	}
}
