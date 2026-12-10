//go:build !windows

package recon

import (
	"net"
	"syscall"
	"testing"
)

func TestNetCodeHelpersUnix(t *testing.T) {
	refused := &net.OpError{Op: "dial", Err: &net.OpError{Err: syscall.ECONNREFUSED}}
	if !isConnRefused(refused) || isNetLoss(refused) || isConnRefused(syscall.EHOSTUNREACH) {
		t.Fatal("rechazo mal clasificado")
	}
	for _, e := range []error{syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.ENETDOWN} {
		if !isNetUnreachable(&net.OpError{Err: e}) || !isNetLoss(&net.OpError{Err: e}) {
			t.Fatalf("%v debe ser pérdida", e)
		}
	}
}
