package recon

import (
	"context"
	"net"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeDNS answers A queries with 192.0.2.7 and everything else with an empty success.
func fakeDNS(t *testing.T) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil || len(q.Questions) == 0 {
				continue
			}
			resp := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true}, Questions: q.Questions}
			if q.Questions[0].Type == dnsmessage.TypeA {
				resp.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 7}}}}
			}
			out, _ := resp.Pack()
			_, _ = pc.WriteTo(out, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestLookupServersFallsBackPastADeadServer(t *testing.T) {
	good := fakeDNS(t)
	ips, err := lookupServers(context.Background(), []string{"127.0.0.1:1", good}, "x.example.com")
	if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.7" {
		t.Fatalf("ips=%v err=%v", ips, err)
	}
}

func TestBackupServersIncludeSystemAndPublicWithoutDuplicates(t *testing.T) {
	s := backupServers("a.example.com")
	seen := map[string]bool{}
	for _, x := range s {
		if seen[x] {
			t.Fatalf("duplicate %s in %v", x, s)
		}
		seen[x] = true
	}
	if !seen["1.1.1.1:53"] || !seen["9.9.9.9:53"] {
		t.Fatalf("%v", s)
	}
}
