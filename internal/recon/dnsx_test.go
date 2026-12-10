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

// rcodeDNS answers every query with the given response code and no records.
func rcodeDNS(t *testing.T, rc dnsmessage.RCode) string {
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
			if q.Unpack(buf[:n]) != nil {
				continue
			}
			resp := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RCode: rc}, Questions: q.Questions}
			out, _ := resp.Pack()
			_, _ = pc.WriteTo(out, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestApexRcodePolicy(t *testing.T) {
	ctx := context.Background()
	nx := func() string { return rcodeDNS(t, dnsmessage.RCodeNameError) }
	ok := func() string { return rcodeDNS(t, dnsmessage.RCodeSuccess) } // NOERROR/NODATA
	bad := func() string { return rcodeDNS(t, dnsmessage.RCodeServerFailure) }
	dead := "127.0.0.1:1"
	for name, tc := range map[string]struct {
		sys, pub []string
		want     bool
	}{
		"todos NXDOMAIN":                          {[]string{nx()}, []string{nx(), nx()}, true},
		"sistema NXDOMAIN, publicos mudos":        {[]string{nx()}, []string{dead, bad()}, true},
		"sistema NOERROR, publico NXDOMAIN":       {[]string{ok()}, []string{nx(), nx()}, false}, // split-horizon
		"sistema NXDOMAIN, un publico NOERROR":    {[]string{nx()}, []string{nx(), ok()}, false},
		"sistema mudo, publicos NXDOMAIN":         {[]string{dead}, []string{nx(), nx()}, true},
		"sistema SERVFAIL, publicos NXDOMAIN":     {[]string{bad()}, []string{nx(), nx()}, true},
		"sistema mudo, solo un publico NXDOMAIN":  {[]string{dead}, []string{nx(), dead}, false},
		"sistema mudo, publicos en conflicto":     {[]string{dead}, []string{nx(), ok()}, false},
		"todo mudo":                               {[]string{dead}, []string{dead, bad()}, false},
		"sistema NOERROR sin mas":                 {[]string{ok()}, nil, false},
		"primer sistema muerto, segundo NXDOMAIN": {[]string{dead, nx()}, []string{nx()}, true},
	} {
		if got, _ := apexRcode(ctx, tc.sys, tc.pub, "x.example.com"); got != tc.want {
			t.Errorf("%s: %v, quería %v", name, got, tc.want)
		}
	}
}
