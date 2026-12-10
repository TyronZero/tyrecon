package recon

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestParseDNSServers(t *testing.T) {
	got, err := ParseDNSServers([]string{"1.1.1.1", " 8.8.8.8:5353", "2606:4700::1111", "[::1]:53"})
	want := []string{"1.1.1.1:53", "8.8.8.8:5353", "[2606:4700::1111]:53", "[::1]:53"}
	if err != nil || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"", "dns.google", "1.1.1", "1.1.1.1:0", "1.1.1.1:abc", "999.1.1.1", "http://1.1.1.1"} {
		if _, err := ParseDNSServers([]string{"1.1.1.1", bad}); err == nil || !strings.Contains(err.Error(), "inválido") {
			t.Errorf("%q aceptado: %v", bad, err)
		}
	}
}

func TestDNSOverrideReplacesSystemResolvers(t *testing.T) {
	fake := fakeDNS(t)
	SetDNSServers([]string{fake})
	t.Cleanup(func() { SetDNSServers(nil) })
	if s := systemServers(); len(s) != 1 || s[0] != fake {
		t.Fatalf("systemServers=%v", s)
	}
	if s := backupServers("a.example.com"); len(s) != 1 || s[0] != fake {
		t.Fatalf("backupServers=%v, sin públicos con --dns", s)
	}
	ips, err := SystemResolver{}.LookupIP(context.Background(), "x.example.com")
	if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.7" {
		t.Fatalf("%v %v", ips, err)
	}
	if (SystemResolver{}).rescueServers() != nil {
		t.Fatal("con --dns no hay rescate público")
	}
	// the net.Resolver used for TXT/NS/PTR also goes to the fake server
	if _, err := stdResolver().LookupTXT(context.Background(), "x.example.com"); err != nil {
		if dnsErr, ok := err.(*net.DNSError); !ok || !dnsErr.IsNotFound {
			t.Logf("TXT vía fake: %v", err) // an empty answer is "no such host" for Go; any reply proves the route
		}
	}
	SetDNSServers(nil)
	if (SystemResolver{}).rescueServers() == nil {
		t.Fatal("sin --dns el rescate público debe existir")
	}
}

func TestScanPlanDNSIsScopedToTheScan(t *testing.T) {
	SetDNSServers(nil)
	Scan(context.Background(), Plan{Domain: "example.com", Profile: "passive", DNS: []string{"127.0.0.1:1"}}, nil)
	if dnsServersOverride() != nil {
		t.Fatal("Scan debe restaurar los resolvedores")
	}
}

func TestPacerHealthyNetworkChangesNothing(t *testing.T) {
	run := func(pc *pacer) ([]int, time.Duration) {
		out := make([]int, 300)
		var n atomic.Int32
		start := time.Now()
		forEachPaced(context.Background(), 300, 8, 0, pc, func(ctx context.Context, i int) {
			out[i] = int(n.Add(1))
			pc.observe(ctx, nil)
		})
		return out, time.Since(start)
	}
	pc := newPacer()
	got, _ := run(pc)
	if pc.rate != 1 || pc.inflight != 0 {
		t.Fatalf("rate=%v inflight=%d", pc.rate, pc.inflight)
	}
	for i, v := range got {
		if v == 0 {
			t.Fatalf("índice %d sin ejecutar", i)
		}
	}
	// results stay indexed by i regardless of the pacer
	res := make([]int, 100)
	forEachPaced(context.Background(), 100, 8, 0, newPacer(), func(_ context.Context, i int) { res[i] = i * 2 })
	for i, v := range res {
		if v != i*2 {
			t.Fatal("orden alterado")
		}
	}
}

func TestPacerSlowsOnTimeoutsAndRecovers(t *testing.T) {
	ctx := context.Background()
	pc := newPacer()
	to := &net.DNSError{Err: "i/o timeout", IsTimeout: true}
	for i := 0; i < 2*pacerWindow; i++ {
		pc.observe(ctx, to)
	}
	if pc.rate >= 1 || pc.rate < pacerMinRate {
		t.Fatalf("rate=%v", pc.rate)
	}
	low := pc.rate
	for i := 0; i < 20*pacerWindow; i++ {
		pc.observe(ctx, to)
	}
	if pc.rate != pacerMinRate {
		t.Fatalf("debe frenar en el mínimo, rate=%v", pc.rate)
	}
	for i := 0; i < 200; i++ {
		pc.observe(ctx, nil)
	}
	if pc.rate != 1 || low >= 1 {
		t.Fatalf("debe recuperar, rate=%v", pc.rate)
	}
	// NXDOMAIN is not a timeout
	pc2 := newPacer()
	for i := 0; i < 200; i++ {
		pc2.observe(ctx, &net.DNSError{Err: "no such host", IsNotFound: true})
	}
	if pc2.rate != 1 {
		t.Fatal("NXDOMAIN no es timeout")
	}
}

func TestPacerNeverBlocksCancellation(t *testing.T) {
	pc := newPacer()
	pc.rate = pacerMinRate
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		forEachPaced(ctx, 1000, 4, 150, pc, func(ctx context.Context, i int) { <-ctx.Done() })
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("la cancelación quedó bloqueada")
	}
}

// okOnlyDNS answers 192.0.2.9 for names that start with "ok" and NXDOMAIN for the rest.
func okOnlyDNS(t *testing.T) string {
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
			qn := q.Questions[0]
			resp := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true}, Questions: q.Questions}
			switch {
			case !strings.HasPrefix(qn.Name.String(), "ok"):
				resp.RCode = dnsmessage.RCodeNameError
			case qn.Type == dnsmessage.TypeA:
				resp.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: qn.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 9}}}}
			}
			out, _ := resp.Pack()
			_, _ = pc.WriteTo(out, addr)
		}
	}()
	return pc.LocalAddr().String()
}

// deadSystem times out every lookup, like a resolver behind a broken VPN.
type deadSystem struct{ rescue []string }

func (deadSystem) LookupIP(context.Context, string) ([]net.IP, error) {
	return nil, &net.DNSError{Err: "i/o timeout", IsTimeout: true}
}
func (d deadSystem) rescueServers() []string { return d.rescue }

func rescueResult(n int) *Result {
	r := &Result{Domain: "example.com", Status: "completo"}
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("ok%d.example.com", i)
		if i%2 == 1 {
			name = fmt.Sprintf("nx%d.example.com", i)
		}
		r.Assets = append(r.Assets, Asset{Name: name, Status: "candidato"})
	}
	return r
}

func TestPublicRescueFillsOnlyNoComprobadoWithPositiveAnswers(t *testing.T) {
	r := rescueResult(22)
	validateDNS(context.Background(), r, deadSystem{[]string{okOnlyDNS(t)}}, 4, 1000, nil)
	ok, nx := 0, 0
	for _, a := range r.Assets {
		switch {
		case strings.HasPrefix(a.Name, "ok") && a.Status == "confirmado" && len(a.IPs) == 1:
			ok++
		case strings.HasPrefix(a.Name, "nx") && a.Status == "no_comprobado":
			nx++ // a public NXDOMAIN does not say the name is gone (split-horizon)
		}
	}
	if ok != 11 || nx != 11 {
		t.Fatalf("ok=%d nx=%d", ok, nx)
	}
	found := false
	for _, l := range r.Limitations {
		if strings.HasPrefix(l, "El resolvedor del sistema falló; 22 nombres se reintentaron con resolvedores públicos") {
			found = true
		}
	}
	if !found {
		t.Fatalf("falta la limitación informativa: %v", r.Limitations)
	}
}

func TestPublicRescueNeverOverwritesValidSystemAnswer(t *testing.T) {
	// the system answers for the first names and fails for the rest; the public server would say NXDOMAIN
	sys := &flakySystem{ok: map[string]bool{}, rescue: []string{rcodeDNS(t, dnsmessage.RCodeNameError)}}
	r := rescueResult(22)
	for i := 0; i < 4; i++ {
		sys.ok[r.Assets[i].Name] = true
	}
	validateDNS(context.Background(), r, sys, 4, 1000, nil)
	for i := 0; i < 4; i++ {
		if r.Assets[i].Status == "no_comprobado" || r.Assets[i].IPs[0] != "198.51.100.1" {
			t.Fatalf("pisado: %+v", r.Assets[i])
		}
	}
}

type flakySystem struct {
	ok     map[string]bool
	rescue []string
}

func (f *flakySystem) LookupIP(_ context.Context, n string) ([]net.IP, error) {
	if f.ok[n] {
		return []net.IP{net.ParseIP("198.51.100.1")}, nil
	}
	if strings.HasPrefix(n, "ok") || strings.HasPrefix(n, "nx") {
		return nil, &net.DNSError{Err: "i/o timeout", IsTimeout: true}
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true} // wildcard control names
}
func (f *flakySystem) rescueServers() []string { return f.rescue }

func TestNoRescueWhenSystemIsHealthy(t *testing.T) {
	r := rescueResult(22)
	sys := &flakySystem{ok: map[string]bool{}, rescue: []string{"127.0.0.1:1"}}
	for _, a := range r.Assets {
		sys.ok[a.Name] = true
	}
	validateDNS(context.Background(), r, sys, 4, 1000, nil)
	for _, l := range r.Limitations {
		if strings.Contains(l, "resolvedores públicos") {
			t.Fatalf("rescate sin necesidad: %v", l)
		}
	}
}

// ipDNS answers every A query with the given address.
func ipDNS(t *testing.T, ip [4]byte) string {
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
				resp.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: ip}}}
			}
			out, _ := resp.Pack()
			_, _ = pc.WriteTo(out, addr)
		}
	}()
	return pc.LocalAddr().String()
}

// The web client resolves names with --dns; the public-only filter still applies to what comes back.
func TestWebDialerResolvesWithDNSOverrideAndStillBlocksPrivate(t *testing.T) {
	SetDNSServers([]string{ipDNS(t, [4]byte{127, 0, 0, 1})})
	t.Cleanup(func() { SetDNSServers(nil) })
	_, err := publicOnlyDialer().DialContext(context.Background(), "tcp", "web.example.com:80")
	if err == nil || !strings.Contains(err.Error(), "IP no pública bloqueada: 127.0.0.1") {
		t.Fatalf("el dialer no usó el resolvedor --dns: %v", err)
	}
	ips, err := publicOnlyDialer().Resolver.LookupHost(context.Background(), "web.example.com")
	if err != nil || len(ips) == 0 || ips[0] != "127.0.0.1" {
		t.Fatalf("%v %v", ips, err)
	}
	SetDNSServers(nil)
	if publicOnlyDialer().Resolver != net.DefaultResolver {
		t.Fatal("sin --dns el dialer debe usar el resolvedor por defecto")
	}
}

// The system control is clean but the public resolvers answer a wildcard: nothing may be confirmed.
func TestPublicRescueUsesItsOwnWildcardControl(t *testing.T) {
	r := rescueResult(22)
	sys := &flakySystem{ok: map[string]bool{}, rescue: []string{fakeDNS(t)}} // fakeDNS: 192.0.2.7 for any name
	validateDNS(context.Background(), r, sys, 4, 1000, nil)
	for _, a := range r.Assets {
		if a.Status == "confirmado" {
			t.Fatalf("%s confirmado con un wildcard público", a.Name)
		}
	}
	if r.Assets[0].Status != "wildcard" {
		t.Fatalf("estado %q, quería wildcard", r.Assets[0].Status)
	}
}

func TestParseDNSServersRejectsGarbage(t *testing.T) {
	for _, bad := range []string{"", " ", "dns.google:53", "1.1.1.1:99999", "1.1.1.1:-1", "1.1.1.1:", ":53", "2606:4700::1111:99999", "[2606:4700::1111", "1.1.1.1;8.8.8.8", "1.1.1.1 8.8.8.8", "[::1]:0"} {
		if _, err := ParseDNSServers([]string{bad}); err == nil {
			t.Errorf("%q aceptado", bad)
		}
	}
	// a doubled comma (flag "1.1.1.1,,8.8.8.8") yields an empty entry
	if _, err := ParseDNSServers([]string{"1.1.1.1", "", "8.8.8.8"}); err == nil {
		t.Error("entrada vacía aceptada")
	}
	if got, err := ParseDNSServers(nil); err != nil || got != nil {
		t.Errorf("sin valores: %v %v", got, err)
	}
	if got, err := ParseDNSServers([]string{"2606:4700::1111"}); err != nil || got[0] != "[2606:4700::1111]:53" {
		t.Errorf("IPv6 sin corchetes: %v %v", got, err)
	}
}

// A cancelled or interrupted scan must leave no --dns state behind.
func TestScanRestoresDNSOverrideWhenCancelled(t *testing.T) {
	SetDNSServers([]string{"127.0.0.1:2"})
	t.Cleanup(func() { SetDNSServers(nil) })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	Scan(ctx, Plan{Domain: "example.com", Profile: "passive", DNS: []string{"127.0.0.1:1"}}, nil)
	if s := dnsServersOverride(); len(s) != 1 || s[0] != "127.0.0.1:2" {
		t.Fatalf("estado previo no restaurado: %v", s)
	}
}

// Cancelling while the pacer is backing off at its minimum rate returns promptly.
func TestPacerCancelDuringBackoffReturnsFast(t *testing.T) {
	pc := newPacer()
	pc.rate = pacerMinRate
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		forEachPaced(ctx, 100, 2, 1, pc, func(context.Context, int) {}) // 1 qps: long waits
		close(done)
	}()
	time.Sleep(30 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancelación bloqueada en el backoff")
	}
}
