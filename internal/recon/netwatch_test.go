package recon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// fakeNet stands in for the network: dialPort, the connectivity probe and the web transport all consult it.
type fakeNet struct {
	mu      sync.Mutex
	down    bool
	dials   int
	onDial  func(n int) // called with the lock held, before the answer
	open    map[string]bool
	okCount map[string]int
	probes  atomic.Int32
	filter  func(ip string, port int) bool // true: the target silently drops this connection (timeout)
	banner  map[int]string                 // what an open port sends as soon as it is connected
}

func newFakeNet(t *testing.T) *fakeNet {
	f := &fakeNet{open: map[string]bool{}, okCount: map[string]int{}}
	oldD, oldP, oldT, oldC, oldBR, oldDC := dialPort, dialProbe, probeTargets, canaryPorts, backupResolvers, declaredClient
	oldCD, oldBB, oldBM, oldPC, oldPE := netConfirmDelay, netBackoffBase, netBackoffMax, netProbeCooldown, netProbeEvery
	dialPort = f.dial
	canaryPorts = func() []int { return []int{1} }
	probeTargets = []string{"192.0.2.250:443"}
	dialProbe = func(context.Context, string) (net.Conn, error) {
		f.probes.Add(1)
		f.mu.Lock()
		down := f.down
		f.mu.Unlock()
		if down {
			return nil, &net.OpError{Op: "dial", Err: timeoutErr{}}
		}
		a, _ := net.Pipe()
		return a, nil
	}
	netConfirmDelay, netBackoffBase, netBackoffMax, netProbeCooldown, netProbeEvery = 5*time.Millisecond, 20*time.Millisecond, 40*time.Millisecond, 0, time.Hour
	t.Cleanup(func() {
		dialPort, dialProbe, probeTargets, canaryPorts, backupResolvers, declaredClient = oldD, oldP, oldT, oldC, oldBR, oldDC
		netConfirmDelay, netBackoffBase, netBackoffMax, netProbeCooldown, netProbeEvery = oldCD, oldBB, oldBM, oldPC, oldPE
	})
	return f
}

func (f *fakeNet) setDown(v bool) { f.mu.Lock(); f.down = v; f.mu.Unlock() }

func (f *fakeNet) dial(_ context.Context, ip string, port int) (net.Conn, error) {
	f.mu.Lock()
	f.dials++
	if f.onDial != nil {
		f.onDial(f.dials)
	}
	down, key := f.down, ip+":"+itoa(port)
	filtered := f.filter != nil && f.filter(ip, port)
	if !down && !filtered && f.open[ip+":"+itoa(port)] {
		f.okCount[key]++
	}
	open := f.open[ip+":"+itoa(port)]
	f.mu.Unlock()
	if down || filtered {
		return nil, &net.OpError{Op: "dial", Err: timeoutErr{}}
	}
	if open {
		a, b := net.Pipe()
		if bn := f.banner[port]; bn != "" {
			go func() { _, _ = b.Write([]byte(bn)); _ = b.Close() }()
		}
		return a, nil
	}
	return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func sumHex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// dropFor puts the network down when dial number `at` happens and brings it back after d.
func (f *fakeNet) dropFor(at int, d time.Duration) {
	f.onDial = func(n int) {
		if n == at {
			f.down = true
			time.AfterFunc(d, func() { f.setDown(false) })
		}
	}
}

func portInfos(f *fakeNet) []IPInfo {
	infos := []IPInfo{{IP: "203.0.113.1"}, {IP: "203.0.113.2"}}
	for _, in := range infos {
		for _, p := range []int{80, 443, 8080} {
			f.open[in.IP+":"+itoa(p)] = true
		}
	}
	return infos
}

func gateCtx(wait time.Duration) (context.Context, *netGate) {
	g := newNetGate(wait, nil)
	return withNetGate(context.Background(), g), g
}

func TestPortsHealthyNetworkMakesNoExtraProbesAndNoRetries(t *testing.T) {
	f := newFakeNet(t)
	infos := portInfos(f)
	ctx, g := gateCtx(time.Second)
	scanOwnPorts(ctx, infos, DefaultLimits(), func(Event) {})
	if f.probes.Load() != 0 || g.lost() || f.dials != 2*len(scanPorts)+2 {
		t.Fatalf("probes=%d lost=%v dials=%d", f.probes.Load(), g.lost(), f.dials)
	}
	for _, in := range infos {
		if !reflect.DeepEqual(in.OpenPorts, []int{80, 443, 8080}) || in.PortsIncomplete {
			t.Fatalf("%+v", in)
		}
	}
}

func TestPortsTransientLossRetriesOnlyWhatFailedAndMatchesHealthyResult(t *testing.T) {
	f := newFakeNet(t)
	f.dropFor(25, 150*time.Millisecond)
	infos := portInfos(f)
	ctx, g := gateCtx(5 * time.Second)
	scanOwnPorts(ctx, infos, DefaultLimits(), func(Event) {})
	if g.lost() || len(g.limitations()) != 0 {
		t.Fatalf("la caída se recuperó: no debe haber aviso: %v", g.limitations())
	}
	for _, in := range infos {
		if !reflect.DeepEqual(in.OpenPorts, []int{80, 443, 8080}) || in.PortsIncomplete {
			t.Fatalf("resultado distinto del sano: %+v", in)
		}
	}
	for k, n := range f.okCount {
		if n != 1 {
			t.Fatalf("%s respondió bien %d veces: se repitió una operación exitosa", k, n)
		}
	}
	if f.probes.Load() == 0 || f.dials >= 4*len(scanPorts) {
		t.Fatalf("probes=%d dials=%d", f.probes.Load(), f.dials)
	}
}

func TestPortsPermanentLossIsNeverReportedAsClosed(t *testing.T) {
	f := newFakeNet(t)
	f.dropFor(25, time.Hour)
	infos := portInfos(f)
	ctx, g := gateCtx(100 * time.Millisecond)
	scanOwnPorts(ctx, infos, DefaultLimits(), func(Event) {})
	ls := g.limitations()
	if len(ls) == 0 || !strings.HasPrefix(ls[0], "La conexión se perdió durante la fase de puertos: ") || !strings.HasSuffix(ls[0], "no se interpretan como cerrados.") {
		t.Fatalf("limitations=%v", ls)
	}
	for _, in := range infos {
		if !in.PortsIncomplete {
			t.Fatalf("falta la marca: %+v", in)
		}
		if strings.Contains(in.PortsLabel(), "-") && len(in.OpenPorts) == 0 && !strings.Contains(in.PortsLabel(), "sin comprobar") {
			t.Fatalf("label %q", in.PortsLabel())
		}
	}
}

func TestFilteredTargetWithHealthyConnectivityIsNotALoss(t *testing.T) {
	f := newFakeNet(t)
	f.filter = func(ip string, port int) bool { return ip == "203.0.113.2" } // the target drops everything
	infos := portInfos(f)
	ctx, g := gateCtx(time.Second)
	scanOwnPorts(ctx, infos, DefaultLimits(), func(Event) {})
	if g.lost() || infos[0].PortsIncomplete || infos[1].PortsIncomplete || f.probes.Load() == 0 {
		t.Fatalf("lost=%v probes=%d %+v", g.lost(), f.probes.Load(), infos)
	}
	if len(infos[1].OpenPorts) != 0 || len(infos[0].OpenPorts) != 3 {
		t.Fatalf("%+v", infos)
	}
}

func TestCanaryWithoutSignalDoesNotDecideCatchAll(t *testing.T) {
	f := newFakeNet(t)
	f.setDown(true)
	infos := portInfos(f)
	ctx, g := gateCtx(80 * time.Millisecond)
	scanOwnPorts(ctx, infos, DefaultLimits(), func(Event) {})
	ls := strings.Join(g.limitations(), "\n")
	if !strings.Contains(ls, "canarios") || infos[0].CatchAll || !infos[0].PortsIncomplete {
		t.Fatalf("%v %+v", ls, infos[0])
	}
}

// webEnv serves two names; while down the transport times out.
func webEnv(f *fakeNet) (*http.Client, *Result) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		f.mu.Lock()
		down := f.down
		f.mu.Unlock()
		if down {
			return nil, &net.OpError{Op: "dial", Err: timeoutErr{}}
		}
		return htmlResp(req, 200, "ok "+req.URL.Hostname(), "x"), nil
	})}
	r := &Result{Domain: "example.com"}
	for _, n := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		r.Assets = append(r.Assets, Asset{Name: n + ".example.com", Status: "confirmado"})
	}
	return client, r
}

func webJSON(r *Result) string {
	var all [][]WebCheck
	for _, a := range r.Assets {
		all = append(all, a.Web)
	}
	b, _ := json.Marshal(all)
	return string(b)
}

func TestWebTransientLossRetriesAndMatchesHealthyResult(t *testing.T) {
	f := newFakeNet(t)
	client, healthy := webEnv(f)
	validateWeb(context.Background(), healthy, client, 4, 0, extendedEndpoints, nil)
	var reqs atomic.Int32
	c2, r := webEnv(f)
	tr := c2.Transport
	c2.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if reqs.Add(1) == 12 {
			f.setDown(true)
			time.AfterFunc(120*time.Millisecond, func() { f.setDown(false) })
		}
		return tr.RoundTrip(req)
	})
	ctx, g := gateCtx(5 * time.Second)
	validateWeb(ctx, r, c2, 4, 0, extendedEndpoints, nil)
	if g.lost() || webJSON(r) != webJSON(healthy) {
		t.Fatalf("lost=%v\n%s\n%s", g.lost(), webJSON(r), webJSON(healthy))
	}
	if int(reqs.Load()) >= 2*len(r.Assets)*len(extendedEndpoints) {
		t.Fatalf("se repitió demasiado: %d peticiones", reqs.Load())
	}
}

func TestWebPermanentLossIsNotNoWebService(t *testing.T) {
	f := newFakeNet(t)
	f.setDown(true)
	client, r := webEnv(f)
	ctx, g := gateCtx(60 * time.Millisecond)
	validateWeb(ctx, r, client, 4, 0, basicEndpoints, nil)
	ls := g.limitations()
	if len(ls) != 1 || !strings.Contains(ls[0], "fase web") {
		t.Fatalf("%v", ls)
	}
	for _, a := range r.Assets {
		for _, w := range a.Web {
			if !strings.HasPrefix(w.Error, "no comprobado:") {
				t.Fatalf("%s: %+v", a.Name, w)
			}
		}
	}
	for _, l := range r.Limitations {
		if strings.HasPrefix(l, "Web: ") {
			t.Fatalf("no debe contarse como sin respuesta: %s", l)
		}
	}
}

// scanEnv is a full Scan over fakes: DNS map, web transport and port dialer all from fakeNet.
type scanResolver struct{ mapResolver }

func (scanResolver) LookupAddr(context.Context, string) ([]string, error) {
	return nil, &net.DNSError{IsNotFound: true}
}

func scanPlan(f *fakeNet, providers ...Provider) Plan {
	client, _ := webEnv(f)
	res := scanResolver{mapResolver{"www.example.com": {net.ParseIP("203.0.113.1")}, "api.example.com": {net.ParseIP("203.0.113.2")}}}
	if len(providers) == 0 {
		providers = []Provider{StaticProvider{ProviderName: "s", Names: []string{"www.example.com", "api.example.com"}}}
	}
	lim := DefaultLimits() // no rate limit: the fakes answer at once and the production QPS only slows the test down
	lim.DNSQPS, lim.WebQPS = 0, 0
	return Plan{Domain: "example.com", Profile: "standard", Active: true, Resolver: res, HTTP: client, PortScan: true, Providers: providers, Limits: lim}
}

func normalized(t *testing.T, r Result) string {
	t.Helper()
	b, _ := json.Marshal(r)
	var v any
	_ = json.Unmarshal(b, &v)
	var strip func(any)
	strip = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				switch k {
				case "id", "started_at", "finished_at", "first_seen", "last_seen", "observed_at", "cert_not_after":
					delete(x, k)
				default:
					strip(e)
				}
			}
		case []any:
			for _, e := range x {
				strip(e)
			}
		}
	}
	strip(v)
	out, _ := json.Marshal(v)
	return string(out)
}

func TestScanDefaultsUnchangedAndOneProbeWhenNothingFails(t *testing.T) {
	f := newFakeNet(t)
	portInfos(f)
	base := Scan(context.Background(), scanPlan(f), nil)
	f.probes.Store(0)
	p := scanPlan(f)
	p.NetWatch = true
	watched := Scan(context.Background(), p, nil)
	if f.probes.Load() != 1 {
		t.Fatalf("sondeos=%d, se esperaba solo el inicial", f.probes.Load())
	}
	if normalized(t, base) != normalized(t, watched) {
		t.Fatalf("el resultado cambia:\n%s\n%s", normalized(t, base), normalized(t, watched))
	}
}

// deadDNS answers nothing: with the probes down too, the network is really gone.
type deadDNS struct{ scanResolver }

func (deadDNS) LookupIP(context.Context, string) ([]net.IP, error) {
	return nil, &net.DNSError{Err: "i/o timeout", IsTimeout: true}
}

func TestScanStartWithoutAnyNetworkEvidenceWarnsAndRunsNoPhase(t *testing.T) {
	f := newFakeNet(t)
	f.setDown(true)
	called := false
	p := scanPlan(f, funcProvider(func() { called = true }))
	p.NetWatch, p.Resolver = true, deadDNS{}
	var events []Event
	r := Scan(context.Background(), p, func(e Event) { events = append(events, e) })
	if called || r.Status != "parcial" || len(r.Limitations) == 0 || !strings.HasPrefix(r.Limitations[0], "Sin conexión a Internet al iniciar") || len(r.Assets) != 0 {
		t.Fatalf("%+v called=%v", r, called)
	}
	if len(events) != 1 || events[0].Kind != "limit" {
		t.Fatalf("aviso inmediato: %+v", events)
	}
	// offline-like profiles never need the Internet: no probe at all
	f.probes.Store(0)
	r = Scan(context.Background(), Plan{Domain: "example.com", Profile: "inventory", NetWatch: true, Providers: []Provider{StaticProvider{ProviderName: "i", Names: []string{"a.example.com"}}}}, nil)
	if f.probes.Load() != 0 || r.Status != "completo" {
		t.Fatalf("probes=%d status=%s", f.probes.Load(), r.Status)
	}
}

func TestScanBlockedProbesButReachableTargetStillRunsWithDetectorOff(t *testing.T) {
	f := newFakeNet(t)
	dialProbe = func(context.Context, string) (net.Conn, error) { // a VPN/firewall blocks the fixed destinations
		f.probes.Add(1)
		return nil, &net.OpError{Op: "dial", Err: timeoutErr{}}
	}
	portInfos(f)
	healthy := Scan(context.Background(), scanPlan(f), nil)
	f.probes.Store(0)
	p := scanPlan(f)
	p.NetWatch = true
	r := Scan(context.Background(), p, nil)
	if r.Status != "completo" || len(r.Assets) != 2 || len(r.IPInfo) != len(healthy.IPInfo) || f.probes.Load() < 1 || f.probes.Load() > 3 { // the baseline probe, plus at most one confirmation retry (Windows runners take it)
		t.Fatalf("status=%s assets=%d probes=%d", r.Status, len(r.Assets), f.probes.Load())
	}
	if !strings.Contains(strings.Join(r.Limitations, "\n"), noBaselineMsg) {
		t.Fatalf("falta la limitación informativa: %v", r.Limitations)
	}
	// the user pinned --dns: even with a dead DNS answer the scan is never aborted for lack of Internet
	p = scanPlan(f)
	p.NetWatch, p.Resolver, p.DNS = true, deadDNS{}, []string{"192.0.2.53:53"}
	r = Scan(context.Background(), p, nil)
	if strings.HasPrefix(strings.Join(r.Limitations, "\n"), "Sin conexión a Internet al iniciar") || !strings.Contains(strings.Join(r.Limitations, "\n"), noBaselineMsg) {
		t.Fatalf("%v", r.Limitations)
	}
}

func TestDropInLastOperationsOfAPhaseIsNotTakenAsClosed(t *testing.T) {
	f := newFakeNet(t)
	ctx, g := gateCtx(80 * time.Millisecond)
	var n atomic.Int32
	inc := g.forEach(ctx, 100, 1, 0, func(context.Context, int) error {
		if n.Add(1) > 97 { // the network dies for the last 3 of 100
			f.setDown(true)
			return &net.OpError{Op: "dial", Err: timeoutErr{}}
		}
		return nil
	})
	if !reflect.DeepEqual(inc, []int{97, 98, 99}) {
		t.Fatalf("incompletas=%v", inc)
	}
	// and in the real port phase: 3 IPs x 33 ports, the connection dies on dial 100 and stays dead
	f2 := newFakeNet(t)
	f2.dropFor(100, time.Hour)
	infos := []IPInfo{{IP: "203.0.113.1"}, {IP: "203.0.113.2"}, {IP: "203.0.113.3"}}
	ctx2, g2 := gateCtx(80 * time.Millisecond)
	scanOwnPorts(ctx2, infos, DefaultLimits(), func(Event) {})
	marked := 0
	for _, in := range infos {
		if in.PortsIncomplete {
			marked++
		}
	}
	if marked == 0 || len(g2.limitations()) == 0 || !strings.HasPrefix(g2.limitations()[0], "La conexión se perdió durante la fase de puertos") {
		t.Fatalf("marked=%d lims=%v", marked, g2.limitations())
	}
	var r Result
	applyNetLoss(&r, g2)
	if r.Status != "parcial" {
		t.Fatalf("status=%s", r.Status)
	}
}

type funcProvider func()

func (funcProvider) Name() string { return "marca" }
func (f funcProvider) Find(context.Context, string) ([]Finding, error) {
	f()
	return nil, nil
}

func TestScanPermanentLossInPortsIsParcialWithNoticeFirst(t *testing.T) {
	f := newFakeNet(t)
	portInfos(f)
	f.onDial = func(n int) { f.down = true } // the connection dies as soon as the port phase starts
	// 30 names, 20 of which never get a DNS answer (dead-DNS rule: half of at least 20 queries) and 10 resolve:
	// the real mix of both warnings in one scan.
	res := mixedDNS{ok: map[string]net.IP{}}
	var names []string
	for i := 0; i < 30; i++ {
		n := "n" + itoa(100+i) + ".example.com"
		names = append(names, n)
		if i < 10 {
			res.ok[n] = net.ParseIP("203.0.113." + itoa(i+1))
		}
	}
	p := scanPlan(f, StaticProvider{ProviderName: "s", Names: names})
	p.Resolver, p.NetWatch, p.NetWait = res, true, 80*time.Millisecond
	r := Scan(context.Background(), p, nil)
	if r.Status != "parcial" || len(r.Limitations) < 2 || !strings.HasPrefix(r.Limitations[0], "La conexión se perdió durante la fase de puertos: ") {
		t.Fatalf("status=%s lims=%v", r.Status, r.Limitations)
	}
	dns := 0
	for _, l := range r.Limitations[1:] {
		if strings.HasPrefix(l, dnsDownPrefix) {
			dns++
		}
		if l == r.Limitations[0] {
			t.Fatal("aviso repetido")
		}
	}
	if dns != 1 {
		t.Fatalf("se esperaba un aviso de DNS caído: %v", r.Limitations)
	}
	for _, in := range r.IPInfo {
		if !in.PortsIncomplete || len(in.OpenPorts) != 0 {
			t.Fatalf("%+v", in)
		}
	}
}

// mixedDNS resolves the names in ok and times out on every other one.
type mixedDNS struct{ ok map[string]net.IP }

func (m mixedDNS) LookupIP(_ context.Context, name string) ([]net.IP, error) {
	if ip, ok := m.ok[name]; ok {
		return []net.IP{ip}, nil
	}
	// only the scan's own names time out; their permutations (longer labels) get NXDOMAIN at once, so the
	// adaptive DNS pacer does not crawl through hundreds of timeouts
	if l, ok := strings.CutSuffix(name, ".example.com"); ok && len(l) == 4 && l[0] == 'n' {
		return nil, &net.DNSError{Err: "i/o timeout", Name: name, IsTimeout: true}
	}
	return nil, &net.DNSError{IsNotFound: true, Name: name} // wildcard control and the rest
}
func (mixedDNS) LookupAddr(context.Context, string) ([]string, error) {
	return nil, &net.DNSError{IsNotFound: true}
}

func TestCtxCancelDuringRecoveryWaitUnblocksAndIsInterrupted(t *testing.T) {
	f := newFakeNet(t)
	portInfos(f)
	f.onDial = func(n int) { f.down = true }
	p := scanPlan(f)
	p.NetWatch, p.NetWait = true, time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)
	start := time.Now()
	r := Scan(ctx, p, nil)
	if time.Since(start) > 10*time.Second || r.Status != "interrumpido" {
		t.Fatalf("tardó %v status=%s", time.Since(start), r.Status)
	}
	for _, in := range r.IPInfo {
		if len(in.OpenPorts) != 0 || !in.PortsIncomplete {
			t.Fatalf("lo no comprobado no es cerrado: %+v", in)
		}
	}
}

func TestPhaseDeadlineDuringWaitDoesNotPoisonNextPhase(t *testing.T) {
	f := newFakeNet(t)
	f.setDown(true)
	_, g := gateCtx(time.Hour)
	phase, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	fail := func(context.Context, int) error { return &net.OpError{Op: "dial", Err: timeoutErr{}} }
	inc := g.forEach(phase, 40, 4, 0, fail)
	if len(inc) == 0 {
		t.Fatal("lo no comprobado al vencer la fase debe quedar incompleto")
	}
	if g.isGaveUp() {
		t.Fatal("el plazo de la fase no es 'la conexión no volvió'")
	}
	f.setDown(false)
	inc = g.forEach(context.Background(), 40, 4, 0, func(context.Context, int) error { return nil })
	if len(inc) != 0 {
		t.Fatalf("la fase siguiente quedó marcada: %v", inc)
	}
}

func TestApplyNetLossDropsTheContradictoryUnstableNotice(t *testing.T) {
	r := Result{Status: "completo", dnsRetried: 30, dnsQueries: 40}
	markDNSUnstable(&r)
	if len(r.Limitations) != 1 {
		t.Fatalf("%v", r.Limitations)
	}
	g := newNetGate(0, nil)
	g.tally("puertos", 2, 10)
	applyNetLoss(&r, g)
	for _, l := range r.Limitations {
		if strings.HasPrefix(l, dnsUnstablePrefix) {
			t.Fatalf("contradice el estado parcial: %v", r.Limitations)
		}
	}
	if r.Status != "parcial" {
		t.Fatal(r.Status)
	}
}

func TestScanInterruptedMidWebKeepsCheckpointAndResumeEqualsFullScan(t *testing.T) {
	f := newFakeNet(t)
	portInfos(f)
	full := Scan(context.Background(), scanPlan(f), nil)

	dir := privDir(t)
	save := func(cp Checkpoint) error { return SaveCheckpoint(dir, cp) }
	ctx, cancel := context.WithCancel(context.Background())
	p := scanPlan(f)
	tr := p.HTTP.Transport
	var once sync.Once
	p.HTTP.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		once.Do(cancel) // the user hits Ctrl+C when the web phase starts
		return tr.RoundTrip(req)
	})
	p.Checkpoint = save
	cut := Scan(ctx, p, nil)
	if cut.Status != "interrumpido" {
		t.Fatalf("status=%s", cut.Status)
	}
	path, err := FindCheckpoint(dir, "example.com", "standard", "")
	if err != nil {
		t.Fatal(err)
	}
	cp, err := LoadCheckpoint(path)
	if err != nil || !reflect.DeepEqual(cp.Completed, []string{"fuentes", "dns"}) {
		t.Fatalf("cp=%+v err=%v", cp.Completed, err)
	}
	if st, _ := os.Stat(path); runtime.GOOS != "windows" && st.Mode().Perm() != 0600 { // Windows has no permission bits
		t.Fatalf("permisos %v", st.Mode())
	}
	if err := cp.Validate("example.com", "standard"); err != nil {
		t.Fatal(err)
	}

	p2 := scanPlan(f, funcProvider(func() { t.Error("las fuentes ya estaban completadas: no deben repetirse") }))
	p2.Resume = &cp
	resumedRes := Scan(context.Background(), p2, nil)
	if resumedRes.ID == cut.ID || resumedRes.ID == full.ID {
		t.Fatal("la reanudación debe tener ID propio")
	}
	if normalized(t, full) != normalized(t, resumedRes) {
		t.Fatalf("reanudar no equivale al escaneo completo:\n%s\n%s", normalized(t, full), normalized(t, resumedRes))
	}
}

func TestScanWritesOneCheckpointPerCleanPhaseAndNoneWhenDisabled(t *testing.T) {
	f := newFakeNet(t)
	portInfos(f)
	var got [][]string
	p := scanPlan(f)
	p.Checkpoint = func(cp Checkpoint) error { got = append(got, cp.Completed); return nil }
	Scan(context.Background(), p, nil)
	if len(got) != 6 || got[5][5] != "cierre" {
		t.Fatalf("%v", got)
	}
	got = nil
	p = scanPlan(f)
	Scan(context.Background(), p, nil) // --sin-checkpoint: Plan.Checkpoint nil
	if got != nil {
		t.Fatal("escribió checkpoints sin pedirlo")
	}
	// a failing writer must not stop the scan
	p = scanPlan(f)
	p.Checkpoint = func(Checkpoint) error { return errors.New("disco lleno") }
	var msgs []string
	r := Scan(context.Background(), p, func(e Event) {
		if e.Kind == "limit" {
			msgs = append(msgs, e.Msg)
		}
	})
	if r.Status != "completo" || len(msgs) != 1 || !strings.Contains(msgs[0], "disco lleno") {
		t.Fatalf("status=%s msgs=%v", r.Status, msgs)
	}
}

func sampleCheckpoint() Checkpoint {
	return Checkpoint{Domain: "example.com", Profile: "standard", Completed: []string{"fuentes"},
		Result: Result{ID: "0123456789abcdef", Domain: "example.com", Profile: "standard", Status: "completo", Assets: []Asset{{Name: "a.example.com"}}}}
}

func TestCheckpointRejectsCorruptForeignAndIncompatible(t *testing.T) {
	dir := privDir(t)
	cp := sampleCheckpoint()
	if err := SaveCheckpoint(dir, cp); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, cp.Result.ID+".json")
	good, _ := os.ReadFile(path)
	if _, err := LoadCheckpoint(path); err != nil {
		t.Fatal(err)
	}
	write := func(b []byte) { _ = os.WriteFile(path, b, 0600) }
	check := func(name, want string, b []byte) {
		write(b)
		_, err := LoadCheckpoint(path)
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "escaneo nuevo") {
			t.Errorf("%s: %v", name, err)
		}
	}
	check("bytes alterados", "dañado", []byte(strings.Replace(string(good), "a.example.com", "b.example.com", 1)))
	check("truncado", "dañado", good[:len(good)/2])
	check("vacío", "dañado", nil)
	var f checkpointFile
	_ = json.Unmarshal(good, &f)
	f.Schema = 99
	b, _ := json.Marshal(f)
	check("esquema", "esquema 99", b)
	var other Checkpoint
	_ = json.Unmarshal(f.Payload, &other)
	other.Version = "9.9.9"
	f.Schema = CheckpointSchema
	f.Payload, _ = json.Marshal(other)
	f.Checksum = sumHex(f.Payload)
	b, _ = json.Marshal(f)
	check("versión", "versión 9.9.9", b)
	write(good)
	loaded, _ := LoadCheckpoint(path)
	if err := loaded.Validate("other.org", "standard"); err == nil || !strings.Contains(err.Error(), "example.com") {
		t.Errorf("otro dominio: %v", err)
	}
	if err := loaded.Validate("example.com", "passive"); err == nil {
		t.Error("otro perfil")
	}
	if _, err := FindCheckpoint(dir, "example.com", "standard", "../etc/passwd"); err == nil {
		t.Error("ID con ruta aceptado")
	}
	if _, err := FindCheckpoint(dir, "other.org", "standard", ""); err == nil {
		t.Error("otro dominio encontrado")
	}
}

func TestCheckpointWriteIsAtomic(t *testing.T) {
	dir := privDir(t)
	cp := sampleCheckpoint()
	if err := SaveCheckpoint(dir, cp); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, cp.Result.ID+".json")
	before, _ := os.ReadFile(path)
	old := renameFile
	renameFile = func(string, string) error { return errors.New("kill entre el temporal y el rename") }
	t.Cleanup(func() { renameFile = old })
	cp.Completed = []string{"fuentes", "dns"}
	if err := SaveCheckpoint(dir, cp); err == nil {
		t.Fatal("se esperaba el error")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("el checkpoint anterior cambió")
	}
	if loaded, err := LoadCheckpoint(path); err != nil || len(loaded.Completed) != 1 {
		t.Fatalf("%v %v", loaded.Completed, err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".cp-*")); len(left) != 0 {
		t.Fatalf("temporales sobrantes: %v", left)
	}
}

func TestNetGateIsRaceFreeUnderHeavyConcurrency(t *testing.T) {
	f := newFakeNet(t)
	f.dropFor(100, 80*time.Millisecond)
	ctx, g := gateCtx(5 * time.Second)
	var done atomic.Int32
	inc := g.forEach(ctx, 2000, 64, 0, func(ctx context.Context, i int) error {
		_, err := f.dial(ctx, "203.0.113.9", i%50)
		done.Add(1)
		if err != nil && !errors.Is(err, syscall.ECONNREFUSED) {
			return err
		}
		return nil
	})
	if len(inc) != 0 || g.lost() {
		t.Fatalf("incompletas=%d", len(inc))
	}
}
