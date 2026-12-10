package recon

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const backupDNS = "192.0.2.53:53"

// blockFixedProbes makes the fixed public destinations unreachable; the rest answers unless the fake net is down.
func blockFixedProbes(f *fakeNet, alive func(addr string) bool) {
	dialProbe = func(_ context.Context, addr string) (net.Conn, error) {
		f.probes.Add(1)
		f.mu.Lock()
		down := f.down
		f.mu.Unlock()
		if down || !alive(addr) {
			return nil, &net.OpError{Op: "dial", Err: timeoutErr{}}
		}
		a, _ := net.Pipe()
		return a, nil
	}
	backupResolvers = func() []string { return []string{backupDNS} }
}

func apexPlan(f *fakeNet) Plan {
	p := scanPlan(f)
	p.Resolver = scanResolver{mapResolver{"example.com": {net.ParseIP("203.0.113.1")}, "www.example.com": {net.ParseIP("203.0.113.1")}, "api.example.com": {net.ParseIP("203.0.113.2")}}}
	p.NetWatch, p.NetWait = true, 5*time.Second
	return p
}

func TestBackupBaselineRecoversLossWhenFixedDestinationsAreBlocked(t *testing.T) {
	f := newFakeNet(t)
	portInfos(f)
	blockFixedProbes(f, func(a string) bool { return a == backupDNS })
	healthy := Scan(context.Background(), apexPlan(f), nil)
	f.dropFor(25, 150*time.Millisecond)
	r := Scan(context.Background(), apexPlan(f), nil)
	lims := strings.Join(r.Limitations, "\n")
	if !strings.Contains(lims, backupBaselineMsg) || strings.Contains(lims, noBaselineMsg) || r.Status != "completo" {
		t.Fatalf("status=%s %v", r.Status, r.Limitations)
	}
	for i, in := range r.IPInfo {
		if in.PortsIncomplete || len(in.OpenPorts) != len(healthy.IPInfo[i].OpenPorts) || len(in.OpenPorts) == 0 {
			t.Fatalf("la caída no se recuperó con la base alternativa: %+v", in)
		}
	}
}

func TestBackupBaselineFilteredTargetIsNotALoss(t *testing.T) {
	f := newFakeNet(t)
	portInfos(f)
	blockFixedProbes(f, func(a string) bool { return a == backupDNS })
	f.filter = func(ip string, _ int) bool { return ip == "203.0.113.2" }
	r := Scan(context.Background(), apexPlan(f), nil)
	for _, in := range r.IPInfo {
		if in.PortsIncomplete {
			t.Fatalf("filtrado del objetivo tomado como pérdida: %+v", in)
		}
	}
	if f.probes.Load() < 3 {
		t.Fatalf("debía sondear la base alternativa: %d", f.probes.Load())
	}
}

func TestBackupBaselineOnlyTargetAliveKeepsDetectorOff(t *testing.T) {
	f := newFakeNet(t)
	portInfos(f)
	blockFixedProbes(f, func(a string) bool { return strings.HasPrefix(a, "203.0.113.1:") }) // resolvers dead, target alive
	r := Scan(context.Background(), apexPlan(f), nil)
	if !strings.Contains(strings.Join(r.Limitations, "\n"), noBackupBaselineMsg) || r.Status != "completo" {
		t.Fatalf("status=%s %v", r.Status, r.Limitations)
	}
}

func TestBackupBaselineHealthyFixedProbeAddsNoDials(t *testing.T) {
	f := newFakeNet(t)
	portInfos(f)
	backupResolvers = func() []string { t.Error("la base alternativa no debe consultarse en red sana"); return nil }
	p := apexPlan(f)
	Scan(context.Background(), p, nil)
	if f.probes.Load() != 1 {
		t.Fatalf("sondeos=%d", f.probes.Load())
	}
}

func bannerInfos(f *fakeNet) []IPInfo {
	f.open["203.0.113.1:21"] = true
	f.banner = map[int]string{21: "220 ProFTPD ftp ready\r\n"}
	return []IPInfo{{IP: "203.0.113.1"}}
}

func TestBannerProbeLossIsUncheckedNotAHighAlert(t *testing.T) {
	f := newFakeNet(t)
	infos := bannerInfos(f)
	f.dropFor(len(scanPorts)+2, time.Hour) // after the port phase, while banners are verified
	ctx, g := gateCtx(80 * time.Millisecond)
	scanOwnPorts(ctx, infos, DefaultLimits(), func(Event) {})
	if len(infos[0].BannerUnchecked) != 1 || infos[0].PortsIncomplete || infos[0].Verified[21] != "" {
		t.Fatalf("%+v", infos[0])
	}
	if ls := g.limitations(); len(ls) == 0 || !strings.Contains(ls[0], "verificación de banners") {
		t.Fatalf("%v", g.limitations())
	}
	r := Result{Domain: "example.com", IPInfo: infos}
	analyze(&r, time.Now())
	for _, is := range r.Issues {
		if is.Severity == "alta" {
			t.Fatalf("alerta alta engañosa: %+v", is)
		}
	}
	if len(r.Issues) == 0 || !strings.Contains(r.Issues[0].Title, "sin comprobar") {
		t.Fatalf("%+v", r.Issues)
	}
}

func TestBannerProbeTransientLossIsRetriedAndConfirms(t *testing.T) {
	f := newFakeNet(t)
	infos := bannerInfos(f)
	f.dropFor(len(scanPorts)+2, 150*time.Millisecond)
	ctx, g := gateCtx(5 * time.Second)
	scanOwnPorts(ctx, infos, DefaultLimits(), func(Event) {})
	if infos[0].Verified[21] == "" || len(infos[0].BannerUnchecked) != 0 || g.lost() {
		t.Fatalf("%+v %v", infos[0], g.limitations())
	}
}

func declaredInfos() []IPInfo {
	return []IPInfo{{IP: "203.0.113.1", Declared: true, OpenPorts: []int{80}}}
}

func fakeDeclaredClient(f *fakeNet) {
	declaredClient = func() *http.Client {
		return &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			f.mu.Lock()
			down := f.down
			f.mu.Unlock()
			if down {
				return nil, &net.OpError{Op: "dial", Err: timeoutErr{}}
			}
			return htmlResp(req, 200, "ok", "x"), nil
		})}
	}
}

func TestFingerprintDeclaredPermanentLossIsUnchecked(t *testing.T) {
	f := newFakeNet(t)
	fakeDeclaredClient(f)
	f.setDown(true)
	infos := declaredInfos()
	ctx, g := gateCtx(60 * time.Millisecond)
	fingerprintDeclared(ctx, infos, "example.com", DefaultLimits())
	if len(infos[0].Web) != 1 || !strings.HasPrefix(infos[0].Web[0].Error, "no comprobado:") {
		t.Fatalf("%+v", infos[0].Web)
	}
	if ls := g.limitations(); len(ls) != 1 || !strings.Contains(ls[0], "huella web") {
		t.Fatalf("%v", ls)
	}
}

func TestFingerprintDeclaredTransientLossIsRetried(t *testing.T) {
	f := newFakeNet(t)
	fakeDeclaredClient(f)
	f.setDown(true)
	time.AfterFunc(100*time.Millisecond, func() { f.setDown(false) })
	infos := declaredInfos()
	ctx, g := gateCtx(5 * time.Second)
	fingerprintDeclared(ctx, infos, "example.com", DefaultLimits())
	if len(infos[0].Web) != 1 || infos[0].Web[0].StatusCode != 200 || g.lost() {
		t.Fatalf("%+v %v", infos[0].Web, g.limitations())
	}
}

type scripted struct {
	name  string
	names []string
	err   error
	calls *atomic.Int32
}

func (s scripted) Name() string { return s.name }
func (s scripted) Find(context.Context, string) ([]Finding, error) {
	s.calls.Add(1)
	var out []Finding
	for _, n := range s.names {
		out = append(out, Finding{n, "ref"})
	}
	return out, s.err
}

func TestResumeRetriesOnlyFailedSources(t *testing.T) {
	var okCalls, badCalls atomic.Int32
	ok := scripted{"buena", []string{"a.example.com"}, nil, &okCalls}
	var saved Checkpoint
	first := Plan{Domain: "example.com", Profile: "passive", Providers: []Provider{ok, scripted{"mala", nil, errors.New("HTTP 503"), &badCalls}},
		Checkpoint: func(cp Checkpoint) error { saved = cp; return nil }}
	r1 := Scan(context.Background(), first, nil)
	if r1.Status != "completo con avisos" || len(saved.Completed) == 0 {
		t.Fatalf("%s %v", r1.Status, saved.Completed)
	}
	okCalls.Store(0)
	// still failing: the error is kept
	cp := saved
	r2 := Scan(context.Background(), Plan{Domain: "example.com", Profile: "passive", Resume: &cp, Providers: []Provider{ok, scripted{"mala", nil, errors.New("HTTP 503"), &badCalls}}}, nil)
	if r2.Coverage[1].Status != "fallida" || !strings.Contains(r2.Coverage[1].Error, "503") || !strings.Contains(strings.Join(r2.Limitations, "\n"), "Fuente mala") {
		t.Fatalf("%+v %v", r2.Coverage, r2.Limitations)
	}
	// now it answers
	cp = saved
	r3 := Scan(context.Background(), Plan{Domain: "example.com", Profile: "passive", Resume: &cp, Providers: []Provider{ok, scripted{"mala", []string{"b.example.com", "a.example.com"}, nil, &badCalls}}}, nil)
	if okCalls.Load() != 0 || badCalls.Load() != 3 {
		t.Fatalf("la completada no debe repetirse: ok=%d mala=%d", okCalls.Load(), badCalls.Load())
	}
	if len(r3.Assets) != 2 || r3.Assets[0].Name != "a.example.com" || len(r3.Assets[0].Sources) != 2 || r3.Assets[1].Name != "b.example.com" {
		t.Fatalf("%+v", r3.Assets)
	}
	if r3.Coverage[1].Status != "completada" || r3.Coverage[1].Error != "" || r3.Status != "completo" || strings.Contains(strings.Join(r3.Limitations, "\n"), "Fuente mala") {
		t.Fatalf("%+v %s %v", r3.Coverage, r3.Status, r3.Limitations)
	}
}

// TestMain lifts the production pacing of the DNS retry and rescue rounds: the fakes answer at once.
func TestMain(m *testing.M) {
	dnsRetryQPS, dnsRetryMinQPS, dnsRescueQPS = 1000, 1000, 1000
	os.Exit(m.Run())
}

// resumeEnv runs a full scan whose second source fails, and returns its last checkpoint and a plan builder
// for the resume: the failing source now answers with a host the checkpoint never saw.
func resumeEnv(t *testing.T, f *fakeNet) (Checkpoint, func(res Resolver, calls *atomic.Int32) Plan) {
	t.Helper()
	f.open["203.0.113.3:80"], f.open["203.0.113.3:443"] = true, true
	known := mapResolver{"www.example.com": {net.ParseIP("203.0.113.1")}, "api.example.com": {net.ParseIP("203.0.113.2")}}
	plan := func(res Resolver, calls *atomic.Int32, late bool) Plan {
		p := scanPlan(f)
		var extra []string
		if late {
			extra = []string{"new.example.com"}
		}
		var err error
		if !late {
			err = errors.New("HTTP 503")
		}
		p.Providers = []Provider{scripted{"s", []string{"www.example.com", "api.example.com"}, nil, &atomic.Int32{}}, scripted{"mala", extra, err, calls}}
		if res != nil {
			p.Resolver = res
		} else {
			p.Resolver = scanResolver{known}
		}
		return p
	}
	var cp Checkpoint
	first := plan(nil, &atomic.Int32{}, false)
	first.Checkpoint = func(c Checkpoint) error { cp = c; return nil }
	Scan(context.Background(), first, nil)
	if len(cp.Completed) != 6 {
		t.Fatalf("checkpoint incompleto: %v", cp.Completed)
	}
	return cp, func(res Resolver, calls *atomic.Int32) Plan { return plan(res, calls, true) }
}

func newHostResolver(onNew func()) Resolver {
	return hookDNS{scanResolver{mapResolver{"www.example.com": {net.ParseIP("203.0.113.1")}, "api.example.com": {net.ParseIP("203.0.113.2")}, "new.example.com": {net.ParseIP("203.0.113.3")}}}, onNew}
}

type hookDNS struct {
	scanResolver
	onNew func()
}

func (h hookDNS) LookupIP(ctx context.Context, name string) ([]net.IP, error) {
	if name == "new.example.com" && h.onNew != nil {
		h.onNew()
	}
	return h.scanResolver.LookupIP(ctx, name)
}

func TestResumeValidatesNamesFromRecoveredSourcesThroughSkippedPhases(t *testing.T) {
	f := newFakeNet(t)
	portInfos(f)
	cp, plan := resumeEnv(t, f)
	var calls atomic.Int32
	p := plan(newHostResolver(nil), &calls)
	p.Resume = &cp
	got := Scan(context.Background(), p, nil)
	// the same scan without any failure
	healthy := Scan(context.Background(), plan(newHostResolver(nil), &atomic.Int32{}), nil)
	pick := func(r Result) string { return normalized(t, Result{Assets: r.Assets, IPInfo: r.IPInfo}) }
	if pick(got) != pick(healthy) {
		t.Fatalf("la reanudación no equivale al escaneo sano:\n%s\n%s", pick(got), pick(healthy))
	}
	var found bool
	for _, a := range got.Assets {
		if a.Name == "new.example.com" {
			found = a.Status != "candidato" && len(a.Web) > 0
		}
	}
	if !found || got.Status != "completo" || calls.Load() != 1 {
		t.Fatalf("status=%s llamadas=%d %+v", got.Status, calls.Load(), got.Assets)
	}
}

func TestResumeRecoveredNamesCancelledAreNotCheckedAndNotComplete(t *testing.T) {
	f := newFakeNet(t)
	portInfos(f)
	cp, plan := resumeEnv(t, f)
	ctx, cancel := context.WithCancel(context.Background())
	p := plan(newHostResolver(cancel), &atomic.Int32{})
	p.Resume = &cp
	got := Scan(ctx, p, nil)
	for _, a := range got.Assets {
		if a.Name == "new.example.com" && a.Status == "candidato" {
			t.Fatalf("queda como candidato silencioso")
		}
	}
	if got.Status != "interrumpido" {
		t.Fatalf("status=%s", got.Status)
	}
}

func TestResumeRecoveredNamesWithLostConnectionAreNotComplete(t *testing.T) {
	f := newFakeNet(t)
	portInfos(f)
	cp, plan := resumeEnv(t, f)
	p := plan(newHostResolver(func() { f.setDown(true) }), &atomic.Int32{})
	p.Resume, p.NetWatch, p.NetWait = &cp, true, 60*time.Millisecond
	got := Scan(context.Background(), p, nil)
	if got.Status != "parcial" {
		t.Fatalf("status=%s %v", got.Status, got.Limitations)
	}
	for _, a := range got.Assets {
		if a.Name == "new.example.com" {
			if a.Status == "candidato" || len(a.Web) == 0 || !strings.HasPrefix(a.Web[0].Error, "no comprobado:") {
				t.Fatalf("%+v", a)
			}
		}
	}
}

func TestNetLossReadsWindowsTexts(t *testing.T) {
	for _, m := range []string{"connectex: A socket operation was attempted to an unreachable network.", "connectex: A socket operation was attempted to an unreachable host.", "dial tcp: network is unreachable"} {
		if !isNetLoss(errors.New(m)) {
			t.Errorf("%q debe ser pérdida", m)
		}
	}
	if isNetLoss(errors.New("connection refused")) {
		t.Error("rechazo no es pérdida")
	}
}

func TestPublicResolversExcludesLANAndOverlayAddresses(t *testing.T) {
	got := publicResolvers([]string{"192.168.1.1:53", "10.255.255.254:53", "100.100.100.100:53", "[fe80::1]:53", "127.0.0.53:53", "172.20.0.1:53", "1.1.1.1:53", "[2606:4700::1111]:53"})
	if len(got) != 2 || got[0] != "1.1.1.1:53" || got[1] != "[2606:4700::1111]:53" {
		t.Fatalf("%v", got)
	}
}

func TestBackupBaselineWithOnlyPrivateResolversKeepsDetectorOff(t *testing.T) {
	f := newFakeNet(t)
	portInfos(f)
	blockFixedProbes(f, func(a string) bool { return a != probeTargets[0] }) // every private resolver "answers": it proves nothing
	backupResolvers = func() []string { return []string{"192.168.1.1:53", "100.100.100.100:53"} }
	r := Scan(context.Background(), apexPlan(f), nil)
	lims := strings.Join(r.Limitations, "\n")
	if strings.Contains(lims, backupBaselineMsg) {
		t.Fatalf("un resolvedor privado no puede ser base: %v", r.Limitations)
	}
	if !strings.Contains(lims, noBackupBaselineMsg) && !strings.Contains(lims, noBaselineMsg) {
		t.Fatalf("falta la limitación informativa: %v", r.Limitations)
	}
}

func TestCanaryLostLeavesCatchAllUnknownAndNoHighAlert(t *testing.T) {
	f := newFakeNet(t)
	f.open["203.0.113.1:3306"] = true
	f.dropFor(1, time.Hour) // the connection dies on the first canary
	infos := []IPInfo{{IP: "203.0.113.1"}}
	ctx, _ := gateCtx(60 * time.Millisecond)
	scanOwnPorts(ctx, infos, DefaultLimits(), func(Event) {})
	if !infos[0].CatchAllUnknown || infos[0].CatchAll {
		t.Fatalf("%+v", infos[0])
	}
	infos[0].OpenPorts = []int{3306} // as if the port had been seen open before the loss
	r := Result{Domain: "example.com", IPInfo: infos}
	analyze(&r, time.Now())
	for _, is := range r.Issues {
		if is.Severity == "alta" || is.Severity == "media" {
			t.Fatalf("%+v", is)
		}
	}
	if len(r.Issues) != 1 || !strings.Contains(r.Issues[0].Title, "sin confirmar") || !strings.Contains(infos[0].PortsLabel(), "no se pudo descartar") {
		t.Fatalf("%+v %s", r.Issues, infos[0].PortsLabel())
	}
}

func TestFilteredCanaryIsNotCatchAllUnknown(t *testing.T) {
	f := newFakeNet(t)
	f.filter = func(string, int) bool { return true } // a firewall that drops everything: timeouts, no confirmed loss
	infos := []IPInfo{{IP: "203.0.113.1"}}
	ctx, _ := gateCtx(time.Second)
	scanOwnPorts(ctx, infos, DefaultLimits(), func(Event) {})
	if infos[0].CatchAllUnknown {
		t.Fatal("un host que filtra no es un canario perdido")
	}
}

// failRead is a connection that opens fine and then reports the route gone when read.
type failRead struct{ net.Conn }

func (failRead) Read([]byte) (int, error) {
	return 0, &net.OpError{Op: "read", Err: syscall.EHOSTUNREACH}
}

func TestBannerReadLostAfterConnectIsRetried(t *testing.T) {
	f := newFakeNet(t)
	infos := bannerInfos(f)
	var n atomic.Int32
	old := dialPort
	dialPort = func(ctx context.Context, ip string, port int) (net.Conn, error) {
		if port == 21 && n.Add(1) == 2 { // 1st: port phase; 2nd: the banner read that fails
			f.setDown(true)
			time.AfterFunc(150*time.Millisecond, func() { f.setDown(false) })
			a, _ := net.Pipe()
			return failRead{a}, nil
		}
		return old(ctx, ip, port)
	}
	ctx, g := gateCtx(5 * time.Second)
	scanOwnPorts(ctx, infos, DefaultLimits(), func(Event) {})
	if infos[0].Verified[21] == "" || len(infos[0].BannerUnchecked) != 0 || g.lost() {
		t.Fatalf("%+v %v", infos[0], g.limitations())
	}
	// a silent service (read timeout) is not a loss and is not retried
	probeConnErrCheck(t)
}

func probeConnErrCheck(t *testing.T) {
	t.Helper()
	a, b := net.Pipe()
	defer b.Close()
	p, _ := probeFor(21)
	if ev, err := probeConnErr(context.Background(), a, p); ev != "" || err != nil {
		t.Fatalf("servicio mudo: ev=%q err=%v", ev, err)
	}
}

func TestPortsLabelMarksBannerUncheckedPorts(t *testing.T) {
	in := IPInfo{IP: "203.0.113.1", OpenPorts: []int{21, 80}, BannerUnchecked: []int{21}}
	got := in.PortsLabel()
	if !strings.Contains(got, "21 (banner sin comprobar)") || strings.Contains(got, "80 (banner") || strings.Contains(got, "faltan puertos") {
		t.Fatal(got)
	}
}

// A filtered port of the target counts as a network failure, so each watched phase may spend one closing probe;
// the total is bounded and the result is the one without watching.
func TestFilteredTargetSpendsAtMostOneClosingProbePerPhaseAndKeepsResult(t *testing.T) {
	run := func(watch bool) (Result, int32) {
		f := newFakeNet(t)
		portInfos(f)
		f.filter = func(ip string, port int) bool { return ip == "203.0.113.2" && port != 80 }
		p := apexPlan(f)
		p.NetWatch = watch
		r := Scan(context.Background(), p, nil)
		return r, f.probes.Load()
	}
	base, _ := run(false)
	watched, probes := run(true)
	const maxProbes = 1 + 6 // start probe + one closing probe in each of the six watched phases
	if probes > maxProbes {
		t.Fatalf("sondeos=%d, máximo %d", probes, maxProbes)
	}
	pick := func(r Result) string {
		return normalized(t, Result{Assets: r.Assets, IPInfo: r.IPInfo, Status: r.Status})
	}
	if pick(base) != pick(watched) {
		t.Fatalf("vigilar altera el resultado:\n%s\n%s", pick(base), pick(watched))
	}
}

func TestProductionDNSRatesAreNotLeftAcceleratedInSource(t *testing.T) {
	src, err := os.ReadFile("validate.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "var dnsRetryQPS, dnsRetryMinQPS, dnsRescueQPS = 10, 1, 50") {
		t.Fatal("los valores de producción 10/1/50 cambiaron en validate.go")
	}
	if dnsRetryQPS != 1000 || dnsRetryMinQPS != 1000 || dnsRescueQPS != 1000 {
		t.Fatal("TestMain debe acelerar los reintentos solo dentro del binario de test") // documents the other half
	}
}
