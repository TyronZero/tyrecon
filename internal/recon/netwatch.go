package recon

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// DefaultNetWait is how long a phase waits for a lost connection to come back (Plan.NetWait, --espera-red).
const DefaultNetWait = 60 * time.Second

// probeTargets are public IP literals (no DNS involved, nothing to do with the scan's target) used to tell
// "the target filters us" from "we lost the connection". Tests replace it and dialProbe.
var probeTargets = []string{"1.1.1.1:443", "9.9.9.9:443", "8.8.8.8:53"}

var dialProbe = func(ctx context.Context, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: 2 * time.Second}
	return d.DialContext(ctx, "tcp", addr)
}

// Known limit: fixed heuristics, like the DNS pacer's: suspect a loss when 30% of the last 50 operations of a
// phase hit a network error (at least 10 samples) or 5 of them did and 15s passed without a probe; never probe
// twice within 10s; call it a loss only if two probe rounds 1s apart fail; wait with 1s..8s backoff.
// Tune if real VPN/NAT scans disagree. Vars so tests can shrink them.
var (
	netConfirmDelay  = time.Second
	netBackoffBase   = time.Second
	netBackoffMax    = 8 * time.Second
	netProbeCooldown = 10 * time.Second
	netProbeEvery    = 15 * time.Second
)

const (
	netMinSamples = 10
	netBadRatio   = 0.3
	netMinFails   = 5
)

// probeAny reports whether any target accepts a TCP connection; with refusedOK a refusal also counts
// (something answered: a resolver that only speaks UDP/53 refuses TCP/53).
func probeAny(ctx context.Context, targets []string, refusedOK bool) bool {
	for _, t := range targets {
		if ctx.Err() != nil {
			return false
		}
		c, err := dialProbe(ctx, t)
		if err == nil {
			_ = c.Close()
			return true
		}
		if refusedOK && isConnRefused(err) {
			return true
		}
	}
	return false
}

// probeOnline reports whether any public probe target accepts a TCP connection.
func probeOnline(ctx context.Context) bool { return probeAny(ctx, probeTargets, false) }

// online is the gate's own probe: its alternative baseline when the fixed destinations are blocked.
func (g *netGate) online(ctx context.Context) bool {
	if len(g.backup) > 0 {
		return probeAny(ctx, g.backup, true)
	}
	return probeOnline(ctx)
}

// backupResolvers are the resolvers in effect (--dns or the system's) as host:port. Tests replace it.
var backupResolvers = systemServers

// publicResolvers keeps only public addresses: a loopback stub, a router (192.168.x), WSL2's 10.x, Tailscale's
// 100.100.100.100 or a link-local address keep answering (even with a RST) when the uplink is gone, so they say
// nothing about the Internet. Known limit: a network whose only resolver is private gets no alternative baseline
// (detector off, informative limitation); pass --dns with a public resolver to enable it.
func publicResolvers(servers []string) []string {
	var out []string
	for _, s := range servers {
		if ap, err := netip.ParseAddrPort(s); err == nil && IsPublicIP(ap.Addr()) {
			out = append(out, s)
		}
	}
	return out
}

// aliveOf returns the addresses that answer (TCP accept or refusal) right now.
func aliveOf(ctx context.Context, addrs []string) []string {
	var out []string
	for _, a := range addrs {
		if probeAny(ctx, []string{a}, true) {
			out = append(out, a)
		}
	}
	return out
}

// targetProbeAddrs are up to two public addresses already resolved for the target, on 443 and 80.
func targetProbeAddrs(ips []net.IP) []string {
	var out []string
	n := 0
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip); ok && n < 2 && IsPublicIP(a.Unmap()) {
			n++
			out = append(out, net.JoinHostPort(ip.String(), "443"), net.JoinHostPort(ip.String(), "80"))
		}
	}
	return out
}

// isNetLoss reports an error that can mean the machine lost its network: timeouts and "unreachable".
// A refused connection is an answer (the port is closed), not a loss.
func isNetLoss(err error) bool {
	if err == nil {
		return false
	}
	m := err.Error() // the last two are Windows' texts for WSAENETUNREACH / WSAEHOSTUNREACH
	return isNetTimeout(err) || isNetUnreachable(err) || strings.Contains(m, "network is unreachable") ||
		strings.Contains(m, "unreachable network") || strings.Contains(m, "unreachable host")
}

type netTally struct{ incomplete, total int }

// netGate watches the connection during the long network phases. A nil gate does nothing.
type netGate struct {
	wait    time.Duration
	notify  func(string)
	created time.Time

	probeMu sync.Mutex // one prober at a time

	mu        sync.Mutex
	win       [pacerWindow]bool
	seen      int
	bad       int
	lastProbe time.Time
	down      bool
	gaveUp    bool
	upCh      chan struct{}
	tallies   map[string]netTally
	failSince int      // network failures since the last successful probe
	backup    []string // resolvers that answered at the start: probe these instead of the fixed destinations
}

func newNetGate(wait time.Duration, notify func(string)) *netGate {
	if wait == 0 {
		wait = DefaultNetWait
	}
	return &netGate{wait: wait, notify: notify, created: time.Now(), tallies: map[string]netTally{}}
}

type netGateKey struct{}

func withNetGate(ctx context.Context, g *netGate) context.Context {
	return context.WithValue(ctx, netGateKey{}, g)
}
func netGateFrom(ctx context.Context) *netGate { g, _ := ctx.Value(netGateKey{}).(*netGate); return g }

func (g *netGate) say(m string) {
	if g.notify != nil {
		g.notify(m)
	}
}

// lost reports that some phase could not check everything because the connection was gone.
func (g *netGate) lost() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.tallies) > 0
}

func (g *netGate) tally(phase string, incomplete, total int) {
	if incomplete == 0 {
		return
	}
	g.mu.Lock()
	t := g.tallies[phase]
	g.tallies[phase] = netTally{t.incomplete + incomplete, t.total + total}
	g.mu.Unlock()
}

// record notes one operation outcome and says whether a probe is due.
func (g *netGate) record(fail bool) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	slot := g.seen % pacerWindow
	if g.seen >= pacerWindow && g.win[slot] {
		g.bad--
	}
	g.win[slot] = fail
	if fail {
		g.bad++
		g.failSince++
	}
	g.seen++
	if !fail {
		return false
	}
	n := min(g.seen, pacerWindow)
	last := g.lastProbe
	if last.IsZero() {
		last = g.created
	}
	return n >= netMinSamples && float64(g.bad) >= netBadRatio*float64(n) ||
		g.bad >= netMinFails && time.Since(last) >= netProbeEvery
}

// pass blocks while the connection is down; false when the wait is over without it or ctx ended.
func (g *netGate) pass(ctx context.Context) bool {
	for {
		g.mu.Lock()
		if g.gaveUp {
			g.mu.Unlock()
			return false
		}
		if !g.down {
			g.mu.Unlock()
			return true
		}
		ch := g.upCh
		g.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return false
		}
	}
}

func (g *netGate) pendingFail() bool { g.mu.Lock(); defer g.mu.Unlock(); return g.failSince > 0 }

func (g *netGate) isGaveUp() bool { g.mu.Lock(); defer g.mu.Unlock(); return g.gaveUp }

// handle runs when a probe is due; true means a loss was confirmed (recovered or given up).
func (g *netGate) handle(ctx context.Context, force bool) bool {
	if !g.probeMu.TryLock() {
		return false // another worker is probing or recovering; its outage covers this operation
	}
	defer g.probeMu.Unlock()
	g.mu.Lock()
	skip := g.gaveUp || !force && !g.lastProbe.IsZero() && time.Since(g.lastProbe) < netProbeCooldown
	g.mu.Unlock()
	if skip {
		return g.isGaveUp()
	}
	online := g.online(ctx)
	if !online && sleepCtx(ctx, netConfirmDelay) {
		online = g.online(ctx)
	}
	g.mu.Lock()
	g.lastProbe = time.Now()
	if online || ctx.Err() != nil {
		g.seen, g.bad, g.failSince = 0, 0, 0 // hysteresis: the next suspicion needs fresh samples
		g.mu.Unlock()
		return false
	}
	g.down = true
	g.upCh = make(chan struct{})
	g.mu.Unlock()
	if g.wait > 0 {
		g.say(fmt.Sprintf("Se perdió la conexión a Internet: pausa hasta %s esperando que vuelva", g.wait))
	}
	deadline, back := time.Now().Add(g.wait), netBackoffBase
	for g.wait > 0 && time.Now().Before(deadline) {
		if !sleepCtx(ctx, min(back, time.Until(deadline))) {
			break
		}
		if g.online(ctx) {
			g.mu.Lock()
			g.down, g.seen, g.bad, g.failSince = false, 0, 0, 0
			close(g.upCh)
			g.mu.Unlock()
			g.say("Conexión recuperada: se reintentan solo las comprobaciones que fallaron")
			return true
		}
		back = min(back*2, netBackoffMax)
	}
	if ctx.Err() != nil {
		// The phase's own deadline (or Ctrl+C) ended the wait: that is not "the connection never came back",
		// so later phases must not inherit a given-up gate. The loss itself stays confirmed for this phase.
		g.mu.Lock()
		g.down, g.seen, g.bad, g.failSince = false, 0, 0, 0
		close(g.upCh)
		g.mu.Unlock()
		return true
	}
	g.mu.Lock()
	g.gaveUp = true
	close(g.upCh)
	g.mu.Unlock()
	g.say("La conexión no volvió: las comprobaciones pendientes quedan como no concluyentes")
	return true
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// forEach is the package forEach plus connection watching: fn returns the operation's error; network
// errors feed the detector. After a confirmed loss only the operations that failed during it (and those
// the gate held back) are retried once the connection is back. It returns the operations that stayed
// unchecked. With a nil gate it is exactly forEach.
func (g *netGate) forEach(ctx context.Context, n, workers, qps int, fn func(context.Context, int) error) []int {
	if g == nil {
		forEach(ctx, n, workers, qps, func(ctx context.Context, i int) { _ = fn(ctx, i) })
		return nil
	}
	var mu sync.Mutex
	seq, from := 0, -1
	failed, skipped := map[int]int{}, map[int]bool{}
	forEach(ctx, n, workers, qps, func(ctx context.Context, i int) {
		if !g.pass(ctx) {
			mu.Lock()
			skipped[i] = true
			mu.Unlock()
			return
		}
		err := fn(ctx, i)
		if ctx.Err() != nil {
			return
		}
		fail := isNetLoss(err)
		mu.Lock()
		seq++
		s := seq
		if fail {
			failed[i] = s
		}
		mu.Unlock()
		if g.record(fail) && g.handle(ctx, false) {
			mu.Lock()
			if from < 0 {
				from = max(0, s-pacerWindow)
			}
			mu.Unlock()
		}
	})
	// Any network failure since the last good probe (a drop in the last few operations never trips the
	// window) gets one closing probe before the phase is taken as good: at most one extra probe per phase.
	if ctx.Err() == nil && from < 0 && len(failed) > 0 && g.pendingFail() && !g.isGaveUp() && g.handle(ctx, true) {
		from = 0
	}
	var retry []int
	for i, s := range failed {
		if from >= 0 && s >= from {
			retry = append(retry, i)
		}
	}
	if from >= 0 || g.isGaveUp() {
		for i := range skipped {
			retry = append(retry, i)
		}
	}
	if len(retry) == 0 {
		return nil
	}
	sort.Ints(retry)
	if ctx.Err() != nil {
		return retry // the connection was lost and the scan or phase ended first: unchecked, never "closed"
	}
	if g.isGaveUp() {
		return retry
	}
	var still []int
	forEach(ctx, len(retry), workers, qps, func(ctx context.Context, k int) {
		if !g.pass(ctx) {
			mu.Lock()
			still = append(still, retry[k])
			mu.Unlock()
			return
		}
		if err := fn(ctx, retry[k]); ctx.Err() == nil && isNetLoss(err) {
			mu.Lock()
			still = append(still, retry[k])
			mu.Unlock()
		}
	})
	sort.Ints(still)
	return still
}

// netLossLimitations are the notices for phases that could not check everything, in phase order.
func (g *netGate) limitations() []string {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []string
	if t, ok := g.tallies["puertos"]; ok {
		out = append(out, fmt.Sprintf("La conexión se perdió durante la fase de puertos: %d puertos de %d no se pudieron comprobar; no se interpretan como cerrados.", t.incomplete, t.total))
	}
	if t, ok := g.tallies["canarios"]; ok {
		out = append(out, fmt.Sprintf("La conexión se perdió durante la comprobación de canarios: %d de %d direcciones sin señal; no se decidió si aceptan todo.", t.incomplete, t.total))
	}
	if t, ok := g.tallies["sondas"]; ok {
		out = append(out, fmt.Sprintf("La conexión se perdió durante la verificación de banners: %d de %d comprobaciones no se pudieron completar; esos puertos abiertos quedan sin comprobar, no como servicio sin confirmar.", t.incomplete, t.total))
	}
	if t, ok := g.tallies["rangos"]; ok {
		out = append(out, fmt.Sprintf("La conexión se perdió durante el barrido de rangos declarados: %d sondeos de %d no se pudieron comprobar; no se interpretan como equipos apagados.", t.incomplete, t.total))
	}
	if t, ok := g.tallies["huellas"]; ok {
		out = append(out, fmt.Sprintf("La conexión se perdió durante la huella web de los rangos declarados: %d de %d comprobaciones no se pudieron completar; no se interpretan como equipos sin servicio web.", t.incomplete, t.total))
	}
	if t, ok := g.tallies["web"]; ok {
		out = append(out, fmt.Sprintf("La conexión se perdió durante la fase web: %d comprobaciones de %d no se pudieron completar; no se interpretan como activos sin servicio web.", t.incomplete, t.total))
	}
	return out
}

// applyNetLoss puts the notices first and degrades the scan to parcial (interrumpido prevails).
func applyNetLoss(r *Result, g *netGate) {
	if ls := g.limitations(); len(ls) > 0 {
		r.Limitations = append(ls, r.Limitations...)
		r.Status = worseStatus(r.Status, "parcial")
		markDNSUnstable(r) // "the scan completed" no longer holds
	}
}

const offlineStartMsg = "Sin conexión a Internet al iniciar: no se lanzó ninguna fase de red. Compruebe su conexión/VPN y repita el escaneo (use --espera-red para esperar más en caídas durante el escaneo)."

const noBaselineMsg = "No se pudo verificar la conectividad con los destinos públicos de prueba (puede estar bloqueada por su red); el detector de pérdida de conexión queda desactivado."

const backupBaselineMsg = "Los destinos públicos de prueba están bloqueados por su red: el detector de pérdida de conexión usa como base los resolvedores DNS que respondieron al inicio."

const noBackupBaselineMsg = "Los destinos públicos de prueba y los resolvedores DNS no respondieron por TCP (el objetivo sí): no hay base fiable y el detector de pérdida de conexión queda desactivado."

// dnsAnswers reports whether the target's own name gets any DNS answer (NXDOMAIN counts: the network works)
// and the addresses it resolved to.
func dnsAnswers(ctx context.Context, res Resolver, domain string) ([]net.IP, bool) {
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := res.LookupIP(qctx, domain)
	return ips, err == nil || isNotFound(err)
}
