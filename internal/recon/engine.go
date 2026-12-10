package recon

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Limits bound a scan. Workers and QPS have hard caps enforced in forEach.
type Limits struct {
	DNSWorkers, DNSQPS, WebWorkers, WebQPS int
	SourceTimeout, DNSBudget, WebBudget    time.Duration
	Total                                  time.Duration
}

func DefaultLimits() Limits {
	return Limits{DNSWorkers: 40, DNSQPS: 150, WebWorkers: 32, WebQPS: 80,
		SourceTimeout: 90 * time.Second, DNSBudget: 3 * time.Minute, WebBudget: 3 * time.Minute, Total: 10 * time.Minute}
}

// Event reports scan progress. Kind is start, progress, done or limit.
type Event struct {
	Stage, Kind string
	Done, Total int
	Msg         string
}

// Plan describes one scan. Active adds DNS and web validation (authorized only).
type Plan struct {
	Domain, Profile string
	Providers       []Provider
	Active          bool
	Resolver        Resolver               // nil: system resolver
	HTTP            *http.Client           // nil: public-only client
	Limits          Limits                 // zero: DefaultLimits
	ExtraPorts      bool                   // also probe 8080, 8443, 8000 and 8888 by name
	OwnRanges       []netip.Prefix         // address blocks declared as the target's own: swept, scanned and fingerprinted by IP
	PortScan        bool                   // TCP connect on common ports of the target's own (non-CDN) addresses
	DNS             []string               // resolvers (host:port, see ParseDNSServers) that replace the system's for this scan; empty: system
	NetWatch        bool                   // watch the connection (start probe, loss detection and recovery in network phases); off for library callers
	NetWait         time.Duration          // longest wait for a lost connection: 0 DefaultNetWait, negative: do not wait
	Resume          *Checkpoint            // continue from this validated checkpoint: completed phases are skipped
	Checkpoint      func(Checkpoint) error // called after each clean phase; an error stops further checkpoints, not the scan
}

type timedProvider struct {
	Provider
	timeout time.Duration
	emit    func(Event)
	n       int
	done    *atomic.Int32
}

func (p timedProvider) Find(ctx context.Context, domain string) ([]Finding, error) {
	p.emit(Event{Stage: "fuentes", Kind: "start", Done: int(p.done.Load()), Total: p.n, Msg: p.Name()})
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	f, err := p.Provider.Find(ctx, domain)
	p.emit(Event{Stage: "fuentes", Kind: "progress", Done: int(p.done.Add(1)), Total: p.n, Msg: fmt.Sprintf("%s: %d nombres", p.Name(), len(f))})
	return f, err
}

// Scan runs the stages in order and always returns the (possibly partial) result.
// emit may be nil; calls to it are serialized.
func Scan(ctx context.Context, p Plan, emit func(Event)) Result {
	l := p.Limits
	if l == (Limits{}) {
		l = DefaultLimits()
	}
	if len(p.DNS) > 0 {
		prev := dnsOverride.Load()
		SetDNSServers(p.DNS)
		defer dnsOverride.Store(prev)
	}
	var mu sync.Mutex
	send := func(e Event) {
		if emit != nil {
			mu.Lock()
			defer mu.Unlock()
			emit(e)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, l.Total)
	defer cancel()

	res := p.Resolver
	if res == nil {
		res = SystemResolver{}
	}
	var g *netGate
	baselineNote := ""
	if p.NetWatch {
		// A failed start probe never blocks the scan by itself: a VPN or firewall may block the fixed public
		// destinations while the target is reachable. "No Internet" needs independent evidence: the DNS of the
		// target failed too, and the user did not pin --dns.
		if (p.Active || p.Profile == "passive") && ctx.Err() == nil && !probeOnline(ctx) {
			ips, answers := dnsAnswers(ctx, res, p.Domain)
			if len(p.DNS) == 0 && !answers && ctx.Err() == nil {
				send(Event{Stage: "red", Kind: "limit", Msg: offlineStartMsg})
				var r Result
				if p.Resume != nil {
					r = resumed(p.Resume)
				} else {
					r = Run(ctx, p.Domain, p.Profile, nil)
					r.NoPorts = p.Active && !p.PortScan
				}
				r.Limitations = append([]string{offlineStartMsg}, r.Limitations...)
				r.Status = worseStatus(r.Status, "parcial")
				r.FinishedAt = time.Now().UTC()
				analyze(&r, r.FinishedAt)
				return r
			}
			// Alternative baseline, only with network evidence (the target's DNS answered): the resolvers that
			// answer now are the loss-confirmation destinations. The target's own addresses are only a sign of
			// life here: they cannot tell a lost connection from a target that filters us.
			baselineNote = noBaselineMsg // no reliable baseline: the detector cannot tell a loss from filtering
			if answers && ctx.Err() == nil {
				if alive := aliveOf(ctx, publicResolvers(backupResolvers())); len(alive) > 0 {
					g = newNetGate(p.NetWait, func(m string) { send(Event{Stage: "red", Kind: "limit", Msg: m}) })
					g.backup, baselineNote = alive, backupBaselineMsg
					ctx = withNetGate(ctx, g)
				} else if len(aliveOf(ctx, targetProbeAddrs(ips))) > 0 {
					baselineNote = noBackupBaselineMsg
				}
			}
			send(Event{Stage: "red", Kind: "limit", Msg: baselineNote})
		} else {
			g = newNetGate(p.NetWait, func(m string) { send(Event{Stage: "red", Kind: "limit", Msg: m}) })
			ctx = withNetGate(ctx, g)
		}
	}

	done := map[string]bool{}
	var completed []string
	stalled := false
	var r Result
	// commit records a finished phase. Only a clean one (not interrupted, not degraded, nothing unchecked
	// for lack of connection) advances the checkpoint; after the first unclean phase the last good one stays.
	commit := func(name string) {
		if stalled {
			return
		}
		if ctx.Err() != nil || statusRank[r.Status] > 1 || g.lost() {
			stalled = true
			return
		}
		completed = append(completed, name)
		if p.Checkpoint != nil {
			cp := Checkpoint{Domain: r.Domain, Profile: r.Profile, Completed: append([]string{}, completed...), Result: r, DNSRetried: r.dnsRetried, DNSQueries: r.dnsQueries}
			if err := p.Checkpoint(cp); err != nil {
				p.Checkpoint = nil
				send(Event{Stage: "checkpoint", Kind: "limit", Msg: "No se pudo guardar el punto de control: " + err.Error()})
			}
		}
	}
	if p.Resume != nil {
		r = resumed(p.Resume)
		for _, ph := range p.Resume.Completed {
			done[ph] = true
		}
		completed = append(completed, p.Resume.Completed...)
	}
	if !done["fuentes"] {
		providers := make([]Provider, len(p.Providers))
		var finished atomic.Int32
		for i, pr := range p.Providers {
			providers[i] = timedProvider{pr, l.SourceTimeout, send, len(p.Providers), &finished}
		}
		r = Run(ctx, p.Domain, p.Profile, providers)
		r.NoPorts = p.Active && !p.PortScan
		commit("fuentes")
	} else {
		recoverSources(ctx, &r, p, res, l, send, done)
	}
	if baselineNote != "" && !slices.Contains(r.Limitations, baselineNote) {
		r.Limitations = append(r.Limitations, baselineNote) // informative: the status does not change
	}
	send(Event{Stage: "fuentes", Kind: "done", Done: len(r.Assets), Total: len(r.Assets), Msg: fmt.Sprintf("%d activos únicos", len(r.Assets))})

	phase := func(name string, run func()) {
		if p.Active && !done[name] && ctx.Err() == nil {
			run()
			commit(name)
		}
	}
	phase("dns", func() {
		dctx, dcancel := context.WithTimeout(ctx, l.DNSBudget)
		permuteAssets(dctx, &r, res, l, send)
		send(Event{Stage: "dns", Kind: "start", Total: len(r.Assets)})
		validateDNS(dctx, &r, res, l.DNSWorkers, l.DNSQPS, func(d, t int, note string) { send(Event{Stage: "dns", Kind: "progress", Done: d, Total: t, Msg: note}) })
		dcancel()
		send(Event{Stage: "dns", Kind: "done"})
	})
	phase("web", func() {
		wctx, wcancel := context.WithTimeout(ctx, l.WebBudget)
		send(Event{Stage: "web", Kind: "start"})
		validateWeb(wctx, &r, p.HTTP, l.WebWorkers, l.WebQPS, endpointsFor(p), func(d, t int, note string) { send(Event{Stage: "web", Kind: "progress", Done: d, Total: t, Msg: note}) })
		wcancel()
		send(Event{Stage: "web", Kind: "done"})
	})
	phase("expansion", func() { expandAll(ctx, &r, p, res, l, send) })
	phase("ip", func() {
		if fresh := ipIntel(ctx, &r, p, res, l, send); len(fresh) > 0 {
			addDiscovered(ctx, &r, p, res, l, send, fresh)
		}
	})
	phase("cierre", func() {
		resolveDangling(ctx, &r, res, l)
		r.Issues = append(r.Issues, mailIssues(ctx, res, r.Domain)...)
	})
	applyNetLoss(&r, g)
	if ctx.Err() != nil && r.Status != "interrumpido" {
		r.Status = "interrumpido"
	}
	r.FinishedAt = time.Now().UTC()
	analyze(&r, r.FinishedAt)
	return r
}

// retryFailedSources asks once, on resume, the passive sources a checkpoint recorded as "fallida" (only those;
// completed ones are not queried again). A source that now answers gets its assets merged, its coverage replaced
// and its warning dropped; one that fails again keeps the original error.
func retryFailedSources(ctx context.Context, r *Result, all []Provider, l Limits, send func(Event)) []Asset {
	var fresh []Asset
	var retry []Provider
	var finished atomic.Int32
	for _, c := range r.Coverage {
		if c.Status != "fallida" {
			continue
		}
		for _, pr := range all {
			if pr.Name() == c.Source {
				retry = append(retry, pr)
			}
		}
	}
	for i, pr := range retry {
		retry[i] = timedProvider{pr, l.SourceTimeout, send, len(retry), &finished}
	}
	if len(retry) == 0 || ctx.Err() != nil {
		return nil
	}
	sub := Run(ctx, r.Domain, r.Profile, retry)
	byName := map[string]int{}
	for i, a := range r.Assets {
		byName[a.Name] = i
	}
	for _, a := range sub.Assets {
		i, ok := byName[a.Name]
		if !ok {
			fresh = append(fresh, a) // new names go through the phases the checkpoint already skipped
			continue
		}
		have := &r.Assets[i]
		have.Sources = append(have.Sources, a.Sources...)
		sort.Strings(have.Sources)
		have.Sources = slices.Compact(have.Sources)
		for _, ev := range a.Evidence {
			if !slices.ContainsFunc(have.Evidence, func(e Evidence) bool { return e.Source == ev.Source && e.Reference == ev.Reference }) {
				have.Evidence = append(have.Evidence, ev)
			}
		}
		have.LastSeen = a.LastSeen
	}
	sort.Slice(r.Assets, func(i, j int) bool { return r.Assets[i].Name < r.Assets[j].Name })
	for _, nc := range sub.Coverage {
		if nc.Status != "completada" {
			continue
		}
		for i, c := range r.Coverage {
			if c.Source == nc.Source && c.Status == "fallida" {
				r.Coverage[i] = nc
				r.Limitations = slices.DeleteFunc(r.Limitations, func(x string) bool { return strings.HasPrefix(x, "Fuente "+nc.Source+": ") })
			}
		}
	}
	if r.Status == "completo con avisos" && !slices.ContainsFunc(r.Coverage, func(c Coverage) bool { return c.Status != "completada" }) {
		r.Status = "completo" // the only warnings were failed sources
	}
	return fresh
}

// recoverSources retries failed sources on resume and takes the names they bring through the phases the
// checkpoint marks as done (DNS, web, IP), for those names only; phases not done yet will cover them anyway.
// What cannot be validated (cancelled, out of budget, connection lost) is never left as candidate or confirmed:
// it becomes no_comprobado with a notice and the scan is at best parcial.
func recoverSources(ctx context.Context, r *Result, p Plan, res Resolver, l Limits, send func(Event), done map[string]bool) {
	fresh := retryFailedSources(ctx, r, p.Providers, l, send)
	if len(fresh) == 0 {
		return
	}
	if !p.Active || !done["dns"] {
		r.Assets = append(r.Assets, fresh...)
		sort.Slice(r.Assets, func(i, j int) bool { return r.Assets[i].Name < r.Assets[j].Name })
		return
	}
	names := make([]string, len(fresh))
	for i, a := range fresh {
		names[i] = a.Name
	}
	send(Event{Stage: "san", Kind: "start", Total: len(fresh), Msg: fmt.Sprintf("%d nombres nuevos de fuentes reintentadas", len(fresh))})
	dctx, dcancel := context.WithTimeout(ctx, l.DNSBudget)
	validateFresh(dctx, r, p, res, l, fresh, true, false)
	dcancel()
	if done["web"] {
		wctx, wcancel := context.WithTimeout(ctx, l.WebBudget)
		var webOnly []Asset
		for _, n := range names { // web only for what DNS confirmed, like validateWeb does
			if i := slices.IndexFunc(r.Assets, func(a Asset) bool { return a.Name == n }); i >= 0 {
				webOnly = append(webOnly, r.Assets[i])
			}
		}
		sub := Result{Domain: r.Domain, Status: "completo", Assets: webOnly}
		validateWeb(wctx, &sub, p.HTTP, l.WebWorkers, l.WebQPS, endpointsFor(p), nil)
		wcancel()
		for _, a := range sub.Assets {
			r.Assets[slices.IndexFunc(r.Assets, func(x Asset) bool { return x.Name == a.Name })] = a
		}
		r.Limitations = append(r.Limitations, sub.Limitations...)
		r.Status = worseStatus(r.Status, sub.Status)
	}
	if done["ip"] {
		recoverIPs(ctx, r, p, res, l, send, names)
	}
	pending := 0
	for _, n := range names {
		if i := slices.IndexFunc(r.Assets, func(a Asset) bool { return a.Name == n }); i >= 0 && r.Assets[i].Status == "candidato" {
			r.Assets[i].Status = "no_comprobado"
			pending++
		}
	}
	if pending > 0 {
		r.Limitations = append(r.Limitations, fmt.Sprintf("%d nombres de fuentes reintentadas no se pudieron validar (tiempo, presupuesto o conexión): quedan sin comprobar.", pending))
		r.Status = worseStatus(r.Status, "parcial")
	}
	send(Event{Stage: "san", Kind: "done", Done: len(fresh), Total: len(fresh)})
}

// recoverIPs runs the IP phase over the recovered names only and merges addresses not seen before.
func recoverIPs(ctx context.Context, r *Result, p Plan, res Resolver, l Limits, send func(Event), names []string) {
	sub := Result{Domain: r.Domain}
	for _, a := range r.Assets {
		if slices.Contains(names, a.Name) {
			sub.Assets = append(sub.Assets, a)
		}
	}
	pp := p
	pp.OwnRanges = nil // the declared blocks were swept by the original IP phase
	ptr := ipIntel(ctx, &sub, pp, res, l, send)
	known := map[string]int{}
	for i, in := range r.IPInfo {
		known[in.IP] = i
	}
	for _, in := range sub.IPInfo {
		if i, ok := known[in.IP]; ok {
			for _, n := range in.Names {
				if !slices.Contains(r.IPInfo[i].Names, n) {
					r.IPInfo[i].Names = append(r.IPInfo[i].Names, n)
				}
			}
			continue
		}
		r.IPInfo = append(r.IPInfo, in)
	}
	sort.Slice(r.IPInfo, func(i, j int) bool { return r.IPInfo[i].IP < r.IPInfo[j].IP })
	if len(ptr) > 0 {
		addDiscovered(ctx, r, p, res, l, send, ptr)
	}
}

// addDiscovered validates names found by the IP phase, one source at a time so each keeps its provenance.
func addDiscovered(ctx context.Context, r *Result, p Plan, res Resolver, l Limits, send func(Event), fresh []discoveredName) {
	bySource := map[string][]string{}
	for _, n := range fresh {
		bySource[n.source] = append(bySource[n.source], n.name)
	}
	for source, names := range bySource {
		addAndValidate(ctx, r, p, res, l, send, source, names)
	}
}

// resumed rebuilds the Result of a checkpoint as a new scan (new ID and start time, same findings).
func resumed(cp *Checkpoint) Result {
	r := cp.Result
	r.dnsRetried, r.dnsQueries = cp.DNSRetried, cp.DNSQueries
	r.ID, r.StartedAt = newID(), time.Now().UTC()
	r.Assets = append([]Asset(nil), r.Assets...)
	return r
}

func endpointsFor(p Plan) []webEndpoint {
	if p.ExtraPorts {
		return extendedEndpoints
	}
	return basicEndpoints
}

var (
	permPrefixes = []string{"dev-", "test-", "staging-", "stg-", "qa-", "uat-", "old-", "new-", "prod-", "beta-", "internal-"}
	permSuffixes = []string{"-dev", "-test", "-staging", "-stg", "-qa", "-uat", "-old", "-new", "-prod", "-beta", "-internal", "1", "2", "-api", "-admin"}
)

const maxPermutations = 600

// permutations derives variants of the single-label names already found.
func permutations(r *Result) []string {
	known := map[string]bool{}
	for _, a := range r.Assets {
		known[a.Name] = true
	}
	var out []string
	add := func(label string) {
		name := label + "." + r.Domain
		if n, err := NormalizeAsset(name, r.Domain); err == nil && n == name && !known[name] && len(out) < maxPermutations {
			known[name] = true
			out = append(out, name)
		}
	}
	for _, a := range r.Assets {
		label, ok := strings.CutSuffix(a.Name, "."+r.Domain)
		if !ok || strings.Contains(label, ".") {
			continue
		}
		for _, p := range permPrefixes {
			add(p + label)
		}
		for _, s := range permSuffixes {
			add(label + s)
		}
	}
	return out
}

// permuteAssets resolves name permutations and keeps only those that resolve
// to something other than the wildcard answer.
func permuteAssets(ctx context.Context, r *Result, res Resolver, l Limits, send func(Event)) {
	names := permutations(r)
	if len(names) == 0 || ctx.Err() != nil {
		return
	}
	wild, err := wildcardControl(ctx, res, r.Domain, 5*time.Second)
	if err != nil {
		return // without a control, permutations would be unreliable noise
	}
	send(Event{Stage: "permutaciones", Kind: "start", Total: len(names)})
	hit := make([]bool, len(names))
	var mu sync.Mutex
	done := 0
	pc := newPacer()
	forEachPaced(ctx, len(names), l.DNSWorkers, l.DNSQPS, pc, func(ctx context.Context, i int) {
		qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		ips, err := res.LookupIP(qctx, names[i])
		cancel()
		pc.observe(ctx, err)
		hit[i] = err == nil && len(ips) > 0 && !isWildcard(wild, ipStrings(ips))
		mu.Lock()
		done++
		d := done
		mu.Unlock()
		send(Event{Stage: "permutaciones", Kind: "progress", Done: d, Total: len(names)})
	})
	now := time.Now().UTC()
	added := 0
	for i, ok := range hit {
		if !ok {
			continue
		}
		added++
		r.Assets = append(r.Assets, Asset{Name: names[i], Status: "candidato", Sources: []string{"permutacion"},
			Evidence:  []Evidence{{Source: "permutacion", Reference: "variante de un nombre ya encontrado", ObservedAt: now}},
			FirstSeen: now, LastSeen: now})
	}
	sort.Slice(r.Assets, func(i, j int) bool { return r.Assets[i].Name < r.Assets[j].Name })
	r.Coverage = append(r.Coverage, Coverage{Source: "permutaciones", Status: "completada", Count: added})
	send(Event{Stage: "permutaciones", Kind: "done", Done: len(names), Total: len(names), Msg: fmt.Sprintf("%d variantes resuelven", added)})
}
