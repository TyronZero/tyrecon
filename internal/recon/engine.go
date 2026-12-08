package recon

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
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
	Resolver        Resolver       // nil: system resolver
	HTTP            *http.Client   // nil: public-only client
	Limits          Limits         // zero: DefaultLimits
	ExtraPorts      bool           // also probe 8080, 8443, 8000 and 8888 by name
	OwnRanges       []netip.Prefix // address blocks declared as the target's own: swept, scanned and fingerprinted by IP
	PortScan        bool           // TCP connect on common ports of the target's own (non-CDN) addresses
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

	providers := make([]Provider, len(p.Providers))
	var finished atomic.Int32
	for i, pr := range p.Providers {
		providers[i] = timedProvider{pr, l.SourceTimeout, send, len(p.Providers), &finished}
	}
	r := Run(ctx, p.Domain, p.Profile, providers)
	send(Event{Stage: "fuentes", Kind: "done", Done: len(r.Assets), Total: len(r.Assets), Msg: fmt.Sprintf("%d activos únicos", len(r.Assets))})

	if p.Active && ctx.Err() == nil {
		res := p.Resolver
		if res == nil {
			res = SystemResolver{}
		}
		dctx, dcancel := context.WithTimeout(ctx, l.DNSBudget)
		permuteAssets(dctx, &r, res, l, send)
		send(Event{Stage: "dns", Kind: "start", Total: len(r.Assets)})
		validateDNS(dctx, &r, res, l.DNSWorkers, l.DNSQPS, func(d, t int, note string) { send(Event{Stage: "dns", Kind: "progress", Done: d, Total: t, Msg: note}) })
		dcancel()
		send(Event{Stage: "dns", Kind: "done"})
		if ctx.Err() == nil {
			wctx, wcancel := context.WithTimeout(ctx, l.WebBudget)
			send(Event{Stage: "web", Kind: "start"})
			validateWeb(wctx, &r, p.HTTP, l.WebWorkers, l.WebQPS, endpointsFor(p), func(d, t int, note string) { send(Event{Stage: "web", Kind: "progress", Done: d, Total: t, Msg: note}) })
			wcancel()
			send(Event{Stage: "web", Kind: "done"})
			if ctx.Err() == nil {
				expandAll(ctx, &r, p, res, l, send)
				if fresh := ipIntel(ctx, &r, p, res, l, send); len(fresh) > 0 {
					bySource := map[string][]string{}
					for _, n := range fresh {
						bySource[n.source] = append(bySource[n.source], n.name)
					}
					for source, names := range bySource {
						addAndValidate(ctx, &r, p, res, l, send, source, names)
					}
				}
				resolveDangling(ctx, &r, res, l)
				r.Issues = append(r.Issues, mailIssues(ctx, res, r.Domain)...)
			}
		}
	}
	if ctx.Err() != nil && r.Status != "interrumpido" {
		r.Status = "interrumpido"
	}
	r.FinishedAt = time.Now().UTC()
	analyze(&r, r.FinishedAt)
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
	forEach(ctx, len(names), l.DNSWorkers, l.DNSQPS, func(ctx context.Context, i int) {
		qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		ips, err := res.LookupIP(qctx, names[i])
		cancel()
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
