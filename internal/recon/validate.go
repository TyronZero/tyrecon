package recon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Resolver interface {
	LookupIP(context.Context, string) ([]net.IP, error)
}
type cnameLookup interface {
	LookupCNAME(context.Context, string) (string, error)
}
type SystemResolver struct{}

// LookupIP asks the system resolver and, only when it fails or times out (not on NXDOMAIN),
// retries against backup resolvers so one flaky resolver does not hide real names.
func (SystemResolver) LookupIP(ctx context.Context, name string) ([]net.IP, error) {
	if o := dnsServersOverride(); len(o) > 0 {
		return lookupServers(ctx, o, name)
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", name)
	if err == nil {
		return ips, nil
	}
	if d, ok := err.(*net.DNSError); (ok && d.IsNotFound) || ctx.Err() != nil {
		return nil, err
	}
	if ips, e := lookupServers(ctx, backupServers(name), name); e == nil || isNotFound(e) {
		return ips, e
	}
	return nil, err
}
func (SystemResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return stdResolver().LookupAddr(ctx, addr)
}
func (SystemResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return stdResolver().LookupTXT(ctx, name)
}
func (SystemResolver) servers() []string { return systemServers() }

// publicRescue are asked once, only for names the system resolver failed on; tests replace it.
var publicRescue = []string{"1.1.1.1:53", "9.9.9.9:53"}

// rescueServers is empty when the user fixed --dns: their choice is final.
func (SystemResolver) rescueServers() []string {
	if dnsServersOverride() != nil {
		return nil
	}
	return publicRescue
}

// rescueResolver answers A/AAAA from fixed servers.
type rescueResolver struct{ servers []string }

func (r rescueResolver) LookupIP(ctx context.Context, name string) ([]net.IP, error) {
	return lookupServers(ctx, r.servers, name)
}
func (SystemResolver) LookupCNAME(ctx context.Context, name string) (string, error) {
	return stdResolver().LookupCNAME(ctx, name)
}
func ValidateDNS(ctx context.Context, r *Result, res Resolver) {
	d := DefaultLimits()
	validateDNS(ctx, r, res, d.DNSWorkers, d.DNSQPS, nil)
}

// validateDNS resolves every asset concurrently (bounded) and fills its status.
// Assets not reached before ctx ends keep their status and are reported once.
// Rates of the retry rounds and of the public-resolver rescue; variables so tests do not wait on them.
var dnsRetryQPS, dnsRetryMinQPS, dnsRescueQPS = 10, 1, 50

func validateDNS(ctx context.Context, r *Result, res Resolver, workers, qps int, progress func(done, total int, note string)) {
	cres := &countingResolver{Resolver: res}
	wild, ctrlErr := wildcardControl(ctx, cres, r.Domain, 5*time.Second)
	if ctrlErr != nil {
		r.Limitations = append(r.Limitations, "No se pudo establecer control wildcard: "+ctrlErr.Error())
	}
	cnameResolver, hasCNAME := res.(cnameLookup)
	var mu sync.Mutex
	var done int
	var skipped = make([]bool, len(r.Assets))
	fails := map[int]string{}
	pc := newPacer()
	lookup := res
	check := func(ctx context.Context, i int, timeout time.Duration) {
		a := &r.Assets[i]
		qctx, cancel := context.WithTimeout(ctx, timeout)
		ips, e := lookup.LookupIP(qctx, a.Name)
		cancel()
		pc.observe(ctx, e)
		var limit string
		if e != nil {
			if dnsErr, ok := e.(*net.DNSError); ok && dnsErr.IsNotFound {
				a.Status = "sin_resolucion"
			} else if ctx.Err() != nil {
				skipped[i] = true
			} else {
				a.Status = "no_comprobado"
				limit = fmt.Sprintf("DNS %s: %v", a.Name, e)
			}
		} else {
			a.IPs = ipStrings(ips)
			switch {
			case len(a.IPs) == 0:
				a.Status = "sin_resolucion"
			case isWildcard(wild, a.IPs):
				a.Status = "wildcard"
			case ctrlErr != nil: // sin control no se puede distinguir un wildcard
				a.Status = "no_comprobado"
			default:
				a.Status = "confirmado"
			}
			if hasCNAME && a.Status == "confirmado" {
				cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				cname, cnameErr := cnameResolver.LookupCNAME(cctx, a.Name)
				cancel()
				if cnameErr == nil {
					if normalized, err := NormalizeDomain(cname); err == nil && normalized != a.Name {
						a.CNAMEs = []string{normalized}
					}
				}
			}
			a.Evidence = append(a.Evidence, Evidence{Source: "dns", Reference: "consulta A/AAAA actual", ObservedAt: time.Now().UTC()})
		}
		mu.Lock()
		if limit != "" {
			fails[i] = limit
		} else {
			delete(fails, i)
		}
		mu.Unlock()
	}
	forEachPaced(ctx, len(r.Assets), workers, qps, pc, func(ctx context.Context, i int) {
		check(ctx, i, 5*time.Second)
		mu.Lock()
		done++
		d := done
		mu.Unlock()
		if progress != nil {
			a := &r.Assets[i]
			note := ""
			if len(a.IPs) > 0 {
				note = fmt.Sprintf("%s → %s [%s]", a.Name, strings.Join(a.IPs[:min(len(a.IPs), 3)], ","), a.Status)
			}
			progress(d, len(r.Assets), note)
		}
	})
	// A burst of lookups can saturate the resolver and time out many names at once; retry only
	// those, slower and with a longer wait, so "no comprobado" means the DNS really did not answer.
	retried := map[int]bool{} // assets that needed a second try, even if it worked
	for round := 0; round < 2 && ctx.Err() == nil; round++ {
		var retry []int
		for i := range r.Assets {
			if r.Assets[i].Status == "no_comprobado" && fails[i] != "" {
				retry = append(retry, i)
			}
		}
		if len(retry) == 0 {
			break
		}
		for _, i := range retry {
			retried[i] = true
		}
		forEach(ctx, len(retry), min(workers, 4), min(max(qps, dnsRetryMinQPS), dnsRetryQPS), func(ctx context.Context, k int) {
			check(ctx, retry[k], 8*time.Second)
		})
	}
	// Last resort: the system resolver failed in bulk (VPN/NAT/VM); ask public resolvers once for the
	// failed names. Only a positive answer may fill a "no_comprobado": NXDOMAIN or silence from a public
	// resolver must not override what a split-horizon system resolver could not say.
	if rs, ok := res.(interface{ rescueServers() []string }); ok && ctx.Err() == nil {
		total := 0
		for i := range r.Assets {
			if !skipped[i] && r.Assets[i].Status != "candidato" {
				total++
			}
		}
		q, f := total+int(cres.n.Load()), len(fails)
		if ctrlErr != nil {
			f += int(cres.n.Load()) // every attempt of a control that never answered failed
		}
		_, bad := dnsUnreliable(f, q)
		// A system control that failed on its own makes the rescue eligible: without it nothing can be classified.
		controlLost := ctrlErr != nil
		if (bad || controlLost) && len(rs.rescueServers()) > 0 {
			lookup = rescueResolver{rs.rescueServers()}
			// Every positive answer of the rescue is classified with a control made by the same public
			// resolvers (they may have a wildcard the system resolver does not); no control, no confirmation.
			w, e := wildcardControl(ctx, lookup, r.Domain, 5*time.Second)
			wild, ctrlErr = w, e
			if controlLost && e == nil { // the public control replaces the failed one
				r.Limitations = slices.DeleteFunc(r.Limitations, func(l string) bool { return strings.HasPrefix(l, "No se pudo establecer control wildcard: ") })
				r.Limitations = append(r.Limitations, "El control wildcard del resolvedor del sistema falló; se estableció con resolvedores públicos y los nombres sin clasificar se reevaluaron con él.")
			}
			var failedIdx []int
			for i := range r.Assets { // includes names the system resolved but could not classify without a control
				if r.Assets[i].Status == "no_comprobado" {
					failedIdx = append(failedIdx, i)
				}
			}
			sort.Ints(failedIdx)
			saved := map[int]Asset{}
			savedFail := map[int]string{}
			for _, i := range failedIdx {
				saved[i] = r.Assets[i]
				if f, had := fails[i]; had {
					savedFail[i] = f
				}
			}
			forEach(ctx, len(failedIdx), min(workers, 8), dnsRescueQPS, func(ctx context.Context, k int) {
				check(ctx, failedIdx[k], 5*time.Second)
			})
			fixed := 0
			for _, i := range failedIdx {
				a := &r.Assets[i]
				if a.Status == "sin_resolucion" || a.Status == "no_comprobado" || len(a.IPs) == 0 {
					r.Assets[i] = saved[i]
					mu.Lock()
					if f, had := savedFail[i]; had {
						fails[i] = f
					} else {
						delete(fails, i)
					}
					mu.Unlock()
					continue
				}
				fixed++
				a.Evidence[len(a.Evidence)-1].Reference = "consulta A/AAAA vía resolvedor público (el del sistema falló)"
			}
			if ctx.Err() == nil {
				r.Limitations = append(r.Limitations, fmt.Sprintf("El resolvedor del sistema falló; %d nombres se reintentaron con resolvedores públicos (%d resueltos).", len(failedIdx), fixed))
			}
		}
	}
	idx := make([]int, 0, len(fails))
	for i := range fails {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	for _, i := range idx {
		r.Limitations = append(r.Limitations, fails[i])
	}
	total := 0
	for i := range r.Assets {
		if !skipped[i] && r.Assets[i].Status != "candidato" {
			total++
		}
	}
	// The wildcard control queries (up to 3, all of them or until the first failure) are DNS queries too.
	queries, failed := total+int(cres.n.Load()), len(fails)
	if ctrlErr != nil {
		failed += int(cres.n.Load())
	}
	msg, bad := dnsUnreliable(failed, queries)
	if bad && ctx.Err() == nil {
		markDNSUnreliable(r, msg)
	}
	pending := 0
	for i := range r.Assets {
		if r.Assets[i].Status == "candidato" || skipped[i] {
			pending++
		}
	}
	if pending > 0 {
		r.Limitations = append(r.Limitations, fmt.Sprintf("DNS: %d activos sin validar por tiempo agotado o cancelación", pending))
		if ctx.Err() != nil {
			r.Status = "interrumpido"
		} else if r.Status == "completo" || r.Status == "completo con avisos" {
			r.Status = "parcial"
		}
	}
	if ctx.Err() == nil {
		r.dnsRetried += len(retried)
		r.dnsQueries += queries
		markDNSUnstable(r)
	}
}

// countingResolver counts the lookups made through it.
type countingResolver struct {
	Resolver
	n atomic.Int32
}

func (c *countingResolver) LookupIP(ctx context.Context, name string) ([]net.IP, error) {
	c.n.Add(1)
	return c.Resolver.LookupIP(ctx, name)
}

const dnsUnstablePrefix = "DNS inestable"

// markDNSUnstable keeps one informative limitation with the scan's accumulated retry figures: when
// retries rescued many queries (the scan is complete but the resolver is flaky) it replaces the
// previous figures, otherwise it removes them. Never together with the dead-DNS warning.
func markDNSUnstable(r *Result) {
	r.Limitations = slices.DeleteFunc(r.Limitations, func(l string) bool { return strings.HasPrefix(l, dnsUnstablePrefix) })
	if r.dnsQueries >= dnsFailMin && float64(r.dnsRetried) >= dnsRetryRatio*float64(r.dnsQueries) &&
		(r.Status == "completo" || r.Status == "completo con avisos") &&
		!slices.ContainsFunc(r.Limitations, func(l string) bool { return strings.HasPrefix(l, dnsDownPrefix) }) {
		r.Limitations = append([]string{fmt.Sprintf(dnsUnstablePrefix+": %d de %d consultas necesitaron reintentos; el escaneo se completó pero repítalo si faltan resultados.", r.dnsRetried, r.dnsQueries)}, r.Limitations...)
	}
}

// Known limit: fixed heuristic (half failed, at least 20 queries); tune if real scans disagree.
const (
	dnsFailRatio = 0.5
	dnsFailMin   = 20
	// dnsRetryRatio is the share of queries needing a retry that reads as an unstable resolver.
	dnsRetryRatio = 0.3
)

// dnsUnreliableErr is returned by a source whose resolver mostly failed, so Run can degrade the scan.
type dnsUnreliableErr struct{ msg string }

func (e *dnsUnreliableErr) Error() string { return e.msg }

const dnsDownPrefix = "El DNS no respondió"

// markDNSUnreliable puts the dead-resolver limitation first (console and TUI show it, not the
// per-name noise) and degrades a complete scan to parcial. Idempotent on the limitation.
func markDNSUnreliable(r *Result, msg string) {
	if !slices.ContainsFunc(r.Limitations, func(l string) bool { return strings.HasPrefix(l, dnsDownPrefix) }) {
		r.Limitations = append([]string{msg}, r.Limitations...)
	}
	r.Status = worseStatus(r.Status, "parcial")
}

var statusRank = map[string]int{"completo": 0, "completo con avisos": 1, "parcial": 2, "interrumpido": 3}

// worseStatus returns the more degraded of two scan statuses.
func worseStatus(a, b string) string {
	if statusRank[b] > statusRank[a] {
		return b
	}
	return a
}

// dnsUnreliable reports a resolver that mostly failed (timeouts, SERVFAIL; never NXDOMAIN).
func dnsUnreliable(failed, total int) (string, bool) {
	if total < dnsFailMin || float64(failed) < dnsFailRatio*float64(total) {
		return "", false
	}
	return fmt.Sprintf(dnsDownPrefix+": %d de %d consultas caducaron o fallaron; el resultado no es fiable. Compruebe su resolvedor/VPN y repita el escaneo.", failed, total), true
}
func ipStrings(ips []net.IP) []string {
	m := map[string]bool{}
	for _, ip := range ips {
		if ip != nil {
			m[ip.String()] = true
		}
	}
	out := make([]string, 0, len(m))
	for s := range m {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// wildcardControl resolves three random names and returns the union of their
// IPs, so a wildcard that rotates answers is still recognized. A name that gets no answer (timeout, SERVFAIL)
// is asked again up to three times with growing timeouts (x1, x1.6, x2.4: 5s, 8s, 12s for a 5s base): one slow
// uncached answer must not leave the whole scan without a control. A clean NXDOMAIN is final and never retried.
func wildcardControl(ctx context.Context, res Resolver, domain string, timeout time.Duration) ([]string, error) {
	union := map[string]bool{}
	for i := 0; i < 3; i++ {
		nonce := make([]byte, 8)
		if _, err := rand.Read(nonce); err != nil {
			return nil, err
		}
		name := hex.EncodeToString(nonce) + "." + domain
		for attempt := 0; ; attempt++ {
			wctx, cancel := context.WithTimeout(ctx, timeout*time.Duration([]int{10, 16, 24}[attempt])/10)
			ips, err := res.LookupIP(wctx, name)
			cancel()
			var dnsErr *net.DNSError
			if err != nil && !(errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
				if attempt < 2 && ctx.Err() == nil {
					continue
				}
				return nil, err
			}
			for _, s := range ipStrings(ips) {
				union[s] = true
			}
			break
		}
	}
	out := make([]string, 0, len(union))
	for s := range union {
		out = append(out, s)
	}
	sort.Strings(out)
	return out, nil
}

// isWildcard reports whether every IP of the asset appears in the control set.
func isWildcard(control, ips []string) bool {
	if len(control) == 0 || len(ips) == 0 {
		return false
	}
	known := map[string]bool{}
	for _, s := range control {
		known[s] = true
	}
	for _, s := range ips {
		if !known[s] {
			return false
		}
	}
	return true
}
