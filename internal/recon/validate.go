package recon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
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
	return net.DefaultResolver.LookupAddr(ctx, addr)
}
func (SystemResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return net.DefaultResolver.LookupTXT(ctx, name)
}
func (SystemResolver) servers() []string { return systemServers() }
func (SystemResolver) LookupCNAME(ctx context.Context, name string) (string, error) {
	return net.DefaultResolver.LookupCNAME(ctx, name)
}
func ValidateDNS(ctx context.Context, r *Result, res Resolver) {
	d := DefaultLimits()
	validateDNS(ctx, r, res, d.DNSWorkers, d.DNSQPS, nil)
}

// validateDNS resolves every asset concurrently (bounded) and fills its status.
// Assets not reached before ctx ends keep their status and are reported once.
func validateDNS(ctx context.Context, r *Result, res Resolver, workers, qps int, progress func(done, total int, note string)) {
	wild, ctrlErr := wildcardControl(ctx, res, r.Domain, 5*time.Second)
	if ctrlErr != nil {
		r.Limitations = append(r.Limitations, "No se pudo establecer control wildcard: "+ctrlErr.Error())
	}
	cnameResolver, hasCNAME := res.(cnameLookup)
	var mu sync.Mutex
	var done int
	var skipped = make([]bool, len(r.Assets))
	fails := map[int]string{}
	check := func(ctx context.Context, i int, timeout time.Duration) {
		a := &r.Assets[i]
		qctx, cancel := context.WithTimeout(ctx, timeout)
		ips, e := res.LookupIP(qctx, a.Name)
		cancel()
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
	forEach(ctx, len(r.Assets), workers, qps, func(ctx context.Context, i int) {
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
		forEach(ctx, len(retry), min(workers, 4), min(max(qps, 1), 10), func(ctx context.Context, k int) {
			check(ctx, retry[k], 8*time.Second)
		})
	}
	idx := make([]int, 0, len(fails))
	for i := range fails {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	for _, i := range idx {
		r.Limitations = append(r.Limitations, fails[i])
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
// IPs, so a wildcard that rotates answers is still recognized.
func wildcardControl(ctx context.Context, res Resolver, domain string, timeout time.Duration) ([]string, error) {
	union := map[string]bool{}
	for i := 0; i < 3; i++ {
		nonce := make([]byte, 8)
		if _, err := rand.Read(nonce); err != nil {
			return nil, err
		}
		wctx, cancel := context.WithTimeout(ctx, timeout)
		ips, err := res.LookupIP(wctx, hex.EncodeToString(nonce)+"."+domain)
		cancel()
		var dnsErr *net.DNSError
		if err != nil && !(errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
			return nil, err
		}
		for _, s := range ipStrings(ips) {
			union[s] = true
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
