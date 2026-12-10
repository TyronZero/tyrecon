package recon

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"
)

//go:embed wordlist.txt
var wordlistRaw string

// CommonDNSLabels is the embedded, hand-written wordlist (about a thousand labels).
var CommonDNSLabels = strings.Fields(wordlistRaw)

const maxGuessLabels = 5000

type DNSGuess struct {
	Labels   []string
	Resolver Resolver
	QPS      int // 0: 200 queries/s (hard cap); negative: unlimited (tests only)
}

func (DNSGuess) Name() string { return "DNS común (autorizado)" }

func (p DNSGuess) Find(ctx context.Context, domain string) ([]Finding, error) {
	root, err := NormalizeDomain(domain)
	if err != nil || root != domain {
		return nil, errors.New("dominio inválido para DNS común")
	}
	labels := p.Labels
	if labels == nil {
		labels = CommonDNSLabels
	}
	if len(labels) > maxGuessLabels {
		return nil, errors.New("demasiados nombres para DNS común")
	}
	resolver := p.Resolver
	if resolver == nil {
		resolver = SystemResolver{}
	}
	wildcard, err := wildcardControl(ctx, resolver, domain, 3*time.Second)
	if err != nil {
		return nil, fmt.Errorf("control wildcard: %w", err)
	}
	found := make([]bool, len(labels))
	qps := p.QPS
	if qps == 0 {
		qps = 200
	} else if qps < 0 {
		qps = 0
	}
	var failed, tried atomic.Int64
	pc := newPacer()
	forEachPaced(ctx, len(labels), 50, qps, pc, func(ctx context.Context, i int) {
		name := labels[i] + "." + domain
		if normalized, err := NormalizeAsset(name, domain); err != nil || normalized != name {
			return
		}
		qctx, done := context.WithTimeout(ctx, 2*time.Second)
		ips, err := resolver.LookupIP(qctx, name)
		done()
		pc.observe(ctx, err)
		if ctx.Err() == nil {
			tried.Add(1)
			if err != nil && !isNotFound(err) {
				failed.Add(1)
			}
		}
		if err != nil || len(ips) == 0 || isWildcard(wildcard, ipStrings(ips)) {
			return
		}
		found[i] = true
	})
	var out []Finding
	for i, ok := range found {
		if ok {
			out = append(out, Finding{Name: labels[i] + "." + domain, Reference: "consulta DNS común"})
		}
	}
	if msg, bad := dnsUnreliable(int(failed.Load()), int(tried.Load())); bad {
		return out, &dnsUnreliableErr{msg}
	}
	return out, ctx.Err()
}
