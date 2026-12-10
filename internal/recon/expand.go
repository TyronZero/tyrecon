package recon

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	maxRoundCandidates = 300
	maxRounds          = 3
	maxRecursionSubs   = 25
)

// recursionLabels is a short list tried under every confirmed subdomain (api.dev.example.com...).
var recursionLabels = []string{"www", "api", "app", "dev", "test", "stage", "staging", "stg", "qa", "uat", "prod", "admin", "portal",
	"mail", "smtp", "imap", "vpn", "sso", "auth", "login", "id", "git", "gitlab", "ci", "jenkins", "db", "sql", "mysql", "redis", "cache",
	"cdn", "static", "assets", "img", "media", "files", "upload", "internal", "intranet", "int", "corp", "old", "new", "beta", "demo",
	"sandbox", "preview", "docs", "wiki", "help", "support", "status", "monitor", "grafana", "kibana", "metrics", "logs", "backup", "ns1",
	"ns2", "mx", "remote", "gateway", "gw", "proxy", "lb", "edge", "web", "m", "mobile", "ws", "socket", "graphql", "rest", "v1", "v2",
	"service", "services", "backend", "frontend", "panel", "dashboard", "console", "manage", "billing", "pay", "shop", "store", "blog", "crm", "erp"}

// expandAll finds more names from what was already learned: sub-subdomains under
// confirmed names, then names mentioned in certificates, headers, pages and scripts.
// Each round validates only the new names; it stops when a round finds nothing.
func expandAll(ctx context.Context, r *Result, p Plan, res Resolver, l Limits, send func(Event)) {
	if fresh := recurse(ctx, r, res, l, send); len(fresh) > 0 {
		addAndValidate(ctx, r, p, res, l, send, "recursion", fresh)
	}
	for round := 1; round <= maxRounds && ctx.Err() == nil; round++ {
		known := map[string]bool{}
		for _, a := range r.Assets {
			known[a.Name] = true
		}
		type cand struct{ name, source, ref string }
		var cands []cand
		add := func(name, source, ref string) {
			if n, err := NormalizeAsset(name, r.Domain); err == nil && n == name && !known[n] && len(cands) < maxRoundCandidates {
				known[n] = true
				cands = append(cands, cand{n, source, ref})
			}
		}
		for _, a := range r.Assets {
			for _, w := range a.Web {
				sanSource, webSource := "tls-san", "web-enlace"
				if w.CertError != "" {
					sanSource, webSource = "tls-san-no-verificado", "web-enlace-no-verificado"
				}
				for _, san := range w.CertSANs {
					add(san, sanSource, "SAN del certificado de "+a.Name)
				}
				for _, h := range w.Hosts {
					add(h, webSource, fmt.Sprintf("mencionado en la respuesta de %s:%d", a.Name, w.Port))
				}
			}
		}
		if len(cands) == 0 {
			return
		}
		bySource := map[string][]string{}
		refs := map[string]string{}
		for _, c := range cands {
			bySource[c.source] = append(bySource[c.source], c.name)
			refs[c.name] = c.ref
		}
		for src, names := range bySource {
			addAndValidateRef(ctx, r, p, res, l, send, src, names, refs)
		}
	}
}

func addAndValidate(ctx context.Context, r *Result, p Plan, res Resolver, l Limits, send func(Event), source string, names []string) {
	addAndValidateRef(ctx, r, p, res, l, send, source, names, nil)
}

// addAndValidateRef adds names as candidates of one source, validates only them and merges the result.
func addAndValidateRef(ctx context.Context, r *Result, p Plan, res Resolver, l Limits, send func(Event), source string, names []string, refs map[string]string) {
	now := time.Now().UTC()
	var fresh []Asset
	for _, n := range names {
		ref := refs[n]
		if ref == "" {
			ref = "hallado por " + source
		}
		fresh = append(fresh, Asset{Name: n, Status: "candidato", Sources: []string{source},
			Evidence: []Evidence{{Source: source, Reference: ref, ObservedAt: now}}, FirstSeen: now, LastSeen: now})
	}
	send(Event{Stage: "san", Kind: "start", Total: len(fresh), Msg: fmt.Sprintf("%d nombres nuevos (%s)", len(fresh), source)})
	validateFresh(ctx, r, p, res, l, fresh, true, true)
	r.Coverage = append(r.Coverage, Coverage{Source: source, Status: "completada", Count: len(fresh)})
	send(Event{Stage: "san", Kind: "done", Done: len(fresh), Total: len(fresh)})
}

// validateFresh validates only the fresh assets (DNS and/or web, as asked) and merges them into r with the
// warnings and status they carry.
func validateFresh(ctx context.Context, r *Result, p Plan, res Resolver, l Limits, fresh []Asset, doDNS, doWeb bool) {
	sub := Result{Domain: r.Domain, Status: "completo", Assets: fresh}
	if doDNS {
		validateDNS(ctx, &sub, res, l.DNSWorkers, l.DNSQPS, nil)
	}
	if doWeb {
		validateWeb(ctx, &sub, p.HTTP, l.WebWorkers, l.WebQPS, endpointsFor(p), nil)
	}
	r.Assets = append(r.Assets, sub.Assets...)
	sort.Slice(r.Assets, func(i, j int) bool { return r.Assets[i].Name < r.Assets[j].Name })
	r.dnsRetried += sub.dnsRetried
	r.dnsQueries += sub.dnsQueries
	for _, lim := range sub.Limitations {
		if strings.HasPrefix(lim, dnsDownPrefix) {
			markDNSUnreliable(r, lim)
		} else if !strings.HasPrefix(lim, dnsUnstablePrefix) { // re-derived below from the totals
			r.Limitations = append(r.Limitations, lim)
		}
	}
	r.Status = worseStatus(r.Status, sub.Status)
	markDNSUnstable(r)
}

// recurse tries recursionLabels under confirmed single-label subdomains, with a wildcard
// control per subzone (DNSGuess does it), and returns the names that resolve.
func recurse(ctx context.Context, r *Result, res Resolver, l Limits, send func(Event)) []string {
	var subs []string
	for _, a := range r.Assets {
		if a.Status != "confirmado" || len(subs) >= maxRecursionSubs {
			continue
		}
		if label, ok := cutLabel(a.Name, r.Domain); ok && label != "" {
			subs = append(subs, a.Name)
		}
	}
	if len(subs) == 0 {
		return nil
	}
	send(Event{Stage: "recursion", Kind: "start", Total: len(subs), Msg: fmt.Sprintf("subdominios de %d nombres", len(subs))})
	known := map[string]bool{}
	for _, a := range r.Assets {
		known[a.Name] = true
	}
	var out []string
	for i, sub := range subs {
		if ctx.Err() != nil {
			break
		}
		found, err := DNSGuess{Labels: recursionLabels, Resolver: res, QPS: l.DNSQPS}.Find(ctx, sub)
		var dnsErr *dnsUnreliableErr
		if errors.As(err, &dnsErr) {
			markDNSUnreliable(r, dnsErr.msg)
		}
		for _, f := range found {
			if n, err := NormalizeAsset(f.Name, r.Domain); err == nil && !known[n] {
				known[n] = true
				out = append(out, n)
			}
		}
		send(Event{Stage: "recursion", Kind: "progress", Done: i + 1, Total: len(subs), Msg: sub})
	}
	send(Event{Stage: "recursion", Kind: "done", Done: len(out), Total: len(subs), Msg: fmt.Sprintf("%d nombres nuevos", len(out))})
	return out
}

// cutLabel returns the part of name before ".domain" when it is a single label.
func cutLabel(name, domain string) (string, bool) {
	label, ok := strings.CutSuffix(name, "."+domain)
	if !ok || strings.Contains(label, ".") {
		return "", false
	}
	return label, true
}
