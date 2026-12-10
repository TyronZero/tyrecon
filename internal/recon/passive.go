package recon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// fetchBody GETs one URL from a fixed https host, never following redirects
// off that host, and bounds the body size.
func fetchBody(ctx context.Context, client *http.Client, host, rawURL string, max int64) ([]byte, error) {
	return fetchBodyH(ctx, client, host, rawURL, max, nil)
}

// fetchBodyH is fetchBody with request headers (API keys). Keys never appear in errors.
func fetchBodyH(ctx context.Context, client *http.Client, host, rawURL string, max int64, headers map[string]string) ([]byte, error) {
	return withSourceRetry(ctx, func() ([]byte, error) { return fetchBodyOnce(ctx, client, host, rawURL, max, headers) })
}

// httpStatusError is a non-200 answer of a source; its code decides whether it is worth asking again.
type httpStatusError struct {
	msg  string
	code int
}

func (e *httpStatusError) Error() string { return e.msg }

// sourceRetryDelay is the first wait before asking a source again; it doubles on each retry.
var sourceRetryDelay = 2 * time.Second

// withSourceRetry asks a source up to three times when it answers with an overload or rate-limit status
// (429, 498, 502, 503, 504): one slow public source must not drop its whole coverage from the report.
func withSourceRetry(ctx context.Context, fn func() ([]byte, error)) ([]byte, error) {
	for i := 0; ; i++ {
		body, err := fn()
		var he *httpStatusError
		if err == nil || i >= 2 || ctx.Err() != nil || !errors.As(err, &he) || !slices.Contains([]int{429, 498, 502, 503, 504}, he.code) {
			return body, err
		}
		select {
		case <-ctx.Done():
			return body, err
		case <-time.After(sourceRetryDelay << i):
		}
	}
}

func fetchBodyOnce(ctx context.Context, client *http.Client, host, rawURL string, max int64, headers map[string]string) ([]byte, error) {
	if client == nil {
		client = &http.Client{}
		if dnsServersOverride() != nil { // source hosts are resolved by the user's resolvers too
			tr := http.DefaultTransport.(*http.Transport).Clone()
			tr.DialContext = (&net.Dialer{Timeout: 30 * time.Second, Resolver: stdResolver()}).DialContext
			client.Transport = tr
		}
	}
	c := *client
	if c.Timeout == 0 {
		c.Timeout = 20 * time.Second
	}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || req.URL.Hostname() != host || len(via) > 3 {
			return errors.New("redirección no autorizada")
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "tyrecon/"+Version) // public sources throttle anonymous default clients first
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, errors.New(host + ": " + clean(strings.ReplaceAll(err.Error(), rawURL, host), 120))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &httpStatusError{fmt.Sprintf("%s HTTP %d", host, resp.StatusCode), resp.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > max {
		return nil, fmt.Errorf("respuesta de %s excesiva", host)
	}
	return body, nil
}

// CertSpotter reads certificate transparency issuances (anonymous API).
type CertSpotter struct{ Client *http.Client }

func (CertSpotter) Name() string { return "CertSpotter (histórico CT)" }

func (p CertSpotter) Find(ctx context.Context, domain string) ([]Finding, error) {
	root, err := NormalizeDomain(domain)
	if err != nil || root != domain {
		return nil, errors.New("dominio inválido para CertSpotter")
	}
	const maxPages = 5
	var out []Finding
	after := ""
	for page := 0; page < maxPages; page++ {
		q := url.Values{"domain": {domain}, "include_subdomains": {"true"}, "expand": {"dns_names"}}
		if after != "" {
			q.Set("after", after)
		}
		body, err := fetchBody(ctx, p.Client, "api.certspotter.com", "https://api.certspotter.com/v1/issuances?"+q.Encode(), 8<<20)
		if err != nil {
			return out, err
		}
		var rows []struct {
			ID       string   `json:"id"`
			DNSNames []string `json:"dns_names"`
		}
		if err := json.Unmarshal(body, &rows); err != nil {
			return out, err
		}
		if len(rows) == 0 {
			return out, nil
		}
		for _, row := range rows {
			for _, n := range row.DNSNames {
				if name, ok := scopedName(n, domain); ok {
					out = append(out, Finding{name, "certspotter:" + clean(row.ID, 24)})
				}
			}
		}
		after = rows[len(rows)-1].ID
	}
	return out, fmt.Errorf("CertSpotter: histórico truncado a %d páginas", maxPages)
}

// scopedName normalizes a certificate/DNS name; "*.x.dom" becomes "x.dom".
func scopedName(n, domain string) (string, bool) {
	n = strings.TrimPrefix(strings.TrimSpace(n), "*.")
	name, err := NormalizeAsset(n, domain)
	return name, err == nil
}

// HackerTarget reads its anonymous host search ("name,ip" lines, small daily quota).
type HackerTarget struct{ Client *http.Client }

func (HackerTarget) Name() string { return "HackerTarget (DNS pasivo)" }

func (p HackerTarget) Find(ctx context.Context, domain string) ([]Finding, error) {
	root, err := NormalizeDomain(domain)
	if err != nil || root != domain {
		return nil, errors.New("dominio inválido para HackerTarget")
	}
	body, err := fetchBody(ctx, p.Client, "api.hackertarget.com", "https://api.hackertarget.com/hostsearch/?q="+url.QueryEscape(domain), 4<<20)
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(string(body))
	if strings.HasPrefix(strings.ToLower(text), "error") || strings.Contains(text, "API count exceeded") {
		return nil, errors.New("HackerTarget: " + clean(text, 80))
	}
	var out []Finding
	for _, line := range strings.Split(text, "\n") {
		host, _, _ := strings.Cut(line, ",")
		if name, ok := scopedName(host, domain); ok {
			out = append(out, Finding{name, "hackertarget:hostsearch"})
		}
	}
	return out, nil
}

// RapidDNS is a no-key passive DNS source read from its HTML page: a backup for when crt.sh or HackerTarget
// are down. Its names are only candidates, like every other source; DNS validation decides.
type RapidDNS struct{ Client *http.Client }

func (RapidDNS) Name() string { return "RapidDNS (DNS pasivo)" }

func (p RapidDNS) Find(ctx context.Context, domain string) ([]Finding, error) {
	root, err := NormalizeDomain(domain)
	if err != nil || root != domain {
		return nil, errors.New("dominio inválido para RapidDNS")
	}
	body, err := fetchBody(ctx, p.Client, "rapiddns.io", "https://rapiddns.io/subdomain/"+url.PathEscape(domain)+"?full=1", 8<<20)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, h := range harvestHosts(string(body), domain) {
		out = append(out, Finding{Name: h, Reference: "rapiddns:subdomain"})
	}
	return out, nil
}

type recordResolver interface {
	LookupMX(context.Context, string) ([]*net.MX, error)
	LookupNS(context.Context, string) ([]*net.NS, error)
	LookupTXT(context.Context, string) ([]string, error)
}

// DNSRecords reads the domain's own MX, NS and SPF records for in-scope names.
type DNSRecords struct {
	Resolver recordResolver
	// apexNX tells whether the apex answers NXDOMAIN; nil uses apexNXDOMAIN. Tests replace it.
	apexNX func(context.Context, string) (bool, error)
}

func (DNSRecords) Name() string { return "Registros DNS (MX, NS, SPF)" }

func (p DNSRecords) Find(ctx context.Context, domain string) ([]Finding, error) {
	res := p.Resolver
	if res == nil {
		res = stdResolver()
	}
	var out []Finding
	var errs []error
	add := func(host, ref string) {
		if name, ok := scopedName(host, domain); ok {
			out = append(out, Finding{name, ref})
		}
	}
	lookup := func(err error) {
		var dnsErr *net.DNSError
		if err != nil && !(errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
			errs = append(errs, err)
		}
	}
	qctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	mx, err := res.LookupMX(qctx, domain)
	lookup(err)
	for _, r := range mx {
		add(strings.TrimSuffix(r.Host, "."), "dns:MX")
	}
	ns, err := res.LookupNS(qctx, domain)
	lookup(err)
	for _, r := range ns {
		add(strings.TrimSuffix(r.Host, "."), "dns:NS")
	}
	txt, err := res.LookupTXT(qctx, domain)
	lookup(err)
	for _, t := range txt {
		if !strings.HasPrefix(strings.ToLower(t), "v=spf1") {
			continue
		}
		for _, term := range strings.Fields(t) {
			for _, prefix := range []string{"include:", "a:", "mx:", "redirect=", "exists:"} {
				if v, ok := strings.CutPrefix(strings.ToLower(term), prefix); ok {
					add(v, "dns:SPF")
				}
			}
		}
	}
	if len(out) == 0 && len(errs) > 0 {
		return nil, errs[0]
	}
	// MX, NS and TXT came back empty (Go reports NXDOMAIN and NODATA alike): only an NXDOMAIN
	// answer for the apex itself proves the name does not exist. A host with just an A record is fine.
	if len(mx)+len(ns)+len(txt) == 0 {
		apex := p.apexNX
		if apex == nil {
			apex = apexNXDOMAIN
		}
		if nx, err := apex(ctx, domain); err == nil && nx {
			return nil, errNoDNSRecords
		}
	}
	return out, nil
}

// apexNXDOMAIN decides, from response codes of direct apex A queries, whether the name does not exist.
// The machine's own resolver (the one MX/NS/TXT used) goes first, because under a VPN or split-horizon
// DNS a public resolver may say NXDOMAIN for a name that resolves internally.
func apexNXDOMAIN(ctx context.Context, domain string) (bool, error) {
	sys := systemServers()
	var pub []string
	for _, s := range publicBackups {
		if dnsServersOverride() == nil && !slices.Contains(sys, s) {
			pub = append(pub, s)
		}
	}
	return apexRcode(ctx, sys[:min(len(sys), 2)], pub[:min(len(pub), 2)], domain)
}

type apexAnswer int

const (
	apexUnknown apexAnswer = iota // timeout, SERVFAIL, refused: no verdict
	apexNX
	apexExists // NOERROR, with or without records
)

// askApex returns the first verdict among servers (a dead one is skipped).
func askApex(ctx context.Context, servers []string, domain string) apexAnswer {
	for _, s := range servers {
		m, err := rawQuery(ctx, s, domain, dnsmessage.TypeA)
		switch {
		case err != nil:
		case m.RCode == dnsmessage.RCodeNameError:
			return apexNX
		case m.RCode == dnsmessage.RCodeSuccess:
			return apexExists
		}
	}
	return apexUnknown
}

// apexRcode says true (NXDOMAIN) only when no resolver says the name exists and the answers agree:
// the system resolver gives NXDOMAIN or is silent, and the public ones give NXDOMAIN (both of them when
// the system one is silent). Any NOERROR, or a conflict between resolvers, or silence, is no verdict.
func apexRcode(ctx context.Context, system, public []string, domain string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	sysAns := askApex(ctx, system, domain)
	if sysAns == apexExists {
		return false, nil
	}
	nx := 0
	for _, s := range public {
		switch askApex(ctx, []string{s}, domain) {
		case apexExists:
			return false, nil // conflict between resolvers
		case apexNX:
			nx++
		}
	}
	if sysAns == apexNX || nx >= 2 { // sysAns is apexUnknown otherwise
		return true, nil
	}
	return false, errors.New("sin veredicto")
}

// errNoDNSRecords marks a root domain whose apex answers NXDOMAIN; Run turns it into a
// "check the spelling" warning when no source found anything either.
var errNoDNSRecords = errors.New("el dominio no tiene registros DNS")
