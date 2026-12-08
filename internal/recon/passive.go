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
	"strings"
	"time"
)

// fetchBody GETs one URL from a fixed https host, never following redirects
// off that host, and bounds the body size.
func fetchBody(ctx context.Context, client *http.Client, host, rawURL string, max int64) ([]byte, error) {
	return fetchBodyH(ctx, client, host, rawURL, max, nil)
}

// fetchBodyH is fetchBody with request headers (API keys). Keys never appear in errors.
func fetchBodyH(ctx context.Context, client *http.Client, host, rawURL string, max int64, headers map[string]string) ([]byte, error) {
	if client == nil {
		client = &http.Client{}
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
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, errors.New(host + ": " + clean(strings.ReplaceAll(err.Error(), rawURL, host), 120))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s HTTP %d", host, resp.StatusCode)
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

type recordResolver interface {
	LookupMX(context.Context, string) ([]*net.MX, error)
	LookupNS(context.Context, string) ([]*net.NS, error)
	LookupTXT(context.Context, string) ([]string, error)
}

// DNSRecords reads the domain's own MX, NS and SPF records for in-scope names.
type DNSRecords struct{ Resolver recordResolver }

func (DNSRecords) Name() string { return "Registros DNS (MX, NS, SPF)" }

func (p DNSRecords) Find(ctx context.Context, domain string) ([]Finding, error) {
	res := p.Resolver
	if res == nil {
		res = net.DefaultResolver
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
	return out, nil
}
