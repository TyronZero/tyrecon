package recon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Wayback lists hosts the Internet Archive saw under the domain (no key needed).
type Wayback struct{ Client *http.Client }

func (Wayback) Name() string { return "Wayback Machine (histórico web)" }

func (p Wayback) Find(ctx context.Context, domain string) ([]Finding, error) {
	root, err := NormalizeDomain(domain)
	if err != nil || root != domain {
		return nil, errors.New("dominio inválido para Wayback")
	}
	client := p.Client
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	q := url.Values{"url": {"*." + domain}, "fl": {"original"}, "collapse": {"urlkey"}, "limit": {"100000"}}
	body, err := fetchBody(ctx, client, "web.archive.org", "https://web.archive.org/cdx/search/cdx?"+q.Encode(), 48<<20)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, h := range harvestHosts(string(body), domain) {
		out = append(out, Finding{Name: h, Reference: "URL archivada en web.archive.org"})
	}
	return out, nil
}

// keyed is a third-party source that needs an API key, read from the environment.
type keyed struct {
	label, env, host string
	url              func(domain, key string) string
	header           func(key string) map[string]string
	parse            func(body []byte, domain string) []string
}

type KeyedSource struct {
	keyed
	Key    string
	Client *http.Client
}

func (k KeyedSource) Name() string { return k.label }

func (k KeyedSource) Find(ctx context.Context, domain string) ([]Finding, error) {
	root, err := NormalizeDomain(domain)
	if err != nil || root != domain {
		return nil, errors.New("dominio inválido")
	}
	client := k.Client
	if client == nil {
		client = &http.Client{Timeout: 45 * time.Second}
	}
	var hdr map[string]string
	if k.header != nil {
		hdr = k.header(k.Key)
	}
	body, err := fetchBodyH(ctx, client, k.host, k.url(domain, k.Key), 16<<20, hdr)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, n := range k.parse(body, domain) {
		out = append(out, Finding{Name: n, Reference: "API de " + k.label})
	}
	return out, nil
}

func labelsToNames(labels []string, domain string) []string {
	var out []string
	for _, l := range labels {
		if l = strings.TrimSpace(l); l != "" && l != "*" {
			out = append(out, l+"."+domain)
		}
	}
	return out
}

var keyedDefs = []keyed{
	{"VirusTotal", "TYRECON_VIRUSTOTAL_KEY", "www.virustotal.com",
		func(d, _ string) string {
			return "https://www.virustotal.com/api/v3/domains/" + d + "/subdomains?limit=40"
		},
		func(k string) map[string]string { return map[string]string{"x-apikey": k} },
		func(b []byte, d string) []string {
			var v struct {
				Data []struct {
					ID string `json:"id"`
				} `json:"data"`
			}
			var out []string
			if json.Unmarshal(b, &v) == nil {
				for _, x := range v.Data {
					out = append(out, x.ID)
				}
			}
			return out
		}},
	{"SecurityTrails", "TYRECON_SECURITYTRAILS_KEY", "api.securitytrails.com",
		func(d, _ string) string {
			return "https://api.securitytrails.com/v1/domain/" + d + "/subdomains?children_only=false&include_inactive=true"
		},
		func(k string) map[string]string { return map[string]string{"APIKEY": k} },
		func(b []byte, d string) []string {
			var v struct{ Subdomains []string }
			_ = json.Unmarshal(b, &v)
			return labelsToNames(v.Subdomains, d)
		}},
	{"Chaos (ProjectDiscovery)", "TYRECON_CHAOS_KEY", "dns.projectdiscovery.io",
		func(d, _ string) string { return "https://dns.projectdiscovery.io/dns/" + d + "/subdomains" },
		func(k string) map[string]string { return map[string]string{"Authorization": k} },
		func(b []byte, d string) []string {
			var v struct{ Subdomains []string }
			_ = json.Unmarshal(b, &v)
			return labelsToNames(v.Subdomains, d)
		}},
	{"Shodan", "TYRECON_SHODAN_KEY", "api.shodan.io",
		func(d, k string) string {
			return "https://api.shodan.io/dns/domain/" + d + "?key=" + url.QueryEscape(k)
		},
		nil,
		func(b []byte, d string) []string {
			var v struct{ Subdomains []string }
			_ = json.Unmarshal(b, &v)
			return labelsToNames(v.Subdomains, d)
		}},
}

// KeyedSources returns the key based sources whose environment variable is set.
func KeyedSources() []Provider {
	var out []Provider
	for _, d := range keyedDefs {
		if k := strings.TrimSpace(os.Getenv(d.env)); k != "" {
			out = append(out, KeyedSource{keyed: d, Key: k})
		}
	}
	return out
}

// KeyedSourceVars lists the environment variables that enable key based sources.
func KeyedSourceVars() []string {
	var v []string
	for _, d := range keyedDefs {
		v = append(v, fmt.Sprintf("%s (%s)", d.env, d.label))
	}
	return v
}
