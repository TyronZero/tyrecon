package main

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/tyzero-security/tyrecon/internal/i18n"
	"github.com/tyzero-security/tyrecon/internal/recon"
	"golang.org/x/net/publicsuffix"
)

// parseTarget turns an IP, URL or hostname into the main (registrable) domain.
// An IP is only usable if its reverse DNS names a domain.
func parseTarget(input string, ptr func(context.Context, string) ([]string, error)) (string, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return "", errors.New(i18n.T("escriba una IP, una URL o un dominio"))
	}
	if !strings.Contains(s, "://") {
		s = "//" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return "", errors.New(i18n.T("objetivo no reconocido"))
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if ip, err := netip.ParseAddr(host); err == nil {
		return domainFromIP(ip, ptr)
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return "", errors.New(i18n.T("no es un dominio válido: ") + host)
	}
	return recon.NormalizeDomain(d)
}

func domainFromIP(ip netip.Addr, ptr func(context.Context, string) ([]string, error)) (string, error) {
	if !recon.IsPublicIP(ip) {
		return "", errors.New(i18n.T("la IP no es pública"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	names, _ := ptr(ctx, ip.String())
	for _, n := range names {
		if d, err := publicsuffix.EffectiveTLDPlusOne(strings.TrimSuffix(strings.ToLower(n), ".")); err == nil {
			if d, err = recon.NormalizeDomain(d); err == nil {
				return d, nil
			}
		}
	}
	return "", errors.New(i18n.T("la IP no tiene nombre inverso; indique el dominio principal"))
}

func systemPTR(ctx context.Context, ip string) ([]string, error) {
	return recon.StdResolver().LookupAddr(ctx, ip)
}

// targetPreview says what a target would become, without touching the network, so the console
// can answer while the user types. kind is "dominio", "url", "ip" or "" when nothing was typed.
type targetPreview struct {
	Domain, Kind, Err string
}

func previewTarget(input string) targetPreview {
	s := strings.TrimSpace(input)
	if s == "" {
		return targetPreview{}
	}
	kind := "dominio"
	if strings.Contains(s, "://") || strings.ContainsAny(s, "/?#") {
		kind = "url"
	}
	raw := s
	if !strings.Contains(raw, "://") {
		raw = "//" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return targetPreview{Kind: kind, Err: i18n.T("objetivo no reconocido")}
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if ip, err := netip.ParseAddr(host); err == nil {
		if !recon.IsPublicIP(ip) {
			return targetPreview{Kind: "ip", Err: i18n.T("la IP no es pública")}
		}
		return targetPreview{Kind: "ip"}
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return targetPreview{Kind: kind, Err: i18n.T("aún no es un dominio válido")}
	}
	if d, err = recon.NormalizeDomain(d); err != nil {
		return targetPreview{Kind: kind, Err: i18n.T("dominio no válido")}
	}
	return targetPreview{Domain: d, Kind: kind}
}
