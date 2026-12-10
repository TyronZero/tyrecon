package recon

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// Issue is a prioritized observation. Severity: alta, media, baja or info.
// Issues are leads to verify, never proof of a vulnerability.
type Issue struct {
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
}

var sevRank = map[string]int{"alta": 0, "media": 1, "baja": 2, "info": 3}

var (
	defaultRE = regexp.MustCompile(`(?i)welcome to nginx|apache2? (ubuntu |debian )?default page|iis windows server|default web site|test page for|it works!|index of /|congratulations|domain default page`)
	// eolRE matches banners of software versions that no longer get security fixes upstream.
	// Banners can be hidden or spoofed, and distributions backport fixes: treat as a lead.
	eolRE     = regexp.MustCompile(`(?i)Apache/2\.[0-3]\.|nginx/(0\.|1\.[0-9]\.|1\.1[0-9]\.)|PHP/[0-7]\.|Microsoft-IIS/[1-7]\.|OpenSSL/(0\.|1\.0)|Tomcat/[1-8]\.|lighttpd/1\.[0-3]\.|Jetty\(([0-8])\.|WordPress [1-5]\.|Drupal [1-7]|Joomla! [1-3]\.`)
	riskPorts = map[int]string{21: "FTP", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB", 1433: "MSSQL", 1521: "Oracle", 2375: "Docker API sin TLS",
		3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB"}
)

// panelSignature recognizes a tool by its title, Server header or technology hints.
// An empty name reports the matched text. Severity "media" is a panel; "baja" a service named by banner.
type panelSignature struct {
	name, field string // field: title, server or tech
	re          *regexp.Regexp
	severity    string
}

var panelSignatures = []panelSignature{
	{"", "title", regexp.MustCompile(`(?i)phpmyadmin|grafana|jenkins|kibana|webmin|cpanel|plesk|rabbitmq|portainer|adminer|sonarqube|gitlab|nexus repository|argo cd|kubernetes dashboard|prometheus|zabbix|nagios|swagger ui|airflow`), "media"},
	{"", "title", regexp.MustCompile(`(?i)\bn8n\b`), "media"},
	{"", "title", regexp.MustCompile(`(?i)minio (console|browser)`), "media"},
	{"Kong", "server", regexp.MustCompile(`(?i)^kong/\d`), "baja"},
	{"MinIO", "server", regexp.MustCompile(`(?i)^minio$`), "baja"},
}

// matchPanel returns the first signature that matches the page and the name to report.
func matchPanel(w WebCheck) (panelSignature, string, bool) {
	for _, s := range panelSignatures {
		v := map[string]string{"title": w.Title, "server": w.Server, "tech": strings.Join(w.Tech, " ")}[s.field]
		if m := s.re.FindString(v); m != "" {
			if s.name != "" {
				m = s.name
			}
			return s, m, true
		}
	}
	return panelSignature{}, "", false
}

func addIssue(list *[]Issue, sev, title, detail string) {
	*list = append(*list, Issue{sev, title, detail})
}

// analyze derives providers and issues from what the scan observed. It is pure:
// it makes no requests.
func analyze(r *Result, now time.Time) {
	byIP := map[string]IPInfo{}
	for _, ip := range r.IPInfo {
		byIP[ip.IP] = ip
	}
	for i := range r.Assets {
		a := &r.Assets[i]
		a.Issues = nil
		a.Provider = providerOf(a, byIP)
		svc, hasSvc := takeoverService(a.CNAMEs)
		if a.Status == "sin_resolucion" && len(a.CNAMEs) > 0 {
			if hasSvc {
				addIssue(&a.Issues, "alta", "Posible takeover: CNAME colgante hacia "+svc.service, "CNAME → "+strings.Join(a.CNAMEs, " → ")+" y el destino no resuelve; verifique si el recurso se puede reclamar")
			} else {
				addIssue(&a.Issues, "media", "CNAME colgante", "CNAME → "+strings.Join(a.CNAMEs, " → ")+" sin resolución; limpie el registro DNS")
			}
		}
		if a.Status == "wildcard" {
			continue // the wildcard answers for every name; its web answers say nothing about this one
		}
		for _, w := range a.Web {
			if w.Error != "" {
				continue
			}
			unverified := w.Scheme == "https" && w.CertError != ""
			severity := func(normal string) string {
				if unverified {
					return "info"
				}
				return normal
			}
			diagnostic := func(detail string) string {
				if unverified {
					return detail + "; contenido TLS no verificado"
				}
				return detail
			}
			if w.TakeoverHint != "" && hasSvc && svc.service == w.TakeoverHint {
				title := "Posible takeover en " + w.TakeoverHint
				if unverified {
					title = "Aviso de recurso sin reclamar en " + w.TakeoverHint
				}
				addIssue(&a.Issues, severity("alta"), title, diagnostic(fmt.Sprintf("la página de %s:%d muestra el aviso de recurso sin reclamar", a.Name, port(w))))
			}
			if w.Scheme == "https" {
				switch {
				case !w.CertNotAfter.IsZero() && w.CertNotAfter.Before(now):
					addIssue(&a.Issues, "alta", "Certificado caducado", "venció el "+w.CertNotAfter.Format("2006-01-02"))
				case !w.CertNotAfter.IsZero() && w.CertNotAfter.Before(now.AddDate(0, 0, 14)):
					addIssue(&a.Issues, "media", "Certificado próximo a caducar", "vence el "+w.CertNotAfter.Format("2006-01-02"))
				}
				if w.CertError != "" {
					addIssue(&a.Issues, "media", "Certificado no confiable", w.CertError)
				}
			}
			if !isDefaultPort(w) {
				addIssue(&a.Issues, "info", fmt.Sprintf("Servicio web en el puerto %d", w.Port), diagnostic(fmt.Sprintf("HTTP %d %s", w.StatusCode, w.Title)))
			}
			if m := eolRE.FindString(strings.Join(append([]string{w.Server}, w.Tech...), " ")); m != "" {
				addIssue(&a.Issues, severity("media"), "Software de versión antigua: "+m, diagnostic("según el banner de "+a.Name+"; verifique la versión real y sus parches"))
			}
			s, m, ok := matchPanel(w)
			if ok {
				title := "Panel o herramienta expuesta: "
				if s.severity == "baja" {
					title = "Servicio identificado por banner: "
				}
				addIssue(&a.Issues, severity(s.severity), title+m, diagnostic(fmt.Sprintf("%s:%d responde HTTP %d", a.Name, port(w), w.StatusCode)))
			}
			if defaultRE.MatchString(w.Title) && !(ok && s.field == "title") {
				addIssue(&a.Issues, severity("baja"), "Página por defecto del servidor", diagnostic(w.Title))
			}
		}
		if w, ok := PrimaryWeb(a.Web); ok && w.Scheme == "https" && w.StatusCode < 400 && len(w.MissingHeaders) > 0 {
			sev, detail := "baja", strings.Join(w.MissingHeaders, ", ")
			if w.CertError != "" {
				sev, detail = "info", detail+"; contenido TLS no verificado"
			}
			addIssue(&a.Issues, sev, "Faltan cabeceras de seguridad", detail)
		}
		sort.SliceStable(a.Issues, func(x, y int) bool { return sevRank[a.Issues[x].Severity] < sevRank[a.Issues[y].Severity] })
		a.Risk = 0
		for _, is := range a.Issues {
			a.Risk += map[string]int{"alta": 10, "media": 4, "baja": 1}[is.Severity]
		}
	}
	for _, ip := range r.IPInfo {
		confirmed, unconfirmed := 0, 0
		for _, p := range ip.OpenPorts {
			name, risky := riskPorts[p]
			if !risky {
				continue
			}
			where := fmt.Sprintf("%s expuesto (%s:%d)", name, ip.IP, p)
			switch ev, ok := ip.Verified[p]; {
			case ok:
				confirmed++
				addIssue(&r.Issues, "alta", where, "confirmado por banner: "+ev)
			case slices.Contains(ip.BannerUnchecked, p):
				addIssue(&r.Issues, "baja", fmt.Sprintf("%s abierto sin comprobar el servicio (%s:%d)", name, ip.IP, p), "se perdió la conexión al verificar el banner; repita el escaneo para confirmarlo")
			case ip.CatchAll || ip.CatchAllUnknown:
				why := "la IP acepta conexiones en cualquier puerto y el servicio no respondió como " + name
				if !ip.CatchAll {
					why = "se perdió la conexión al comprobar si la IP acepta todo y el servicio no respondió como " + name + "; repita el escaneo"
				}
				unconfirmed++
				addIssue(&r.Issues, "baja", fmt.Sprintf("%s abierto sin confirmar (%s:%d)", name, ip.IP, p), why)
			default:
				addIssue(&r.Issues, "alta", where, "puerto abierto a Internet en una IP que no es de CDN o nube")
			}
		}
		if !ip.CatchAll && len(ip.OpenPorts) >= tarpitMin {
			addIssue(&r.Issues, "media", fmt.Sprintf("IP %s tiene %d puertos abiertos de %d escaneados; posible firewall/proxy transparente o host muy expuesto, verifique con banner", ip.IP, len(ip.OpenPorts), len(scanPorts)), "")
		}
		if ip.CatchAll {
			addIssue(&r.Issues, "media", fmt.Sprintf("IP %s acepta conexiones en puertos que no deberían estar abiertos (firewall/proxy transparente)", ip.IP),
				fmt.Sprintf("%d confirmados, %d sin confirmar", confirmed, unconfirmed))
		}
	}
	for _, a := range r.Assets {
		for _, e := range a.Evidence {
			if e.Source == "axfr" || strings.HasPrefix(e.Reference, "AXFR abierto") {
				addIssue(&r.Issues, "alta", "Transferencia de zona (AXFR) permitida", e.Reference)
				break
			}
		}
	}
	sort.SliceStable(r.Issues, func(x, y int) bool { return sevRank[r.Issues[x].Severity] < sevRank[r.Issues[y].Severity] })
}

func port(w WebCheck) int {
	if w.Port != 0 {
		return w.Port
	}
	if w.Scheme == "http" {
		return 80
	}
	return 443
}
func isDefaultPort(w WebCheck) bool { return w.Port == 0 || w.Port == 80 || w.Port == 443 }

// providerOf names the CDN or platform serving the asset from CNAMEs, headers and IP ranges.
func providerOf(a *Asset, byIP map[string]IPInfo) string {
	for _, c := range a.CNAMEs {
		if p := providerFromName(c); p != "" {
			return p
		}
	}
	for _, w := range a.Web {
		if w.CertError == "" && strings.EqualFold(w.Server, "cloudflare") {
			return "Cloudflare"
		}
	}
	for _, s := range a.IPs {
		if ip, err := netip.ParseAddr(s); err == nil && inCloudflare(ip) {
			return "Cloudflare"
		}
		if info, ok := byIP[s]; ok && info.Provider != "" {
			return info.Provider
		}
	}
	return ""
}

// mailIssues checks SPF and DMARC of the domain itself.
func mailIssues(ctx context.Context, res Resolver, domain string) []Issue {
	t, ok := res.(interface {
		LookupTXT(context.Context, string) ([]string, error)
	})
	if !ok {
		return nil
	}
	var out []Issue
	txt, err := t.LookupTXT(ctx, domain)
	if err != nil && ctx.Err() != nil {
		return nil
	}
	spf := ""
	for _, v := range txt {
		if strings.HasPrefix(strings.ToLower(v), "v=spf1") {
			spf = strings.ToLower(v)
		}
	}
	switch {
	case spf == "":
		addIssue(&out, "media", "Sin registro SPF", domain+" no publica SPF: cualquiera puede suplantar su correo con más facilidad")
	case strings.Contains(spf, "+all") || strings.HasSuffix(spf, " ?all"):
		addIssue(&out, "alta", "SPF permisivo", spf)
	case strings.HasSuffix(spf, "~all"):
		addIssue(&out, "baja", "SPF con ~all (softfail)", "considere -all si todos los remitentes están listados")
	}
	dm, err := t.LookupTXT(ctx, "_dmarc."+domain)
	policy := ""
	for _, v := range dm {
		if strings.HasPrefix(strings.ToLower(v), "v=dmarc1") {
			policy = strings.ToLower(v)
		}
	}
	switch {
	case policy == "" && (err == nil || !isTimeout(ctx)):
		addIssue(&out, "media", "Sin registro DMARC", "_dmarc."+domain+" no existe")
	case strings.Contains(policy, "p=none"):
		addIssue(&out, "baja", "DMARC en modo p=none", "solo monitorea; no bloquea la suplantación")
	}
	return out
}

func isTimeout(ctx context.Context) bool { return ctx.Err() != nil }
