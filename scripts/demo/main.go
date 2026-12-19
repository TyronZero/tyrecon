// Command demo writes a sample report from invented data, so the layout can be shown without
// scanning anything. Every name is under example.com and every address is a documentation range
// (RFC 5737, RFC 3849). Usage: go run ./scripts/demo OUTPUT_DIR
package main

import (
	"fmt"
	"os"
	"time"

	"github.com/tyzero-security/tyrecon/internal/recon"
	"github.com/tyzero-security/tyrecon/internal/report"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "uso: go run ./scripts/demo CARPETA_SALIDA")
		os.Exit(2)
	}
	at := time.Date(2026, 12, 7, 15, 30, 0, 0, time.UTC)
	ev := func(src, ref string) []recon.Evidence {
		return []recon.Evidence{{Source: src, Reference: ref, ObservedAt: at}}
	}
	web := func(code int, title, server string, extra ...recon.WebCheck) []recon.WebCheck {
		return append([]recon.WebCheck{{Scheme: "https", Port: 443, StatusCode: code, Title: title, Server: server, TLSVersion: "TLS 1.3", CertIssuer: "Demo CA", CertNotAfter: at.AddDate(0, 2, 0)}}, extra...)
	}
	assets := []recon.Asset{
		{Name: "www.example.com", Status: "confirmado", Sources: []string{"crt.sh", "urlscan.io"}, Evidence: ev("crt.sh", "certificado 1001"), IPs: []string{"198.51.100.10"}, Provider: "CDN", Web: web(200, "Inicio", "nginx")},
		{Name: "api.example.com", Status: "confirmado", Sources: []string{"crt.sh", "Wayback Machine"}, Evidence: ev("crt.sh", "certificado 1002"), IPs: []string{"198.51.100.20"}, Web: web(401, "Acceso requerido", "nginx/1.18.0")},
		{Name: "blog.example.com", Status: "confirmado", Sources: []string{"CertSpotter"}, Evidence: ev("CertSpotter", "certificado 1003"), IPs: []string{"198.51.100.30"}, Web: web(200, "Blog", "Apache/2.4.29")},
		{Name: "mail.example.com", Status: "confirmado", Sources: []string{"DNS", "HackerTarget"}, Evidence: ev("DNS", "MX"), IPs: []string{"203.0.113.25"}},
		{Name: "dev.example.com", Status: "confirmado", Sources: []string{"urlscan.io"}, Evidence: ev("urlscan.io", "escaneo histórico"), IPs: []string{"198.51.100.40"}, Web: web(200, "Entorno de desarrollo", "Apache/2.2.15")},
		{Name: "staging.example.com", Status: "confirmado", Sources: []string{"crt.sh"}, Evidence: ev("crt.sh", "certificado 1004"), IPs: []string{"198.51.100.41"}, Web: web(403, "Prohibido", "nginx")},
		{Name: "admin.example.com", Status: "confirmado", Sources: []string{"permutaciones"}, Evidence: ev("permutaciones", "admin"), IPs: []string{"198.51.100.50"}, Web: web(200, "Panel de administración", "nginx")},
		{Name: "files.example.com", Status: "confirmado", Sources: []string{"Wayback Machine"}, Evidence: ev("Wayback Machine", "captura 2024"), IPs: []string{"198.51.100.60"}, Web: web(200, "Index of /", "nginx")},
		{Name: "shop.example.com", Status: "confirmado", Sources: []string{"crt.sh", "urlscan.io"}, Evidence: ev("crt.sh", "certificado 1005"), IPs: []string{"2001:db8::10"}, Web: web(302, "", "cloudflare")},
		{Name: "old.example.com", Status: "sin_resolucion", Sources: []string{"Wayback Machine"}, Evidence: ev("Wayback Machine", "captura 2019"), CNAMEs: []string{"old-site.demo-hosting.example"}},
		{Name: "promo.example.com", Status: "sin_resolucion", Sources: []string{"crt.sh"}, Evidence: ev("crt.sh", "certificado 1006"), CNAMEs: []string{"promo.pages.example.net"}},
		{Name: "vpn.example.com", Status: "confirmado", Sources: []string{"HackerTarget"}, Evidence: ev("HackerTarget", "A"), IPs: []string{"203.0.113.77"}},
		{Name: "status.example.com", Status: "candidato", Sources: []string{"urlscan.io"}, Evidence: ev("urlscan.io", "escaneo histórico")},
		{Name: "beta.example.com", Status: "candidato", Sources: []string{"CertSpotter"}, Evidence: ev("CertSpotter", "certificado 1007")},
	}
	issue := func(i int, sev, title, detail string) {
		assets[i].Issues = append(assets[i].Issues, recon.Issue{Severity: sev, Title: title, Detail: detail})
	}
	issue(1, "baja", "Software con versión visible", "Server: nginx/1.18.0")
	issue(2, "media", "Posible software al final de su vida útil", "Apache/2.4.29 (pista por la cabecera, no una prueba)")
	issue(4, "alta", "Software al final de su vida útil", "Apache/2.2.15 (versión sin soporte)")
	issue(4, "media", "Entorno de desarrollo expuesto", "Título: Entorno de desarrollo")
	issue(6, "alta", "Panel de administración accesible", "HTTP 200 en el nombre admin.example.com")
	issue(7, "media", "Listado de directorios abierto", "El título coincide con «Index of /»")
	issue(9, "alta", "Posible toma de control de subdominio", "CNAME a un recurso de alojamiento que ya no existe")
	issue(10, "media", "CNAME hacia un servicio externo sin comprobar", "promo.pages.example.net")
	for i := range assets {
		for _, is := range assets[i].Issues {
			assets[i].Risk += map[string]int{"alta": 10, "media": 4, "baja": 1}[is.Severity]
		}
	}
	r := recon.Result{
		SchemaVersion: "1.0", ID: "demo0000demo0000", EngineVersion: recon.Version, Creator: recon.Creator,
		Domain: "example.com", Profile: "standard", Status: "completo", StartedAt: at, FinishedAt: at.Add(3 * time.Minute),
		Assets: assets,
		Coverage: []recon.Coverage{
			{Source: "crt.sh", Status: "ok", Count: 6}, {Source: "CertSpotter", Status: "ok", Count: 3},
			{Source: "urlscan.io", Status: "ok", Count: 5}, {Source: "HackerTarget", Status: "ok", Count: 2},
			{Source: "Wayback Machine", Status: "parcial", Count: 4, Error: "histórico truncado"},
			{Source: "Permutaciones", Status: "ok", Count: 1},
		},
		IPInfo: []recon.IPInfo{
			{IP: "198.51.100.10", PTR: "edge-10.demo-cdn.example", Provider: "CDN", Shared: true, OpenPorts: []int{80, 443}},
			{IP: "198.51.100.40", PTR: "dev.example.com", Provider: "", OpenPorts: []int{22, 80, 443, 8080}},
			{IP: "198.51.100.50", PTR: "", Provider: "", OpenPorts: []int{443, 8443}},
			{IP: "203.0.113.25", PTR: "mail.example.com", Provider: "", OpenPorts: []int{25, 587, 993}},
			{IP: "203.0.113.77", PTR: "vpn.example.com", Provider: "", OpenPorts: []int{443, 1194}},
			{IP: "2001:db8::10", PTR: "", Provider: "CDN", Shared: true},
		},
		Issues: []recon.Issue{
			{Severity: "media", Title: "DMARC con política p=none", Detail: "Los correos falsificados no se rechazan"},
			{Severity: "baja", Title: "SPF permisivo (~all)", Detail: "Falla suave: los mensajes no autorizados se marcan, no se descartan"},
		},
		Limitations: []string{"Datos de demostración inventados: no son hallazgos reales.", "Fuente Wayback Machine: histórico truncado"},
	}
	opt := report.Options{Company: "Example Organization", Owner: "Demo", Classification: "Demostración pública de laboratorio",
		HasPrevious: true, NewNames: []string{"beta.example.com", "promo.example.com"}, GoneNames: []string{"legacy.example.com"}}
	dir, err := report.Generate(os.Args[1], r, opt)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(dir)
}
