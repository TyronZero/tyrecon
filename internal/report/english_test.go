package report

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tyzero-security/tyrecon/internal/i18n"
	"github.com/tyzero-security/tyrecon/internal/recon"
)

// A scan with every kind of text the engine writes: findings, limitations, source names, statuses, changes.
func englishFixture() recon.Result {
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	return recon.Result{ID: "e1", Domain: "example.com", Profile: "standard", Status: "completo con avisos", StartedAt: t0, FinishedAt: t0.Add(time.Minute),
		Coverage: []recon.Coverage{
			{Source: "crt.sh (histórico CT)", Status: "fallida", Error: "HTTP 502 (se usaron 4 nombres de la caché del 2026-12-03, no son de hoy)"},
			{Source: "Wayback Machine (histórico web)", Status: "completada", Count: 3}, {Source: "DNS común (autorizado)", Status: "completada", Count: 2}},
		Limitations: []string{
			"El dominio example.com ya no tiene registros DNS; los 12 activos proceden de fuentes históricas y pueden no existir hoy.",
			"Fuente crt.sh (histórico CT): HTTP 502 (se usaron 4 nombres de la caché del 2026-12-03, no son de hoy)",
			"Web: 3 comprobaciones sin respuesta (puerto cerrado, tiempo agotado o certificado no válido); detalle en cada activo"},
		Issues: []recon.Issue{
			{Severity: "alta", Title: "FTP expuesto (203.0.113.7:21)", Detail: "puerto abierto a Internet en una IP que no es de CDN o nube"},
			{Severity: "alta", Title: "PostgreSQL expuesto (203.0.113.7:5432)", Detail: "confirmado por banner: PostgreSQL SSLRequest=N"},
			{Severity: "baja", Title: "SPF con ~all (softfail)", Detail: "considere -all si todos los remitentes están listados"},
			{Severity: "media", Title: "Sin registro DMARC", Detail: "_dmarc.example.com no existe"}},
		Assets: []recon.Asset{{Name: "a.example.com", Status: "confirmado", IPs: []string{"203.0.113.7"}, Sources: []string{"crt.sh (histórico CT)"},
			Issues: []recon.Issue{{Severity: "info", Title: "Servicio web en el puerto 8080", Detail: "HTTP 200 Panel"},
				{Severity: "media", Title: "Software de versión antigua: nginx/1.10.", Detail: "según el banner de a.example.com; verifique la versión real y sus parches"}},
			Web: []recon.WebCheck{{Scheme: "https", Port: 443, StatusCode: 200, Title: "Home"}}}},
		IPInfo: []recon.IPInfo{{IP: "203.0.113.7"}}}
}

// Spanish words that must not appear in an English report. Titles of scanned pages are data and are not used here.
var spanishLeft = regexp.MustCompile(`[áéíóúñ¿¡]|(?i)\b(hallazgos?|activos?|estado|fuentes?|dominio|expuesto|puerto|histórico|comprobaciones|respuesta|según|nombres|sin|escaneo|informe)\b`)

func TestEnglishReportHasNoSpanishText(t *testing.T) {
	i18n.Set(i18n.EN)
	t.Cleanup(func() { i18n.Set(i18n.ES) })
	r := englishFixture()
	o := Options{HasPrevious: false, Owner: "No indicado"}
	h, err := htmlData(r, o)
	if err != nil {
		t.Fatal(err)
	}
	styleFree := regexp.MustCompile(`(?s)<style>.*?</style>|<script>.*?</script>`).ReplaceAllString(string(h), "")
	// the status filter values are identifiers of the stored data, kept as they are
	styleFree = regexp.MustCompile(`value="[a-z_]*"|data-id="[a-z_]*"`).ReplaceAllString(styleFree, "")
	for name, s := range map[string]string{"html": styleFree, "markdown": markdown(r, o)} {
		if !strings.Contains(s, "Reconnaissance report") {
			t.Errorf("%s: the title is not in English", name)
		}
		for _, m := range spanishLeft.FindAllString(s, -1) {
			t.Errorf("%s: Spanish text left: %q", name, m)
			break
		}
	}
	if !strings.Contains(string(h), `<html lang="en">`) {
		t.Error("the page must declare lang=en")
	}
}

func TestSpanishReportIsUnchangedByTheCatalog(t *testing.T) {
	i18n.Set(i18n.ES)
	h, _ := htmlData(englishFixture(), Options{})
	if !strings.Contains(string(h), "Informe de reconocimiento") || !strings.Contains(string(h), `<html lang="es">`) {
		t.Error("Spanish must stay the default")
	}
}

func TestScanTypeSaysWhenNoPortsWereProbed(t *testing.T) {
	if got := ScanKind("standard", true); !strings.Contains(got, "sin conexiones a puertos") {
		t.Fatalf("got %q", got)
	}
	i18n.Set(i18n.EN)
	defer i18n.Set(i18n.ES)
	if got := ScanKind("standard", true); got != "DNS, web and TLS only (no port connections)" {
		t.Fatalf("got %q", got)
	}
	if got := ScanKind("standard", false); !strings.HasPrefix(got, "Full") {
		t.Fatalf("got %q", got)
	}
}
