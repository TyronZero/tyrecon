package report

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tyzero-security/tyrecon/internal/recon"
)

// noisyResult has 102 assets and 510 web checks: 192 with an i/o timeout (8000, 8888) and 60 Cloudflare 521 (8443).
func noisyResult() recon.Result {
	r := recon.Result{ID: "noisy", Domain: "example.com", Status: "completo"}
	for i := 0; i < 102; i++ {
		a := recon.Asset{Name: fmt.Sprintf("host%03d.example.com", i), Status: "confirmado", IPs: []string{"192.0.2.1"}}
		a.Web = []recon.WebCheck{{Scheme: "http", Port: 80, StatusCode: 200, Title: "Inicio"}, {Scheme: "https", Port: 443, StatusCode: 200, Title: "Inicio"}}
		for _, port := range []int{8000, 8888} {
			if i < 96 {
				a.Web = append(a.Web, recon.WebCheck{Scheme: "http", Port: port, Error: fmt.Sprintf("Get \"http://%s:%d/\": dial tcp 192.0.2.1:%d: i/o timeout", a.Name, port, port)})
			} else {
				a.Web = append(a.Web, recon.WebCheck{Scheme: "http", Port: port, StatusCode: 404})
			}
		}
		if i < 60 {
			a.Web = append(a.Web, recon.WebCheck{Scheme: "https", Port: 8443, StatusCode: 521, Title: "Web server is down"})
		} else {
			a.Web = append(a.Web, recon.WebCheck{Scheme: "https", Port: 8443, StatusCode: 403})
		}
		r.Assets = append(r.Assets, a)
	}
	return r
}

func pdfPages(t *testing.T, path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Count(b, []byte("/Type /Page\n")) + bytes.Count(b, []byte("/Type /Page/"))
}

func TestTechSummaryGroupsRepetitiveErrors(t *testing.T) {
	r := noisyResult()
	checks, errs := 0, 0
	for _, a := range r.Assets {
		for _, w := range a.Web {
			checks++
			if w.Error != "" {
				errs++
			}
		}
	}
	if checks != 510 || errs != 192 {
		t.Fatalf("fixture: %d chequeos, %d errores", checks, errs)
	}
	groups := techSummary(r)
	if len(groups) != 2 || groups[0].Line() != "192 timeouts en puertos 8000, 8888: 96 activos" || !strings.HasPrefix(groups[1].Line(), "60 HTTP 521 de CDN (Cloudflare) en puerto 8443: 60 activos") {
		t.Fatalf("%+v", groups)
	}
	md := markdown(r, Options{})
	if n := strings.Count(md, "i/o timeout"); n != 0 {
		t.Fatalf("el Markdown repite %d líneas i/o timeout por activo", n)
	}
	if !strings.Contains(md, "## Resumen técnico") || strings.Index(md, "## Resumen técnico") < strings.Index(md, "## Cobertura y limitaciones") {
		t.Fatal("el resumen técnico debe ir al final")
	}
	if !strings.Contains(md, "192 timeouts en puertos 8000, 8888: 96 activos") || strings.Contains(md, "521") && strings.Count(md, "521") > 3 {
		t.Fatal("agrupación ausente o 521 repetido por activo")
	}
	// a compact summary replaces the per-asset noise
	noNoise := r
	noNoise.Assets = nil
	for _, a := range r.Assets {
		a.Web = quietWeb(a.Web)
		noNoise.Assets = append(noNoise.Assets, a)
	}
	if got, base := len(strings.Split(md, "\n")), len(strings.Split(markdown(noNoise, Options{}), "\n")); got > base+2*len(groups)+6 {
		t.Fatalf("Markdown con ruido %d líneas vs %d sin él", got, base)
	}
}

func TestReportsKeepFullDetailAndShrinkPDF(t *testing.T) {
	r := noisyResult()
	dir, err := Generate(t.TempDir(), r, Options{})
	if err != nil {
		t.Fatal(err)
	}
	html, _ := os.ReadFile(filepath.Join(dir, "report.html"))
	h := string(html)
	if i := strings.Index(h, "<details>"); i < 0 || strings.Count(h[:i], "i/o timeout") != 0 || strings.Count(h[i:], "i/o timeout") != 192 {
		t.Fatalf("el HTML debe llevar los 192 timeouts solo dentro de <details>: %d dentro", strings.Count(h, "i/o timeout"))
	}
	if strings.Index(h, "Resumen técnico") < strings.Index(h, "Cobertura y limitaciones") {
		t.Fatal("Resumen técnico no está al final")
	}
	csv, _ := os.ReadFile(filepath.Join(dir, "inventory.csv"))
	if strings.Count(string(csv), "i/o timeout") != 192 || strings.Count(string(csv), "521") < 60 {
		t.Fatal("el CSV perdió detalle")
	}
	js, _ := os.ReadFile(filepath.Join(dir, "results.json"))
	if strings.Count(string(js), "i/o timeout") != 192 {
		t.Fatal("results.json perdió detalle")
	}
	// the same scan without the grouping (every check as its own row) would need far more pages
	quiet := pdfPages(t, filepath.Join(dir, "report.pdf"))
	quietNoNoise := noisyResult()
	for i := range quietNoNoise.Assets {
		quietNoNoise.Assets[i].Web = quietWeb(quietNoNoise.Assets[i].Web)
	}
	d2, err := Generate(t.TempDir(), quietNoNoise, Options{})
	if err != nil {
		t.Fatal(err)
	}
	base := pdfPages(t, filepath.Join(d2, "report.pdf"))
	if quiet > 20 { // 35 pages before grouping
		t.Fatalf("PDF de %d páginas: el ruido técnico no se agrupó", quiet)
	}
	if quiet > base+2 {
		t.Fatalf("PDF con ruido %d páginas vs %d sin él: el resumen debe costar como mucho 2", quiet, base)
	}
	t.Logf("PDF: %d páginas (sin ruido: %d)", quiet, base)
}

func TestTechSummaryEmptyWhenNothingIsNoisy(t *testing.T) {
	r := recon.Result{ID: "x", Domain: "example.com", Assets: []recon.Asset{{Name: "a.example.com", Web: []recon.WebCheck{{Scheme: "https", Port: 443, StatusCode: 200}}}}}
	if g := techSummary(r); len(g) != 0 || strings.Contains(markdown(r, Options{}), "Resumen técnico") {
		t.Fatal("sin ruido no hay resumen")
	}
}

// Asset names and error text come from the target: the summary and the folded detail must escape them.
func TestTechSummaryEscapesTargetControlledText(t *testing.T) {
	r := recon.Result{ID: "x", Domain: "example.com", Assets: []recon.Asset{{Name: "a.example.com", Web: []recon.WebCheck{
		{Scheme: "http", Port: 8000, Error: `i/o timeout <script>alert("x")</script> ' onerror='1`}}}}}
	dir, err := Generate(t.TempDir(), r, Options{})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "report.html"))
	h := string(b)
	if strings.Contains(h, "<script>alert") || strings.Contains(h, `onerror='1`) || !strings.Contains(h, "&lt;script&gt;") {
		t.Fatal("el HTML no escapa el error del objetivo")
	}
	if strings.Contains(markdown(r, Options{}), "<script>") {
		t.Fatal("el Markdown no escapa")
	}
	// names that would be hostile never get here (Generate refuses them), but the group list is escaped anyway
	g := techGroup{Kind: "timeouts", Count: 1, Ports: []int{8000}, Assets: []string{"<img src=x>"}}
	if !strings.Contains(md(g.Compact()), "&lt;img") {
		t.Fatal("md no escapa la lista")
	}
}
