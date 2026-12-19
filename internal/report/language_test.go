package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/phpdave11/gofpdf"

	"github.com/tyzero-security/tyrecon/internal/recon"
)

const edgeIPv6 = "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff"

// bigResult is a synthetic scan with 85 assets and 510 web checks: most assets sit behind the same
// edge addresses (IPv4 and IPv6), a few have their own IP.
func bigResult() recon.Result {
	r := recon.Result{SchemaVersion: "1.0", ID: "big", Domain: "example.com", Profile: "standard", Status: "completo",
		StartedAt: time.Date(2026, 12, 8, 23, 14, 0, 0, time.UTC), FinishedAt: time.Date(2026, 12, 8, 23, 17, 0, 0, time.UTC),
		IPInfo: []recon.IPInfo{{IP: "104.21.38.136", Provider: "Cloudflare", Shared: true}, {IP: edgeIPv6, Provider: "Cloudflare", Shared: true}, {IP: "203.0.113.7", OpenPorts: []int{22, 443}}},
		Issues: []recon.Issue{{Severity: "media", Title: "IP 203.0.113.7 acepta conexiones en puertos que no deberían estar abiertos (firewall/proxy transparente)", Detail: "0 confirmados, 2 sin confirmar"}, {Severity: "baja", Title: "Telnet abierto sin confirmar (203.0.113.7:23)", Detail: "x"}}}
	for i := 0; i < 85; i++ {
		a := recon.Asset{Name: fmt.Sprintf("h%02d.example.com", i), Status: "wildcard", Sources: []string{"fuente"}, IPs: []string{"104.21.38.136", edgeIPv6}}
		if i >= 80 {
			a.Status, a.IPs = "confirmado", []string{fmt.Sprintf("203.0.113.%d", i)}
		}
		for _, port := range []int{80, 443, 8080, 8443, 8000, 8888} {
			w := recon.WebCheck{Scheme: "https", Port: port, StatusCode: 200, Title: "Inicio", Server: "edge"}
			switch port {
			case 8080:
				w.StatusCode = 301
			case 8443:
				w.StatusCode = 521
			case 8000, 8888:
				w.StatusCode, w.Error = 0, "dial tcp: i/o timeout"
			}
			a.Web = append(a.Web, w)
		}
		if i < 30 {
			a.Issues = []recon.Issue{{Severity: "info", Title: "Servicio web en el puerto 8080", Detail: "HTTP 301"}}
		}
		if i%10 == 0 {
			a.Issues = append(a.Issues, recon.Issue{Severity: "baja", Title: "Faltan cabeceras de seguridad", Detail: "Content-Security-Policy"})
			a.Risk = 1
		}
		r.Assets = append(r.Assets, a)
	}
	return r
}

var forbidden = regexp.MustCompile(`(?i)(\bcomo modelo\b|ia generativa|chatgpt|\bclaude\b|anthropic|\bcodex\b|\bllm\b|\bagente\b|\bsubagente\b|es importante destacar|cabe señalar|cabe destacar|en resumen|en conclusión|\brobust[oa]s?\b|\bpotente\b|\bintegral\b|no solo .{1,60} sino|pistas a verificar|a continuación|sin lugar a dudas|¡|!|[\x{1F300}-\x{1FAFF}\x{2600}-\x{27BF}])`)

func visibleText(html string) string {
	html = regexp.MustCompile(`(?s)<(script|style)[^>]*>.*?</(script|style)>`).ReplaceAllString(html, "")
	return regexp.MustCompile(`<[^>]+>`).ReplaceAllString(html, " ")
}

func TestReportsHaveNoFillerOrToolTraces(t *testing.T) {
	r := bigResult()
	h, err := htmlData(r, Options{Classification: "Interno"})
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"markdown": markdown(r, Options{HasPrevious: true, NewNames: []string{"n.example.com"}}), "html": visibleText(string(h))} {
		if m := forbidden.FindString(strings.ReplaceAll(text, "&#39;", "'")); m != "" {
			t.Errorf("%s contiene %q", name, m)
		}
	}
}

func TestFixedTitlesKeepTheirAccents(t *testing.T) {
	r := bigResult()
	md := markdown(r, Options{})
	for _, want := range []string{"Resumen ejecutivo", "Superficie expuesta", "Parámetros del escaneo", "Apéndice técnico", "Cobertura y limitaciones", "Clasificación", "Excepciones web y certificados"} {
		if !strings.Contains(md, want) {
			t.Errorf("falta %q", want)
		}
	}
	for _, bad := range []string{"Estadisticas", "Graficos", "Distribucion", "Metodologia", "Inteligencia DNS", "Pagina ", "resolucion", "ejecucion", "comparacion", "reconocimiento de subdominios"} {
		if strings.Contains(md, bad) {
			t.Errorf("texto sin tilde o sin uso: %q", bad)
		}
	}
	dir := t.TempDir()
	path, err := Generate(dir, r, Options{Classification: "Interno"})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("pdftotext", "-enc", "UTF-8", "-layout", filepath.Join(path, "report.pdf"), "-").Output(); err == nil {
		s := string(out)
		for _, want := range []string{"Página 1 de", "Apéndice técnico", "Parámetros del escaneo", "Clasificación"} {
			if !strings.Contains(s, want) {
				t.Errorf("el PDF no contiene %q", want)
			}
		}
		if !strings.Contains(s, edgeIPv6) && !strings.Contains(s, canonicalIP(edgeIPv6)) {
			t.Error("el PDF perdió la dirección IPv6")
		}
		if m := forbidden.FindString(s); m != "" {
			t.Errorf("el PDF contiene %q", m)
		}
	}
}

func TestBigScanFitsInFifteenPagesAndKeepsFullData(t *testing.T) {
	r := bigResult()
	dir, err := Generate(t.TempDir(), r, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if n := pdfPages(t, filepath.Join(dir, "report.pdf")); n > 15 {
		t.Fatalf("PDF de %d páginas", n)
	}
	var back recon.Result
	js, _ := os.ReadFile(filepath.Join(dir, "results.json"))
	if err := json.Unmarshal(js, &back); err != nil {
		t.Fatal(err)
	}
	checks := 0
	for _, a := range back.Assets {
		checks += len(a.Web)
	}
	if len(back.Assets) != 85 || checks != 510 || len(back.Issues) != 2 {
		t.Fatalf("results.json: %d activos, %d chequeos", len(back.Assets), checks)
	}
	f, _ := os.Open(filepath.Join(dir, "inventory.csv"))
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil || len(rows) != 86 || rows[0][8] != "titulo" {
		t.Fatalf("csv: %d filas, err=%v", len(rows), err)
	}
}

func TestSharedInfrastructureIsWrittenOnce(t *testing.T) {
	r := bigResult()
	shared, own := infraGroups(r)
	if len(shared) != 1 || len(shared[0].Assets) != 80 || len(own) != 5 {
		t.Fatalf("grupos=%d own=%d", len(shared), len(own))
	}
	for _, a := range shared[0].Assets {
		if a.IP != "" {
			t.Fatalf("%s repite la IP dentro del grupo", a.Name)
		}
	}
	if shared[0].Common != "8080:301" || shared[0].CommonN != 80 {
		t.Fatalf("puertos comunes: %+v", shared[0])
	}
	for _, a := range shared[0].Assets {
		if a.Extra != "" {
			t.Fatalf("%s repite los puertos comunes", a.Name)
		}
	}
	md := markdown(r, Options{})
	surface := md[strings.Index(md, "## Superficie expuesta"):strings.Index(md, "## Hallazgos")]
	if n := strings.Count(surface, "104.21.38.136"); n != 1 {
		t.Fatalf("la IP del grupo aparece %d veces en la superficie", n)
	}
	if n := strings.Count(surface[:strings.Index(surface, "### Activos con IP propia")], "8080:301"); n != 1 {
		t.Fatalf("los puertos comunes aparecen %d veces", n)
	}
}

func TestIdenticalFindingsAreOneEntry(t *testing.T) {
	g := groupFindings(bigResult())
	var headers, info *findingGroup
	for i := range g {
		switch g[i].Title {
		case "Faltan cabeceras de seguridad":
			headers = &g[i]
		case "Servicio web en el puerto 8080":
			info = &g[i]
		}
	}
	if headers == nil || len(headers.Affected) != 9 || info == nil || len(info.Affected) != 30 {
		t.Fatalf("%+v", g)
	}
	if g[0].Severity != "media" {
		t.Fatalf("orden por severidad: %+v", g[0])
	}
}

func TestPDFCellNeverSplitsAnAddress(t *testing.T) {
	p := gofpdf.New("P", "mm", "A4", "")
	p.AddPage()
	p.SetCellMargin(1)
	p.SetFont("Helvetica", "", tableFont)
	for _, w := range []float64{wOwn[1], wIPs[0]} {
		row := layoutRow(p, []float64{w}, []string{"a " + edgeIPv6 + " b"})
		found := false
		for _, l := range row.cells[0] {
			found = found || strings.Contains(l, edgeIPv6)
		}
		if !found {
			t.Errorf("ancho %.0f: %q", w, row.cells[0])
		}
	}
}

func newTestPDF() *gofpdf.Fpdf {
	p := gofpdf.New("P", "mm", "A4", "")
	p.AddPage()
	p.SetCellMargin(1)
	p.SetFont("Helvetica", "", tableFont)
	return p
}
