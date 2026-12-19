package report

import (
	"encoding/csv"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tyzero-security/tyrecon/internal/recon"
)

func TestFailedSourceReasonShowsOnceInEveryFormat(t *testing.T) {
	r := recon.Result{ID: "c", Domain: "example.com", Status: "completo con avisos",
		Coverage:    []recon.Coverage{{Source: "Wayback", Status: "fallida", Error: "HTTP 498"}},
		Limitations: []string{"Fuente Wayback: HTTP 498"}}
	h, _ := htmlData(r, Options{})
	dir, err := Generate(t.TempDir(), r, Options{})
	if err != nil {
		t.Fatal(err)
	}
	texts := map[string]string{"html": string(h), "markdown": markdown(r, Options{})}
	if out, err := exec.Command("pdftotext", "-layout", filepath.Join(dir, "report.pdf"), "-").Output(); err == nil {
		texts["pdf"] = string(out)
	}
	for name, s := range texts {
		if n := strings.Count(s, "HTTP 498"); n != 1 {
			t.Errorf("%s muestra el motivo %d veces", name, n)
		}
	}
}

func TestSameFindingTwiceOnOneAssetKeepsEveryDetail(t *testing.T) {
	r := recon.Result{ID: "d", Domain: "example.com", Assets: []recon.Asset{{Name: "a.example.com", Issues: []recon.Issue{
		{Severity: "media", Title: "Certificado por caducar", Detail: "443 caduca 2027-01-01"},
		{Severity: "media", Title: "Certificado por caducar", Detail: "8443 caduca 2027-02-02"}}}}}
	g := groupFindings(r)
	all := fmt.Sprint(g)
	if len(g) != 1 || !strings.Contains(all, "2027-01-01") || !strings.Contains(all, "2027-02-02") {
		t.Fatalf("%+v", g)
	}
	md := markdown(r, Options{})
	if !strings.Contains(md, "2027-01-01") || !strings.Contains(md, "2027-02-02") {
		t.Fatal("el Markdown perdió un detalle")
	}
}

func TestUnknownCatchAllIsNotReportedAsCatchAll(t *testing.T) {
	r := recon.Result{ID: "e", Domain: "example.com", Issues: []recon.Issue{
		{Severity: "baja", Title: "FTP abierto sin confirmar (203.0.113.1:21)", Detail: "la IP acepta conexiones en cualquier puerto y el servicio no respondió como FTP"},
		{Severity: "baja", Title: "FTP abierto sin confirmar (203.0.113.2:21)", Detail: "se perdió la conexión al comprobar si la IP acepta todo y el servicio no respondió como FTP; repita el escaneo"}}}
	g := groupFindings(r)
	if len(g) != 2 {
		t.Fatalf("se fusionaron: %+v", g)
	}
	for _, x := range g {
		if strings.Contains(x.Detail, "203.0.113.1") || len(x.Affected) != 1 {
			t.Fatalf("%+v", x)
		}
		if strings.Contains(x.Affected[0].Label, "203.0.113.2") && (strings.Contains(x.Detail, "acepta conexiones en cualquier puerto") || !strings.Contains(x.Detail, "se perdió la conexión")) {
			t.Fatalf("sobreafirma: %+v", x)
		}
	}
}

func TestHugeIdenticalGroupStaysInsidePages(t *testing.T) {
	r := recon.Result{ID: "f", Domain: "example.com", Status: "completo"}
	for i := 0; i < 500; i++ {
		r.Assets = append(r.Assets, recon.Asset{Name: fmt.Sprintf("host-numero-%03d.example.com", i), Status: "wildcard", IPs: []string{"192.0.2.1"},
			Web: []recon.WebCheck{{Scheme: "https", Port: 443, StatusCode: 200, Title: "Igual"}}})
	}
	dir, err := Generate(t.TempDir(), r, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if n := pdfPages(t, filepath.Join(dir, "report.pdf")); n > 18 { // 500 inventory lines alone take about 10 pages
		t.Fatalf("%d páginas", n)
	}
	out, err := exec.Command("pdftotext", "-layout", filepath.Join(dir, "report.pdf"), "-").Output()
	if err == nil && !strings.Contains(" "+strings.Join(strings.Fields(string(out)), " ")+" ", " 440 ") {
		t.Fatal("la lista de nombres no se acotó")
	}
	// the cap also holds for a single huge cell
	p := newTestPDF()
	row := layoutRow(p, []float64{40}, []string{strings.Repeat("palabra ", 3000)})
	if row.h > tableBottom-16-headHeight {
		t.Fatalf("fila de %.0f mm", row.h)
	}
}

func TestMarkdownAndHTMLEscapeTargetText(t *testing.T) {
	evil := "x | y\n# <img src=x onerror=1> [a](http://b)"
	r := recon.Result{ID: "g", Domain: "example.com", Assets: []recon.Asset{{Name: "a.example.com", Status: "confirmado", IPs: []string{"192.0.2.1"}, Provider: evil,
		Web:    []recon.WebCheck{{Scheme: "https", Port: 443, StatusCode: 200, Title: evil, Server: evil}},
		Issues: []recon.Issue{{Severity: "baja", Title: evil, Detail: evil}}}}}
	md := markdown(r, Options{})
	for _, line := range strings.Split(md, "\n") {
		if strings.HasPrefix(line, "# <") || strings.HasPrefix(line, "# [") || strings.Contains(line, "<img") {
			t.Fatalf("línea sin escapar: %q", line)
		}
	}
	h, _ := htmlData(r, Options{})
	if strings.Contains(string(h), "<img") {
		t.Fatal("HTML sin escapar")
	}
}

func TestCSVNeutralizesFormulas(t *testing.T) {
	a := []recon.Asset{{Name: "a.example.com", Status: "confirmado", Sources: []string{"=cmd|' /C calc'!A0"},
		Web:    []recon.WebCheck{{Scheme: "https", Port: 443, StatusCode: 200, Title: "@SUM(1)"}},
		Issues: []recon.Issue{{Severity: "baja", Title: "-2+3"}}}, {Name: "b.example.com", Web: []recon.WebCheck{{Scheme: "https", StatusCode: 200, Title: "-5"}}}}
	rows, err := csv.NewReader(strings.NewReader(string(csvData(a)))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows[1:] {
		for _, c := range row {
			if c != "" && strings.ContainsAny(c[:1], "=+@") || strings.HasPrefix(c, "-") && c != "-5" {
				t.Fatalf("celda con fórmula: %q", c)
			}
		}
	}
	if rows[1][2] != "'=cmd|' /C calc'!A0" || rows[1][8] != "'@SUM(1)" || rows[2][8] != "-5" || rows[1][7] != "200" {
		t.Fatalf("%q", rows)
	}
}

func TestPDFSurvivesNonLatinText(t *testing.T) {
	if got := pdfLatin("Hola 😀 日本 ñ é"); got != "Hola ? ?? \xf1 \xe9" {
		t.Fatalf("%q", got)
	}
	r := recon.Result{ID: "h", Domain: "example.com", Assets: []recon.Asset{{Name: "a.example.com", IPs: []string{"192.0.2.1"}, Web: []recon.WebCheck{{Scheme: "https", Port: 443, StatusCode: 200, Title: "日本語 😀 \x00 ‮"}}}}}
	if _, err := Generate(t.TempDir(), r, Options{Company: "😀 日本", Classification: "日本"}); err != nil {
		t.Fatal(err)
	}
}

func TestEmptyAndOldRecordsGenerate(t *testing.T) {
	for _, r := range []recon.Result{{ID: "i", Domain: "example.com"}, {ID: "j", Domain: "example.com", Assets: []recon.Asset{{Name: "a.example.com"}}, IPInfo: []recon.IPInfo{{IP: "not-an-ip"}}, Coverage: []recon.Coverage{{Source: "s"}}}} {
		dir, err := Generate(t.TempDir(), r, Options{})
		if err != nil {
			t.Fatal(err)
		}
		md := markdown(r, Options{})
		if strings.Contains(md, "0001-01-01") {
			t.Fatalf("fecha vacía visible:\n%s", md)
		}
		if _, err := os.Stat(filepath.Join(dir, "report.pdf")); err != nil {
			t.Fatal(err)
		}
	}
	_ = time.Now
}
