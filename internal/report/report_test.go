package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tyzero-security/tyrecon/internal/recon"
)

func TestGenerateEscapesExternalNamesAndCreatesSixFormats(t *testing.T) {
	dir := t.TempDir()
	r := recon.Result{SchemaVersion: "1.0", ID: "test-1", Domain: "example.com", Profile: "inventory", Status: "completo", Assets: []recon.Asset{{Name: "a.example.com", Status: "candidato", Sources: []string{"<script>alert(1)</script>"}, Evidence: []recon.Evidence{{Source: "fixture", Reference: "line:1"}}}}}
	path, err := Generate(dir, r, Options{Company: "A & B"})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"report.pdf", "report.html", "results.json", "inventory.csv"} {
		if _, err := os.Stat(filepath.Join(path, name)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	b, err := os.ReadFile(filepath.Join(path, "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "<script>alert(1)</script>") || !strings.Contains(string(b), "A &amp; B") {
		t.Fatal("HTML escaping failed")
	}
	if strings.Contains(markdown(r, Options{}), "<script>alert(1)</script>") {
		t.Fatal("Markdown contains executable HTML from a source")
	}
}

func TestReportsShowHTTPAndTLSEvidence(t *testing.T) {
	r := recon.Result{ID: "web-evidence", Domain: "example.com", Assets: []recon.Asset{{Name: "a.example.com", Status: "confirmado", Web: []recon.WebCheck{{Scheme: "https", StatusCode: 200, TLSVersion: "TLS 1.3", CertNotAfter: time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC)}}}}}
	path, err := Generate(t.TempDir(), r, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"report.html", "inventory.csv"} {
		b, err := os.ReadFile(filepath.Join(path, name))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "TLS 1.3") || !strings.Contains(string(b), "200") {
			t.Fatalf("%s missing web evidence", name)
		}
	}
}

func TestReportsShowObservedCNAME(t *testing.T) {
	r := recon.Result{ID: "cname-evidence", Domain: "example.com", Assets: []recon.Asset{{Name: "a.example.com", CNAMEs: []string{"edge.cdn.test"}}}}
	path, err := Generate(t.TempDir(), r, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"report.html", "inventory.csv"} {
		b, err := os.ReadFile(filepath.Join(path, name))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "edge.cdn.test") {
			t.Fatalf("%s missing CNAME", name)
		}
	}
}

func TestGenerateRejectsUnsafePathComponents(t *testing.T) {
	for _, r := range []recon.Result{{ID: "../outside", Domain: "example.com"}, {ID: "safe", Domain: "../outside"}} {
		if _, err := Generate(t.TempDir(), r, Options{}); err == nil {
			t.Fatalf("accepted %+v", r)
		}
	}
}

func TestFormatsShowConfirmedAssetCount(t *testing.T) {
	r := recon.Result{ID: "confirmed", Domain: "example.com", Assets: []recon.Asset{{Name: "a.example.com", Status: "confirmado"}, {Name: "b.example.com", Status: "candidato"}}}
	path, err := Generate(t.TempDir(), r, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"report.html": "1</strong><span>Confirmados"} {
		b, err := os.ReadFile(filepath.Join(path, name))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), want) {
			t.Fatalf("%s missing confirmed count", name)
		}
	}
}

func TestReportsCreditCreatorSeparatelyFromAnalyst(t *testing.T) {
	r := recon.Result{ID: "credits", Domain: "example.com", Creator: "TyZero"}
	path, err := Generate(t.TempDir(), r, Options{Owner: "Analyst Test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"report.html"} {
		b, err := os.ReadFile(filepath.Join(path, name))
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if !strings.Contains(s, "TyZero") || !strings.Contains(s, "Analyst Test") {
			t.Fatalf("%s missing credit", name)
		}
	}
}

func TestStatisticsUseActualStatusesAndSourceContributions(t *testing.T) {
	r := recon.Result{Assets: []recon.Asset{{Name: "a.example.com", Status: "confirmado", Sources: []string{"ct", "inventory"}}, {Name: "b.example.com", Status: "candidato", Sources: []string{"inventory"}}}}
	s := Statistics(r)
	if s.Status["confirmado"] != 1 || s.Status["candidato"] != 1 || s.Sources["inventory"] != 2 || s.Sources["ct"] != 1 {
		t.Fatalf("statistics=%+v", s)
	}
}

func TestRegenerationCreatesNewDirectoryWithoutOverwritingFirstReport(t *testing.T) {
	base := t.TempDir()
	r := recon.Result{ID: "same-scan", Domain: "example.com"}
	first, err := Generate(base, r, Options{Company: "First"})
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(first, "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := Generate(base, r, Options{Company: "Second"})
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(filepath.Join(first, "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	if first == second || string(before) != string(after) {
		t.Fatalf("regeneration overwrote %s", first)
	}
}

func TestReportsShowTotalsAndWorkingAssets(t *testing.T) {
	r := recon.Result{ID: "totals", Domain: "example.com", Status: "completo", Assets: []recon.Asset{
		{Name: "ok.example.com", Status: "confirmado", IPs: []string{"192.0.2.1"}, Web: []recon.WebCheck{{Scheme: "https", Port: 443, StatusCode: 200, Title: "Home"}}},
		{Name: "down.example.com", Status: "confirmado", IPs: []string{"192.0.2.2"}, Web: []recon.WebCheck{{Scheme: "https", Port: 443, StatusCode: 503, Title: "Mantenimiento"}, {Scheme: "http", Port: 8080, StatusCode: 200}}},
		{Name: "quiet.example.com", Status: "confirmado", IPs: []string{"192.0.2.3"}, Web: []recon.WebCheck{{Scheme: "https", Port: 443, Error: "refused"}}},
		{Name: "gone.example.com", Status: "sin_resolucion"},
	}}
	st, live := liveStats(r)
	if st.Total != 4 || st.Resolved != 3 || st.Responding != 2 || st.C2 != 1 || st.C5 != 1 || st.NoWeb != 1 || st.Unresolved != 1 || len(live) != 2 {
		t.Fatalf("stats=%+v live=%+v", st, live)
	}
	md := markdown(r, Options{})
	for _, want := range []string{"| Activos identificados | 4 |", "| Resuelven a una IP | 3 |", "| Responden por HTTP | 2 |", "down.example.com", "8080:200", "Mantenimiento"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q:\n%s", want, md)
		}
	}
	page, err := htmlData(r, Options{})
	if err != nil || !strings.Contains(string(page), "Responden por HTTP") {
		t.Fatalf("html err=%v", err)
	}
	if rows := string(csvData(r.Assets)); !strings.Contains(rows, "http,titulo,puertos_alternos") || !strings.Contains(rows, "503,Mantenimiento,8080:200") {
		t.Fatalf("csv:\n%s", rows)
	}
}

func TestReportsListFindingsIPsAndChanges(t *testing.T) {
	r := recon.Result{ID: "f1", Domain: "example.com", Status: "completo",
		Issues: []recon.Issue{{Severity: "alta", Title: "Redis expuesto (203.0.113.5:6379)"}},
		IPInfo: []recon.IPInfo{{IP: "203.0.113.5", PTR: "srv.example.com", OpenPorts: []int{6379}}},
		Assets: []recon.Asset{{Name: "old.example.com", Status: "sin_resolucion", Provider: "GitHub Pages", Issues: []recon.Issue{{Severity: "alta", Title: "Posible takeover: CNAME colgante hacia GitHub Pages"}}}}}
	o := Options{HasPrevious: true, NewNames: []string{"new.example.com"}, GoneNames: []string{"gone.example.com"}}
	md := markdown(r, o)
	for _, want := range []string{"## Hallazgos (2)", "Redis expuesto", "takeover", "203.0.113.5", "+ new.example.com", "- gone.example.com"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q", want)
		}
	}
	page, err := htmlData(r, o)
	if err != nil || !strings.Contains(string(page), "Hallazgos") || !strings.Contains(string(page), "new.example.com") {
		t.Fatalf("html err=%v", err)
	}
	if !strings.Contains(string(csvData(r.Assets)), "proveedor,hallazgos") || !strings.Contains(string(csvData(r.Assets)), "alta: Posible takeover") {
		t.Fatal("csv columns")
	}
	if first := FindingRows(r)[0]; first.Severity != "alta" {
		t.Fatalf("order: %+v", first)
	}
}

func TestFolderNameIsFirstNameDateDomainAndNeverOverwrites(t *testing.T) {
	r := recon.Result{ID: "id1", Domain: "example.com", StartedAt: time.Date(2026, 12, 7, 15, 4, 0, 0, time.Local)}
	o := Options{Owner: "Ana María López"}
	base := t.TempDir()
	first, err := Generate(base, r, o)
	if err != nil || filepath.Base(first) != "ana-2026-12-07-1504-example.com" {
		t.Fatalf("first=%s err=%v", first, err)
	}
	second, err := Generate(base, r, o)
	if err != nil || !strings.HasPrefix(filepath.Base(second), "ana-2026-12-07-1504-example.com-") {
		t.Fatalf("second=%s err=%v", second, err)
	}
	third, err := Generate(base, r, o)
	if err != nil || third == first || third == second {
		t.Fatalf("third=%s err=%v", third, err)
	}
	for in, want := range map[string]string{"José Luis": "jose", "  ÁNGEL  ": "angel", "": "analista", "../..": "analista", "María-José": "mariajose"} {
		if got := firstName(in); got != want {
			t.Errorf("firstName(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestAnalystAndCreditAppearOncePerReport(t *testing.T) {
	r := recon.Result{ID: "once", Domain: "example.com", Status: "completo", StartedAt: time.Now(), Assets: []recon.Asset{{Name: "a.example.com", Status: "confirmado"}}}
	path, err := Generate(t.TempDir(), r, Options{Owner: "Zacarías Único", Company: "ACME"})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"report.html"} {
		b, _ := os.ReadFile(filepath.Join(path, name))
		if n := strings.Count(string(b), "Zacarías Único"); n != 1 {
			t.Errorf("%s repeats the analyst %d times", name, n)
		}
		if n := strings.Count(string(b), "Created by TyZero"); n != 1 {
			t.Errorf("%s credits the creator %d times", name, n)
		}
	}
}

func TestPDFFooterKeepsAccentedClassification(t *testing.T) {
	pdfCompress = false
	t.Cleanup(func() { pdfCompress = true })
	r := recon.Result{ID: "pdf1", Domain: "example.com", StartedAt: time.Date(2026, 12, 7, 14, 30, 0, 0, time.UTC)}
	path, err := Generate(t.TempDir(), r, Options{Classification: "Demostración pública"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(path, "report.pdf"))
	// cp1252 stores "ó" as the single byte 0xF3; UTF-8 bytes (0xC3 0xB3) would show as mojibake.
	if !strings.Contains(string(b), "Demostraci\xf3n p\xfablica") || strings.Contains(string(b), "\xc3\xb3") {
		t.Fatal("classification not encoded as cp1252 in the PDF")
	}
}

func TestReportFolderHasTimeAndOnlyFourFiles(t *testing.T) {
	started := time.Date(2026, 12, 7, 14, 30, 0, 0, time.Local)
	r := recon.Result{ID: "dir1", Domain: "example.com", StartedAt: started, Assets: []recon.Asset{{Name: "con.example.com", Status: "candidato"}}}
	base := t.TempDir()
	first, err := Generate(base, r, Options{Owner: "Ana María"})
	if err != nil {
		t.Fatal(err)
	}
	if got := filepath.Base(first); got != "ana-2026-12-07-1430-example.com" {
		t.Fatalf("folder %q", got)
	}
	second, err := Generate(base, r, Options{Owner: "Ana María"}) // same minute: never overwrite
	if err != nil || second == first || !strings.HasPrefix(filepath.Base(second), "ana-2026-12-07-1430-example.com-") {
		t.Fatalf("second scan in the same minute: %q %v", second, err)
	}
	entries, _ := os.ReadDir(first)
	if len(entries) != 4 {
		t.Fatalf("expected 4 files, got %d", len(entries))
	}
}

func TestReportsMarkConfirmedAndCatchAll(t *testing.T) {
	r := recon.Result{ID: "c1", Domain: "example.com", Status: "completo",
		IPInfo: []recon.IPInfo{{IP: "203.0.113.5", OpenPorts: []int{22, 6379}, CatchAll: true, Verified: map[int]string{6379: "+PONG"}}}}
	md := markdown(r, Options{})
	for _, want := range []string{"6379 (confirmado)", "acepta todo"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown sin %q", want)
		}
	}
	if strings.Contains(md, "22 (confirmado)") {
		t.Fatal("22 no está confirmado")
	}
	if !strings.Contains(ipLine(r.IPInfo[0]), "6379 (confirmado)") {
		t.Fatal(ipLine(r.IPInfo[0]))
	}
}
