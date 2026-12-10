package report

import (
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/TyronZero/tyrecon/internal/recon"
	"github.com/phpdave11/gofpdf"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/runes"
	"golang.org/x/text/transform"
	"golang.org/x/text/unicode/norm"
)

type Options struct {
	Company        string
	Owner          string
	Classification string
	// Changes versus the previous scan of the same domain (HasPrevious false: first scan).
	HasPrevious         bool
	NewNames, GoneNames []string
}

// ScanKind describes a scan profile in plain Spanish.
func ScanKind(profile string) string {
	switch profile {
	case "standard":
		return "Completo (fuentes públicas, DNS, web y TLS)"
	case "passive":
		return "Solo fuentes públicas (sin tocar el objetivo)"
	case "inventory":
		return "Importación de una lista (sin consultas de red)"
	}
	return profile
}

// credit appears once at the end of every report.
const credit = "Generado con tyrecon · Created by TyZero"

// cover is the fact sheet at the top of every report. The analyst appears here and nowhere else.
func cover(r recon.Result, o Options) [][]string {
	rows := [][]string{{"Dominio", r.Domain}}
	if o.Owner != "" {
		rows = append(rows, []string{"Analista", o.Owner})
	}
	if o.Company != "" {
		rows = append(rows, []string{"Empresa", o.Company})
	}
	rows = append(rows, []string{"Fecha", r.StartedAt.Local().Format("2006-01-02 15:04")}, []string{"Estado", r.Status},
		[]string{"Clasificación", o.Classification}, []string{"ID", r.ID})
	return rows
}

// FindingRow is one prioritized observation with where it applies.
type FindingRow struct{ Severity, Where, Title, Detail string }

func FindingRows(r recon.Result) []FindingRow {
	var rows []FindingRow
	for _, i := range r.Issues {
		rows = append(rows, FindingRow{i.Severity, r.Domain, i.Title, i.Detail})
	}
	for _, a := range r.Assets {
		for _, i := range a.Issues {
			rows = append(rows, FindingRow{i.Severity, a.Name, i.Title, i.Detail})
		}
	}
	rank := map[string]int{"alta": 0, "media": 1, "baja": 2, "info": 3}
	sort.SliceStable(rows, func(x, y int) bool { return rank[rows[x].Severity] < rank[rows[y].Severity] })
	return rows
}

// weakest returns the n assets with the highest risk, most exposed first.
func weakest(r recon.Result, n int) []recon.Asset {
	var out []recon.Asset
	for _, a := range r.Assets {
		if a.Risk > 0 {
			out = append(out, a)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Risk > out[j].Risk })
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func weakLine(a recon.Asset) string {
	var t []string
	for _, i := range a.Issues {
		if i.Severity != "info" {
			t = append(t, i.Title)
		}
	}
	return fmt.Sprintf("%d | %s | %s", a.Risk, a.Name, strings.Join(t, "; "))
}

func ipLine(i recon.IPInfo) string {
	kind := "propia"
	if i.Shared {
		kind = "compartida (CDN/nube)"
	}
	return fmt.Sprintf("%s | %s | %s | %s | puertos: %s", i.IP, i.PTR, i.Provider, kind, i.PortsLabel())
}

func changeLines(o Options) []string {
	if !o.HasPrevious {
		return []string{"Primer escaneo de este dominio: no hay base de comparacion."}
	}
	lines := []string{fmt.Sprintf("Nombres nuevos: %d | no observados de nuevo: %d", len(o.NewNames), len(o.GoneNames))}
	for _, n := range o.NewNames {
		lines = append(lines, "+ "+n)
	}
	for _, n := range o.GoneNames {
		lines = append(lines, "- "+n)
	}
	return lines
}

// firstName turns the analyst's first name into a safe folder label ("José Luis" -> "jose").
func firstName(owner string) string {
	f := strings.Fields(owner)
	if len(f) == 0 {
		return "analista"
	}
	plain, _, _ := transform.String(transform.Chain(norm.NFD, runes.Remove(runes.In(unicode.Mn)), norm.NFC), strings.ToLower(f[0]))
	var b strings.Builder
	for _, c := range plain {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			b.WriteRune(c)
		}
	}
	if b.Len() == 0 {
		return "analista"
	}
	return b.String()
}

// dirNames lists the folder names to try: <first-name>-<date>-<HHMM>-<domain>, then the same with a
// random suffix when two scans of one domain start in the same minute (or a report is regenerated).
func dirNames(r recon.Result, o Options) []string {
	stamp := "sin-fecha"
	if !r.StartedAt.IsZero() {
		stamp = r.StartedAt.Local().Format("2006-01-02-1504")
	}
	base := firstName(o.Owner) + "-" + stamp + "-" + r.Domain
	names := []string{base}
	for i := 0; i < 8; i++ {
		suffix := make([]byte, 3)
		_, _ = rand.Read(suffix)
		names = append(names, base+"-"+hex.EncodeToString(suffix))
	}
	return names
}

func Generate(base string, r recon.Result, o Options) (string, error) {
	if r.ID == "" || r.Domain == "" {
		return "", fmt.Errorf("resultado sin identificador o dominio")
	}
	domain, err := recon.NormalizeDomain(r.Domain)
	if err != nil || domain != r.Domain || !regexp.MustCompile(`^[a-zA-Z0-9_-]+$`).MatchString(r.ID) {
		return "", fmt.Errorf("ruta de informe inválida")
	}
	if o.Classification == "" {
		o.Classification = "Sin clasificar"
	}
	if err := os.MkdirAll(base, 0700); err != nil {
		return "", err
	}
	dir := ""
	for _, name := range dirNames(r, o) {
		candidate := filepath.Join(base, name)
		if err := os.Mkdir(candidate, 0700); err == nil {
			dir = candidate
			break
		} else if !errors.Is(err, os.ErrExist) {
			return "", err
		}
	}
	if dir == "" {
		return "", fmt.Errorf("no se pudo crear un directorio de informe único")
	}
	files := map[string][]byte{}
	b, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		return "", e
	}
	files["results.json"] = append(b, '\n') // all data, evidence included
	files["inventory.csv"] = csvData(r.Assets)
	html, e := htmlData(r, o)
	if e != nil {
		return "", e
	}
	files["report.html"] = html
	for _, asset := range r.Assets {
		if name, valid := recon.NormalizeAsset(asset.Name, r.Domain); valid != nil || name != asset.Name {
			return "", fmt.Errorf("nombre de activo inválido")
		}
	}
	for name, data := range files {
		if e = os.WriteFile(filepath.Join(dir, name), data, 0600); e != nil {
			return "", e
		}
	}
	return dir, pdfData(filepath.Join(dir, "report.pdf"), r, o)
}
func csvData(a []recon.Asset) []byte {
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write([]string{"subdominio", "estado", "fuentes", "ips", "cname", "evidencias", "web", "http", "titulo", "puertos_alternos", "proveedor", "hallazgos"})
	for _, x := range a {
		var refs []string
		for _, e := range x.Evidence {
			refs = append(refs, e.Source+":"+e.Reference)
		}
		code, title, extra := "", "", []string{}
		if pw, ok := recon.PrimaryWeb(x.Web); ok {
			code, title = fmt.Sprint(pw.StatusCode), pw.Title
		}
		for _, c := range x.Web {
			if c.Error == "" && c.StatusCode > 0 && c.Port != 0 && c.Port != 80 && c.Port != 443 {
				extra = append(extra, fmt.Sprintf("%d:%d", c.Port, c.StatusCode))
			}
		}
		_ = w.Write([]string{x.Name, x.Status, strings.Join(x.Sources, "; "), strings.Join(x.IPs, "; "), strings.Join(x.CNAMEs, "; "), strings.Join(refs, "; "), webSummary(x.Web), code, title, strings.Join(extra, " "), x.Provider, issueTitles(x.Issues)})
	}
	w.Flush()
	return []byte(b.String())
}
func confirmed(r recon.Result) int {
	n := 0
	for _, a := range r.Assets {
		if a.Status == "confirmado" {
			n++
		}
	}
	return n
}

type Counts struct {
	Status  map[string]int
	Sources map[string]int
}

func Statistics(r recon.Result) Counts {
	c := Counts{Status: map[string]int{}, Sources: map[string]int{}}
	for _, a := range r.Assets {
		c.Status[a.Status]++
		for _, s := range a.Sources {
			c.Sources[s]++
		}
	}
	return c
}

func markdown(r recon.Result, o Options) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# tyrecon · %s\n\n| Campo | Valor |\n|---|---|\n", r.Domain)
	for _, row := range cover(r, o) {
		fmt.Fprintf(&b, "| %s | %s |\n", row[0], md(row[1]))
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "## Resumen\n\nSe identificaron %d nombres. Confirmados: %d. La presencia en una fuente no confirma resolución DNS actual.\n\n", len(r.Assets), confirmed(r))
	st, live := liveStats(r)
	fmt.Fprintf(&b, "## Totales\n\n| Total encontrados | Resuelven (IP) | Responden HTTP | 2xx | 3xx | 4xx | 5xx | Resuelven sin web | Solo por wildcard | No resuelven |\n|---|---|---|---|---|---|---|---|---|---|\n| %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n\n", st.Total, st.Resolved, st.Responding, st.C2, st.C3, st.C4, st.C5, st.NoWeb, st.Wildcard, st.Unresolved)
	fmt.Fprintf(&b, "## Activos funcionando (%d)\n\n| Subdominio | IP | HTTP | Título | Puertos alternos |\n|---|---|---|---|---|\n", len(live))
	for _, l := range live {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", md(l.Name), md(l.IP), l.Code, md(l.Title), md(l.Extra))
	}
	weak := weakest(r, 15)
	fmt.Fprintf(&b, "\n## Activos con menor seguridad (%d)\n\nOrdenados por puntaje de riesgo (alta 10, media 4, baja 1). Es una priorización de pistas, no una calificación CVSS.\n\n| Riesgo | Activo | Motivos |\n|---|---|---|\n", len(weak))
	for _, a := range weak {
		l := strings.SplitN(weakLine(a), " | ", 3)
		fmt.Fprintf(&b, "| %s | %s | %s |\n", l[0], md(l[1]), md(l[2]))
	}
	rows := FindingRows(r)
	fmt.Fprintf(&b, "\n## Hallazgos priorizados (%d)\n\nSon pistas a verificar, no vulnerabilidades confirmadas.\n\n| Severidad | Dónde | Hallazgo | Detalle |\n|---|---|---|---|\n", len(rows))
	for _, f := range rows {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", f.Severity, md(f.Where), md(f.Title), md(f.Detail))
	}
	b.WriteString("\n## Direcciones IP\n\n| IP | DNS inverso | Proveedor | Tipo | Puertos abiertos |\n|---|---|---|---|---|\n")
	for _, i := range r.IPInfo {
		fmt.Fprintf(&b, "| %s | %s | %s | %v | %v |\n", md(i.IP), md(i.PTR), md(i.Provider), map[bool]string{true: "compartida (CDN/nube)", false: "propia"}[i.Shared], i.PortsLabel())
	}
	b.WriteString("\n## Cambios desde el escaneo anterior\n\n" + md(strings.Join(changeLines(o), "\n")) + "\n")
	b.WriteString("\n## Inventario\n\n| Subdominio | Estado | Proveedor | Fuentes | CNAME | Evidencia | Web |\n|---|---|---|---|---|---|---|\n")
	for _, a := range r.Assets {
		var refs []string
		for _, e := range a.Evidence {
			refs = append(refs, e.Reference)
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n", md(a.Name), md(a.Status), md(a.Provider), md(strings.Join(a.Sources, ", ")), md(strings.Join(a.CNAMEs, ", ")), md(strings.Join(refs, ", ")), md(webSummary(quietWeb(a.Web))))
	}
	b.WriteString("\n## Cobertura\n\n")
	for _, c := range r.Coverage {
		fmt.Fprintf(&b, "- %s: %s (%d)\n", md(c.Source), c.Status, c.Count)
	}
	b.WriteString("\n## Parámetros del escaneo\n\n| Parámetro | Valor |\n|---|---|\n")
	for _, row := range params(r) {
		fmt.Fprintf(&b, "| %s | %s |\n", md(row[0]), md(row[1]))
	}
	b.WriteString("\n## Limitaciones\n\n")
	for _, x := range r.Limitations {
		fmt.Fprintf(&b, "- %s\n", md(x))
	}
	b.WriteString("\nNo se garantiza cobertura completa ni seguridad del dominio.\n")
	if groups := techSummary(r); len(groups) > 0 {
		b.WriteString("\n## Resumen técnico\n\n" + techNote(groups) + "\n\n")
		for _, g := range groups {
			fmt.Fprintf(&b, "- %s\n  - %s\n", md(g.Line()), md(g.Compact()))
		}
	}
	b.WriteString("\n---\n" + credit + "\n")
	return b.String()
}

// params lists what was run, for the "Parámetros del escaneo" section.
func params(r recon.Result) [][]string {
	var sources []string
	for _, c := range r.Coverage {
		sources = append(sources, fmt.Sprintf("%s (%s, %d)", c.Source, c.Status, c.Count))
	}
	rows := [][]string{
		{"Tipo de escaneo", ScanKind(r.Profile)},
		{"Inicio", r.StartedAt.UTC().Format("2006-01-02 15:04:05 UTC")},
		{"Fin", r.FinishedAt.UTC().Format("2006-01-02 15:04:05 UTC")},
		{"Duración", r.FinishedAt.Sub(r.StartedAt).Round(time.Second).String()},
		{"Fuentes y técnicas", strings.Join(sources, "; ")},
	}
	if v, ok := r.EffectiveConfig["wordlist"]; ok {
		rows = append(rows, []string{"Wordlist DNS (etiquetas)", fmt.Sprint(v)})
	}
	if v, ok := r.EffectiveConfig["declared_ranges"]; ok {
		rows = append(rows, []string{"Bloques IP declarados", fmt.Sprint(v)})
	}
	if v, ok := r.EffectiveConfig["authorized"]; ok {
		rows = append(rows, []string{"Autorización explícita", fmt.Sprint(v)})
	}
	return rows
}

// LiveStats summarizes how much was found and how much actually answers.
type LiveStats struct {
	Total, Resolved, Responding, C2, C3, C4, C5, NoWeb, Wildcard, Unresolved int
}

// LiveRow is one name that answered over HTTP(S).
type LiveRow struct{ Name, IP, Code, Title, Extra string }

func liveStats(r recon.Result) (LiveStats, []LiveRow) {
	s := LiveStats{Total: len(r.Assets)}
	var rows []LiveRow
	for _, a := range r.Assets {
		if len(a.IPs) == 0 {
			s.Unresolved++
			continue
		}
		s.Resolved++
		if a.Status == "wildcard" { // answers only because the domain answers every name
			s.Wildcard++
			continue
		}
		w, ok := recon.PrimaryWeb(a.Web)
		if !ok {
			s.NoWeb++
			continue
		}
		s.Responding++
		switch {
		case w.StatusCode >= 500:
			s.C5++
		case w.StatusCode >= 400:
			s.C4++
		case w.StatusCode >= 300:
			s.C3++
		default:
			s.C2++
		}
		var extra []string
		for _, c := range a.Web {
			if c.Error == "" && c.StatusCode > 0 && !cdnCode(c.StatusCode) && c.Port != 0 && c.Port != 80 && c.Port != 443 {
				extra = append(extra, fmt.Sprintf("%d:%d", c.Port, c.StatusCode))
			}
		}
		rows = append(rows, LiveRow{a.Name, strings.Join(a.IPs, " "), fmt.Sprint(w.StatusCode), w.Title, strings.Join(extra, " ")})
	}
	return s, rows
}

func md(s string) string {
	s = html.EscapeString(s)
	return strings.NewReplacer("\\", "\\\\", "|", "\\|", "\n", " ", "\r", " ", "[", "\\[", "]", "\\]", "!", "\\!", "`", "\\`").Replace(s)
}

func webSummary(checks []recon.WebCheck) string {
	var parts []string
	for _, check := range checks {
		item := check.Scheme
		if check.StatusCode != 0 {
			item += fmt.Sprintf(" %d", check.StatusCode)
		}
		if check.TLSVersion != "" {
			item += " " + check.TLSVersion
		}
		if !check.CertNotAfter.IsZero() {
			item += " cert expires " + check.CertNotAfter.UTC().Format("2006-01-02")
		}
		if check.Title != "" {
			item += fmt.Sprintf(" %q", check.Title)
		}
		if check.Server != "" {
			item += " server " + check.Server
		}
		if check.CertIssuer != "" {
			item += " issuer " + check.CertIssuer
		}
		if check.Error != "" {
			item += " error: " + check.Error
		}
		parts = append(parts, item)
	}
	return strings.Join(parts, "; ")
}

func htmlData(r recon.Result, o Options) ([]byte, error) {
	stats, live := liveStats(r)
	type weakRow struct {
		Risk          int
		Name, Reasons string
	}
	type covRow struct {
		Source, Status string
		Count, Pct     int
	}
	var weak []weakRow
	for _, a := range weakest(r, 15) {
		l := strings.SplitN(weakLine(a), " | ", 3)
		weak = append(weak, weakRow{a.Risk, a.Name, l[2]})
	}
	maxCov := 1
	for _, c := range r.Coverage {
		maxCov = max(maxCov, c.Count)
	}
	var cov []covRow
	for _, c := range r.Coverage {
		cov = append(cov, covRow{c.Source, c.Status, c.Count, c.Count * 100 / maxCov})
	}
	type ipRow struct{ IP, PTR, Provider, Kind, Ports string }
	var ips []ipRow
	var webs, cnames []string
	for _, i := range r.IPInfo {
		kind := "propia"
		if i.Shared {
			kind = "compartida (CDN/nube)"
		}
		ips = append(ips, ipRow{i.IP, i.PTR, i.Provider, kind, i.PortsLabel()})
	}
	for _, a := range r.Assets {
		if q := quietWeb(a.Web); len(q) > 0 {
			webs = append(webs, a.Name+": "+webSummary(q))
		}
		if len(a.CNAMEs) > 0 {
			cnames = append(cnames, a.Name+": "+strings.Join(a.CNAMEs, ", "))
		}
	}
	var b strings.Builder
	e := page.Execute(&b, struct {
		R         recon.Result
		O         Options
		Cover     [][]string
		Confirmed int
		Params    [][]string
		Stats     LiveStats
		Live      []LiveRow
		Findings  []FindingRow
		Weak      []weakRow
		IPs       []ipRow
		Webs      []string
		CNAMEs    []string
		Changes   []string
		Coverage  []covRow
		Credit    string
		Tech      []techGroup
		TechNote  string
		TechAll   []string
	}{r, o, cover(r, o), confirmed(r), params(r), stats, live, FindingRows(r), weak, ips, webs, cnames, changeLines(o), cov, credit, techSummary(r), techNote(techSummary(r)), techDetail(r)})
	if e != nil {
		return nil, e
	}
	return []byte(b.String()), nil
}
func pdfData(path string, r recon.Result, o Options) error {
	p := gofpdf.New("P", "mm", "A4", "")
	p.SetAuthor(recon.Creator, true)
	p.SetCreator("tyrecon", false)
	p.SetMargins(16, 18, 16)
	p.SetAutoPageBreak(true, 18)
	p.AliasNbPages("")
	p.SetHeaderFunc(func() {
		p.SetXY(16, 18)
		p.SetFont("Helvetica", "B", 9)
		p.SetTextColor(45, 45, 45)
		p.Cell(0, 7, "tyrecon  |  reconocimiento de subdominios")
		p.Ln(9)
		p.SetDrawColor(120, 130, 142)
		p.Line(16, 27, 194, 27)
		p.Ln(5)
	})
	p.SetFooterFunc(func() {
		p.SetY(-14)
		p.SetFont("Helvetica", "", 8)
		p.CellFormat(0, 8, pdfLatin(fmt.Sprintf("%s  |  %s  |  Pagina %d/{nb}", r.Domain, o.Classification, p.PageNo())), "", 0, "C", false, 0, "")
	})
	p.AddPage()
	p.SetFont("Helvetica", "B", 22)
	p.MultiCell(0, 12, "Reconocimiento de subdominios", "", "L", false)
	p.SetFont("Helvetica", "", 11)
	var sheet []string
	for _, row := range cover(r, o) {
		sheet = append(sheet, row[0]+": "+row[1])
	}
	p.MultiCell(0, 7, pdfLatin(strings.Join(sheet, "\n")), "", "L", false)
	section := func(title, body string) {
		p.Ln(5)
		p.SetFont("Helvetica", "B", 14)
		p.SetTextColor(60, 60, 60)
		p.MultiCell(0, 9, title, "", "L", false)
		p.SetFont("Helvetica", "", 10)
		p.SetTextColor(30, 30, 30)
		if body != "" {
			p.MultiCell(0, 6, pdfLatin(body), "", "L", false)
		}
	}
	tableSection := func(title, note string, widths []float64, head []string, rows [][]string, empty string) {
		if len(rows) == 0 {
			section(title, empty)
			return
		}
		if p.GetY() > 240 {
			p.AddPage()
		}
		section(title, note)
		p.Ln(1)
		pdfTable(p, widths, head, rows)
	}
	section("Resumen ejecutivo", fmt.Sprintf("Se identificaron %d nombres. Su presencia en una fuente no confirma resolucion DNS actual. El resultado tiene estado %s.", len(r.Assets), r.Status))
	section("Estadisticas", fmt.Sprintf("Subdominios unicos: %d\nFuentes consultadas: %d\nActivos confirmados: %d", len(r.Assets), len(r.Coverage), confirmed(r)))
	pst, plive := liveStats(r)
	section("Totales", fmt.Sprintf("Total encontrados: %d\nResuelven (IP): %d\nResponden HTTP: %d (2xx %d, 3xx %d, 4xx %d, 5xx %d)\nResuelven sin respuesta web: %d\nResuelven solo por wildcard (no se cuentan): %d\nNo resuelven: %d", pst.Total, pst.Resolved, pst.Responding, pst.C2, pst.C3, pst.C4, pst.C5, pst.NoWeb, pst.Wildcard, pst.Unresolved))
	var liveRows [][]string
	for _, l := range plive {
		liveRows = append(liveRows, []string{l.Name, l.IP, l.Code, l.Title, l.Extra})
	}
	tableSection(fmt.Sprintf("Activos funcionando (%d)", len(plive)), "", []float64{56, 32, 14, 46, 30}, []string{"Subdominio", "IP", "HTTP", "Título", "Puertos alternos"}, liveRows, "Ningun nombre respondio por HTTP en esta ejecucion.")
	section("Graficos", "Distribucion de activos por estado (resultados observados)")
	stats := Statistics(r)
	keys := make([]string, 0, len(stats.Status))
	for key := range stats.Status {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if p.GetY() > 250 {
			p.AddPage()
		}
		p.SetFont("Helvetica", "", 9)
		p.Cell(45, 7, pdfLatin(key))
		p.SetFillColor(11, 110, 153)
		width := float64(stats.Status[key]) * 80 / float64(max(1, len(r.Assets)))
		p.Rect(p.GetX(), p.GetY()+1, width, 5, "F")
		p.SetX(145)
		p.Cell(0, 7, fmt.Sprint(stats.Status[key]))
		p.Ln(8)
	}
	var invRows [][]string
	for _, a := range r.Assets {
		invRows = append(invRows, []string{a.Name, a.Status, a.Provider, strings.Join(a.Sources, ", ")})
	}
	tableSection("Inventario completo", "", []float64{62, 28, 28, 60}, []string{"Subdominio", "Estado", "Proveedor", "Fuentes"}, invRows, "Sin nombres.")
	section("Inteligencia DNS", "Las direcciones IP incluidas provienen de consultas A/AAAA realizadas solo en el escaneo completo. En los demas tipos de escaneo, no se comprobo la resolucion actual.")
	var cnameLines []string
	for _, a := range r.Assets {
		if len(a.CNAMEs) > 0 {
			cnameLines = append(cnameLines, a.Name+": "+strings.Join(a.CNAMEs, ", "))
		}
	}
	if len(cnameLines) == 0 {
		cnameLines = append(cnameLines, "No se observaron CNAME en esta ejecucion.")
	}
	section("Infraestructura", strings.Join(cnameLines, "\n")+"\nASN, proveedor y CDN no identificados.")
	var webRows [][]string
	for _, a := range r.Assets {
		for _, w := range quietWeb(a.Web) {
			target := fmt.Sprintf("%s:%d", w.Scheme, w.Port)
			cert := ""
			if w.CertIssuer != "" {
				cert = w.CertIssuer
				if !w.CertNotAfter.IsZero() {
					cert += " · vence " + w.CertNotAfter.UTC().Format("2006-01-02")
				}
			}
			if w.CertError != "" {
				cert += " (" + w.CertError + ")"
			}
			webRows = append(webRows, []string{a.Name, target, fmt.Sprint(w.StatusCode), w.Title, w.Server, cert})
		}
	}
	tableSection("Servicios web y certificados", "", []float64{44, 18, 14, 38, 26, 38}, []string{"Subdominio", "Destino", "HTTP", "Título", "Servidor", "Certificado"}, webRows, "No se realizaron comprobaciones web en este tipo de escaneo.")
	section("Cambios desde el escaneo anterior", strings.Join(changeLines(o), "\n")+"\nNo se infiere eliminacion de lo no observado.")
	var ipRows [][]string
	for _, i := range r.IPInfo {
		kind := "propia"
		if i.Shared {
			kind = "compartida"
		}
		ipRows = append(ipRows, []string{i.IP, i.PTR, i.Provider, kind, i.PortsLabel()})
	}
	tableSection("Direcciones IP", "", []float64{38, 54, 30, 24, 32}, []string{"IP", "DNS inverso", "Proveedor", "Tipo", "Puertos abiertos"}, ipRows, "Sin direcciones analizadas.")
	var weakRows [][]string
	for _, a := range weakest(r, 15) {
		l := strings.SplitN(weakLine(a), " | ", 3)
		weakRows = append(weakRows, []string{fmt.Sprint(a.Risk), a.Name, l[2]})
	}
	tableSection("Activos con menor seguridad", "Puntaje de riesgo: alta 10, media 4, baja 1. Priorizacion de pistas, no CVSS.", []float64{16, 58, 104}, []string{"Riesgo", "Activo", "Motivos"}, weakRows, "Ningun activo acumulo pistas de riesgo.")
	var findRows [][]string
	for _, f := range FindingRows(r) {
		findRows = append(findRows, []string{strings.ToUpper(f.Severity), f.Where, f.Title, f.Detail})
	}
	tableSection(fmt.Sprintf("Hallazgos priorizados (%d)", len(findRows)), "Son pistas a verificar, no vulnerabilidades confirmadas.", []float64{20, 44, 48, 66}, []string{"Severidad", "Dónde", "Hallazgo", "Detalle"}, findRows, "Sin hallazgos. Esto no garantiza la seguridad del dominio.")
	var covRows [][]string
	for _, c := range r.Coverage {
		covRows = append(covRows, []string{c.Source, c.Status, fmt.Sprint(c.Count), c.Error})
	}
	tableSection("Cobertura real", "", []float64{62, 28, 20, 68}, []string{"Fuente", "Estado", "Nombres", "Nota"}, covRows, "Sin fuentes.")
	tableSection("Parametros del escaneo", "", []float64{50, 128}, []string{"Parámetro", "Valor"}, params(r), "")
	section("Evidencias y limitaciones", strings.Join(r.Limitations, "\n"))
	method := "Se consolidaron nombres de las fuentes configuradas. No se realizaron pruebas de explotacion. No se garantiza cobertura completa ni seguridad del dominio."
	groups := techSummary(r)
	if len(groups) == 0 {
		section("Metodologia y conclusion", method+"\n\n"+credit)
	} else {
		section("Metodologia y conclusion", method)
		var tl []string
		for _, g := range groups {
			tl = append(tl, "- "+g.Line()+"\n  "+g.Compact())
		}
		section("Resumen tecnico", techNote(groups)+"\n"+strings.Join(tl, "\n")+"\n\n"+credit)
	}
	return p.OutputFileAndClose(path)
}

func pdfLatin(s string) string {
	encoded, err := encoding.ReplaceUnsupported(charmap.Windows1252.NewEncoder()).Bytes([]byte(strings.ToValidUTF8(s, "?")))
	if err != nil {
		return "?"
	}
	return string(encoded)
}

func issueTitles(is []recon.Issue) string {
	var t []string
	for _, i := range is {
		t = append(t, i.Severity+": "+i.Title)
	}
	return strings.Join(t, "; ")
}
