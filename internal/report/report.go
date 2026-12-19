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
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/tyzero-security/tyrecon/internal/i18n"
	"github.com/tyzero-security/tyrecon/internal/recon"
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
func ScanKind(profile string, noPorts bool) string { return scanKind(profile, noPorts) }

// scanKind adds that no ports were probed when the scan ran with --sin-puertos (or answer p in the console).
func scanKind(profile string, noPorts bool) string {
	switch profile {
	case "standard":
		if noPorts {
			return i18n.T("Solo DNS, web y TLS (sin conexiones a puertos)")
		}
		return i18n.T("Completo (fuentes públicas, DNS, web y TLS)")
	case "passive":
		return i18n.T("Solo fuentes públicas (sin consultas al objetivo)")
	case "inventory":
		return i18n.T("Importación de una lista (sin consultas de red)")
	}
	return profile
}

// credit appears once at the end of every report.
const credit = "Generado con tyrecon · Created by TyZero"

// cover is the fact sheet at the top of every report. The analyst appears here and nowhere else.
func cover(r recon.Result, o Options) [][]string {
	rows := [][]string{{i18n.T("Dominio"), r.Domain}}
	if o.Owner != "" {
		rows = append(rows, []string{i18n.T("Analista"), i18n.T(o.Owner)})
	}
	if o.Company != "" {
		rows = append(rows, []string{i18n.T("Empresa"), o.Company})
	}
	rows = append(rows, []string{i18n.T("Fecha"), stamp(r.StartedAt)}, []string{i18n.T("Estado"), i18n.T(r.Status)},
		[]string{i18n.T("Clasificación"), i18n.T(o.Classification)}, []string{"ID", r.ID})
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
	kind := i18n.T("propia")
	if i.Shared {
		kind = i18n.T("compartida (CDN/nube)")
	}
	return fmt.Sprintf("%s | %s | %s | %s | puertos: %s", i.IP, i.PTR, i.Provider, kind, i.PortsLabel())
}

func changeLines(o Options) []string {
	if !o.HasPrevious {
		return []string{i18n.T("Primer escaneo de este dominio: no hay base de comparación.")}
	}
	lines := []string{fmt.Sprintf(i18n.T("Activos nuevos: %d. No observados de nuevo: %d (no se interpreta como eliminación)."), len(o.NewNames), len(o.GoneNames))}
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
	if len(f) == 0 || owner == "No indicado" {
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
		o.Classification = "Sin clasificar" // canonical; translated where it is shown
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
	_ = w.Write([]string{"subdominio", "estado", i18n.T("fuentes"), "ips", "cname", "evidencias", "web", "http", "titulo", "puertos_alternos", "proveedor", "hallazgos"})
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
		row := []string{x.Name, x.Status, strings.Join(x.Sources, "; "), strings.Join(x.IPs, "; "), strings.Join(x.CNAMEs, "; "), strings.Join(refs, "; "), webSummary(x.Web), code, title, strings.Join(extra, " "), x.Provider, issueTitles(x.Issues)}
		for i := range row {
			row[i] = csvCell(row[i])
		}
		_ = w.Write(row)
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

// params lists what was run, for the "Parámetros del escaneo" section.
func params(r recon.Result) [][]string {
	var sources []string
	for _, c := range r.Coverage {
		sources = append(sources, fmt.Sprintf("%s (%s, %d)", i18n.T(c.Source), i18n.T(c.Status), c.Count))
	}
	rows := [][]string{
		{i18n.T("Tipo de escaneo"), scanKind(r.Profile, r.NoPorts)},
		{i18n.T("Inicio"), isoUTC(r.StartedAt)},
		{i18n.T("Fin"), isoUTC(r.FinishedAt)},
		{i18n.T("Duración"), duration(r)},
		{i18n.T("Fuentes y técnicas"), strings.Join(sources, "; ")},
	}
	if v, ok := r.EffectiveConfig["wordlist"]; ok {
		rows = append(rows, []string{i18n.T("Lista de etiquetas DNS"), fmt.Sprint(v)})
	}
	if v, ok := r.EffectiveConfig["declared_ranges"]; ok {
		rows = append(rows, []string{i18n.T("Bloques IP declarados"), fmt.Sprint(v)})
	}
	if v, ok := r.EffectiveConfig["authorized"]; ok {
		rows = append(rows, []string{i18n.T("Autorización declarada"), fmt.Sprint(v)})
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
			item += i18n.T(" certificado vence ") + check.CertNotAfter.UTC().Format("2006-01-02")
		}
		if check.Title != "" {
			item += fmt.Sprintf(" %q", check.Title)
		}
		if check.Server != "" {
			item += i18n.T(" servidor ") + check.Server
		}
		if check.CertIssuer != "" {
			item += i18n.T(" emisor ") + check.CertIssuer
		}
		if check.CertError != "" {
			item += " certificado no verificado: " + check.CertError
		}
		if check.Error != "" {
			item += i18n.T(" error: ") + check.Error
		}
		parts = append(parts, item)
	}
	return strings.Join(parts, "; ")
}

func issueTitles(is []recon.Issue) string {
	var t []string
	for _, i := range is {
		t = append(t, i.Severity+": "+i.Title)
	}
	return strings.Join(t, "; ")
}

// stamp writes a local time as ISO 8601 with its zone offset.
func stamp(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04 -07:00")
}

func isoUTC(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

func duration(r recon.Result) string {
	if r.StartedAt.IsZero() || r.FinishedAt.IsZero() || r.FinishedAt.Before(r.StartedAt) {
		return "-"
	}
	return r.FinishedAt.Sub(r.StartedAt).Round(time.Second).String()
}

// csvCell neutralizes spreadsheet formulas: a text cell that starts with = + - @ (or a control
// character) gets a leading apostrophe. Plain numbers are left as they are. results.json is not touched.
func csvCell(s string) string {
	if s == "" {
		return s
	}
	if strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		if _, err := strconv.ParseFloat(s, 64); err != nil {
			return "'" + s
		}
	}
	return s
}

// pdfLatin converts text to Windows-1252 for the core PDF fonts; anything outside it becomes "?".
func pdfLatin(s string) string {
	enc := charmap.Windows1252.NewEncoder()
	var b strings.Builder
	for _, c := range strings.ToValidUTF8(s, "?") {
		switch {
		case c < 0x20 && c != '\n' && c != '\t':
			b.WriteByte('?')
		case c < 0x80:
			b.WriteRune(c)
		default:
			if out, err := enc.Bytes([]byte(string(c))); err == nil {
				b.Write(out)
			} else {
				b.WriteByte('?')
			}
		}
	}
	return b.String()
}
