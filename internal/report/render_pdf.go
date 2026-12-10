package report

import (
	"fmt"
	"strings"

	"github.com/TyronZero/tyrecon/internal/recon"
	"github.com/phpdave11/gofpdf"
)

// Column widths (mm) of the PDF tables; each sums to the 178 mm text width.
var (
	wFigures = []float64{52, 37, 52, 37}
	wGroup   = []float64{26, 12, 46, 22, 72}
	wOwn     = []float64{46, 46, 20, 11, 38, 17}
	wFinding = []float64{17, 50, 74, 37}
	wExcept  = []float64{66, 20, 92}
	wCover   = []float64{58, 26, 18, 76}
	wParams  = []float64{50, 128}
	wIPs     = []float64{38, 44, 20, 18, 58}
	wInv     = []float64{74, 30, 40, 34}
)

const maxPDFList = 12 // names listed in one cell before "y N más"

func capList(items []string, limit int) string {
	if len(items) <= limit {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s y %d más (lista completa en results.json)", strings.Join(items[:limit], ", "), len(items)-limit)
}

// pdfCompress is false only in tests, which read the page text without inflating streams.
var pdfCompress = true

func pdfData(path string, r recon.Result, o Options) error {
	v := buildView(r, o)
	p := gofpdf.New("P", "mm", "A4", "")
	p.SetCompression(pdfCompress)
	p.SetAuthor(recon.Creator, true)
	p.SetCreator("tyrecon", true)
	p.SetTitle(pdfLatin("Informe de reconocimiento · "+r.Domain), false)
	p.SetMargins(16, 16, 16)
	p.SetAutoPageBreak(true, 18)
	p.AliasNbPages("")
	p.SetFooterFunc(func() {
		p.SetY(-14)
		p.SetFont("Helvetica", "", 8)
		p.SetTextColor(111, 106, 97)
		p.CellFormat(120, 8, pdfLatin(r.Domain+" · "+o.Classification), "", 0, "L", false, 0, "")
		p.CellFormat(0, 8, pdfLatin(fmt.Sprintf("Página %d de {nb}", p.PageNo())), "", 0, "R", false, 0, "")
	})
	ink := func() { p.SetTextColor(52, 49, 44) }
	muted := func() { p.SetTextColor(111, 106, 97) }
	need := func(h float64) {
		if p.GetY()+h > tableBottom {
			p.AddPage()
		}
	}
	para := func(s string, size float64, soft bool) {
		p.SetFont("Helvetica", "", size)
		if soft {
			muted()
		} else {
			ink()
		}
		p.MultiCell(0, size*0.5, pdfLatin(s), "", "L", false)
		ink()
	}
	h2 := func(title string) {
		need(40)
		p.Ln(6)
		p.SetFont("Helvetica", "", 14)
		ink()
		p.CellFormat(0, 8, pdfLatin(title), "", 1, "L", false, 0, "")
		p.SetDrawColor(52, 49, 44)
		p.SetLineWidth(0.26)
		p.Line(16, p.GetY(), 194, p.GetY())
		p.Ln(3)
	}
	h3 := func(title string) {
		need(32)
		p.Ln(3)
		para(title, 10.5, false)
		p.Ln(1)
	}
	p.AddPage()
	p.SetFont("Helvetica", "", 21)
	ink()
	p.CellFormat(0, 11, "Informe de reconocimiento", "", 1, "L", false, 0, "")
	para(r.Domain, 12, true)
	p.Ln(3)
	for _, row := range v.Cover {
		if row[0] == "Dominio" {
			continue
		}
		p.SetFont("Helvetica", "", 9.5)
		muted()
		p.CellFormat(30, 5.2, pdfLatin(row[0]), "", 0, "L", false, 0, "")
		ink()
		p.MultiCell(0, 5.2, pdfLatin(row[1]), "", "L", false)
	}

	h2("Resumen ejecutivo")
	para(noteResolution, 9.5, true)
	p.Ln(2)
	var fig [][]string
	for i := 0; i < len(v.Figures); i += 2 {
		fig = append(fig, append(append([]string{}, v.Figures[i]...), v.Figures[i+1]...))
	}
	pdfTable(p, wFigures, nil, fig)
	if len(v.Top) > 0 {
		h3("Hallazgos de mayor severidad")
		for _, g := range v.Top {
			need(12)
			p.SetFont("Helvetica", "", 9.5)
			switch g.Severity {
			case "alta":
				p.SetTextColor(155, 44, 34)
			case "media":
				p.SetTextColor(138, 90, 18)
			default:
				muted()
			}
			p.CellFormat(16, 5, pdfLatin(sevLabel(g.Severity)), "", 0, "L", false, 0, "")
			ink()
			p.MultiCell(0, 5, pdfLatin(g.Title+" ("+plural(len(g.Affected), "afectado", "afectados")+")"), "", "L", false)
		}
	}
	if v.RiskLine != "" {
		p.Ln(2)
		para(noteRisk+": "+v.RiskLine+".", 9, true)
	}

	h2("Superficie expuesta")
	para(fmt.Sprintf("%s con dirección IP, en %s de infraestructura compartida y %d con IP propia.", plural(len(v.Own)+groupedAssets(v.Shared), "activo", "activos"), plural(len(v.Shared), "grupo", "grupos"), len(v.Own)), 9.5, true)
	if len(v.Shared) > 0 {
		para("Los nombres de los grupos son relativos a "+r.Domain+" (@ es el propio dominio).", 9, true)
	}
	for _, g := range v.Shared {
		h3(g.Header())
		sub := plural(len(g.Assets), "activo", "activos") + "."
		if c := g.CommonLine(); c != "" {
			sub += " " + c + "."
		}
		para(sub, 9, true)
		p.Ln(1)
		var rows [][]string
		for _, a := range g.Sets {
			rows = append(rows, []string{a.Status, a.Code, a.Title, a.Extra, strings.Join(a.Names, ", ")})
		}
		pdfTable(p, wGroup, []string{"Estado", "HTTP", "Título", "Excepciones", "Activos"}, rows)
	}
	if len(v.Own) > 0 {
		h3("Activos con IP propia")
		var rows [][]string
		for _, a := range v.Own {
			rows = append(rows, []string{a.Name, a.IP, a.Status, a.Code, a.Title, a.Extra})
		}
		pdfTable(p, wOwn, []string{"Activo", "IP", "Estado", "HTTP", "Título", "Puertos alt."}, rows)
	}

	h2(fmt.Sprintf("Hallazgos (%d)", len(v.Findings)))
	if len(v.Findings) == 0 {
		para("Sin hallazgos.", 9.5, false)
	} else {
		var rows [][]string
		for _, g := range v.Findings {
			rows = append(rows, []string{sevLabel(g.Severity), g.Title, plural(len(g.Affected), "afectado", "afectados") + ": " + g.List(maxPDFList), g.Detail})
		}
		pdfTable(p, wFinding, []string{"Severidad", "Hallazgo", "Afectados", "Detalle"}, rows)
	}
	h3("Excepciones web y certificados")
	if len(v.Exceptions) == 0 {
		para("Sin certificados caducados, por caducar o no confiables, ni respuestas 5xx del origen.", 9.5, false)
	} else {
		var rows [][]string
		for _, e := range v.Exceptions {
			rows = append(rows, []string{e.Problem, e.Target, capList(e.Names, maxPDFList)})
		}
		pdfTable(p, wExcept, []string{"Problema", "Destino", "Activos"}, rows)
	}

	h2("Cambios desde el escaneo anterior")
	para(strings.Join(v.Changes, "\n"), 9.5, false)

	h2("Cobertura y limitaciones")
	var cov [][]string
	for _, c := range v.Coverage {
		cov = append(cov, []string{c.Source, c.Status, fmt.Sprint(c.Count), c.Note})
	}
	if len(cov) > 0 {
		pdfTable(p, wCover, []string{"Fuente", "Estado", "Nombres", "Nota"}, cov)
	}
	para(noteMethod+" "+noteFindings, 9.5, false)
	for _, l := range v.Limits {
		p.Ln(1)
		para("- "+l, 9.5, false)
	}

	h2("Parámetros del escaneo")
	pdfTable(p, wParams, []string{"Parámetro", "Valor"}, v.Params)

	h2("Apéndice técnico")
	if len(v.Tech) > 0 {
		h3(noteTechTitle)
		para(v.TechNote, 9, true)
		for _, g := range v.Tech {
			p.Ln(1.5)
			need(16)
			para(g.Line(), 9.5, false)
			para(g.CompactFor(r.Domain), 8.5, true)
		}
	}
	h3("Direcciones IP")
	var ips [][]string
	for _, i := range v.IPs {
		ips = append(ips, []string{i.IP, i.PTR, i.Provider, i.Kind, i.Ports})
	}
	if len(ips) == 0 {
		para("Sin direcciones analizadas.", 9.5, false)
	} else {
		pdfTable(p, wIPs, []string{"IP", "DNS inverso", "Proveedor", "Tipo", "Puertos abiertos"}, ips)
	}
	if len(v.CNAMEs) > 0 {
		h3("CNAME observados")
		for _, c := range v.CNAMEs {
			para("- "+c, 8.5, false)
		}
	}
	h3("Inventario")
	var inv [][]string
	for _, a := range v.Inventory {
		inv = append(inv, []string{a.Name, a.Status, a.Provider, a.Sources})
	}
	if len(inv) == 0 {
		para("Sin activos.", 9.5, false)
	} else {
		pdfTable(p, wInv, []string{"Activo", "Estado", "Proveedor", "Fuentes"}, inv)
	}
	p.Ln(2)
	para(credit, 8.5, true)
	return p.OutputFileAndClose(path)
}
