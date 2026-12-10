package report

import (
	"strings"

	"github.com/phpdave11/gofpdf"
)

const (
	tableLine   = 4.3  // mm per text line
	tablePadY   = 1.1  // mm above and below the text of a row
	tableBottom = 279. // A4 height minus the page break margin
	tableFont   = 8.5
	headHeight  = 6.5
)

type tableRow struct {
	cells [][]string
	sizes []float64
	h     float64
}

// layoutRow wraps every cell inside its column. A cell whose longest word (an IPv6 address, a long
// host name) does not fit gets a smaller font instead of being cut in the middle.
func layoutRow(p *gofpdf.Fpdf, widths []float64, row []string) tableRow {
	t := tableRow{cells: make([][]string, len(widths)), sizes: make([]float64, len(widths))}
	lines := 1
	for i, w := range widths {
		text := ""
		if i < len(row) {
			text = pdfLatin(strings.TrimSpace(row[i]))
		}
		size := tableFont
		p.SetFontSize(size)
		widest := 0.
		for _, tok := range strings.Fields(text) {
			widest = max(widest, p.GetStringWidth(tok))
		}
		if room := w - 2; widest > room {
			size = max(5.5, tableFont*room/widest*0.97)
			p.SetFontSize(size)
		}
		var split []string
		for _, l := range p.SplitLines([]byte(text), w) {
			split = append(split, string(l))
		}
		if len(split) == 0 {
			split = []string{""}
		}
		t.cells[i], t.sizes[i] = split, size
		lines = max(lines, len(split))
	}
	// A row never exceeds a page: longer cells are cut and say so.
	if usable := tableBottom - 16 - headHeight - 2*tablePadY; lines > int(usable/tableLine)-1 {
		maxLines := int(usable/tableLine) - 1
		for i := range t.cells {
			if len(t.cells[i]) > maxLines {
				t.cells[i] = append(t.cells[i][:maxLines-1], "(continúa en results.json)")
			}
		}
		lines = maxLines
	}
	p.SetFontSize(tableFont)
	t.h = float64(lines)*tableLine + 2*tablePadY
	return t
}

// pdfTable draws a table with fixed column widths. Rows are as tall as their tallest cell and are
// never split across pages; the header repeats on each page. A table does not start where fewer
// than two rows fit, and a lone last row is not left by itself on a new page.
func pdfTable(p *gofpdf.Fpdf, widths []float64, head []string, rows [][]string) {
	p.SetCellMargin(1)
	defer p.SetCellMargin(0)
	total := sum(widths)
	left := p.GetX()
	p.SetFont("Helvetica", "", tableFont)
	laid := make([]tableRow, len(rows))
	for i, r := range rows {
		laid[i] = layoutRow(p, widths, r)
	}
	header := func() {
		if head == nil {
			return
		}
		p.SetFont("Helvetica", "", 8)
		p.SetTextColor(111, 106, 97)
		y := p.GetY()
		for i, h := range head {
			p.SetXY(left+sum(widths[:i]), y+1)
			p.CellFormat(widths[i], 4.5, pdfLatin(h), "", 0, "L", false, 0, "")
		}
		p.SetDrawColor(52, 49, 44)
		p.SetLineWidth(0.26)
		p.Line(left, y+headHeight, left+total, y+headHeight)
		p.SetXY(left, y+headHeight)
		p.SetFont("Helvetica", "", tableFont)
		p.SetTextColor(52, 49, 44)
	}
	startNeed := 0.
	if head != nil {
		startNeed = headHeight
	}
	for i := 0; i < len(laid) && i < 2; i++ {
		startNeed += laid[i].h
	}
	if p.GetY()+startNeed > tableBottom {
		p.AddPage()
	}
	p.SetX(left)
	header()
	for n, row := range laid {
		need := row.h
		if n == len(laid)-2 { // keep the last two rows together
			need += laid[n+1].h
		}
		if p.GetY()+need > tableBottom {
			p.AddPage()
			p.SetX(left)
			header()
		}
		y := p.GetY()
		for i, w := range widths {
			p.SetFontSize(row.sizes[i])
			p.SetXY(left+sum(widths[:i]), y+tablePadY)
			for _, l := range row.cells[i] {
				p.CellFormat(w, tableLine, l, "", 2, "L", false, 0, "")
			}
		}
		p.SetFontSize(tableFont)
		p.SetDrawColor(224, 220, 212)
		p.SetLineWidth(0.26)
		p.Line(left, y+row.h, left+total, y+row.h)
		p.SetXY(left, y+row.h)
	}
	p.Ln(2)
}

func sum(v []float64) (t float64) {
	for _, x := range v {
		t += x
	}
	return
}
