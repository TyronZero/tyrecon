package report

import (
	"strings"

	"github.com/phpdave11/gofpdf"
)

const (
	tableLine   = 4.4  // mm per text line
	tablePadY   = 1.2  // mm above and below the text of a row
	tableBottom = 279. // A4 height minus the page break margin
)

// pdfTable draws a table with fixed column widths. Cell text wraps inside its cell (nothing is
// cut), every row is as tall as its tallest cell, and the header repeats on each new page.
// It never splits a row across pages.
func pdfTable(p *gofpdf.Fpdf, widths []float64, head []string, rows [][]string) {
	p.SetCellMargin(1)
	header := func() {
		p.SetFont("Helvetica", "B", 8.5)
		p.SetFillColor(41, 44, 48)
		p.SetTextColor(255, 255, 255)
		x, y := p.GetXY()
		for i, h := range head {
			p.Rect(x, y, widths[i], 7, "F")
			p.SetXY(x, y+1.2)
			p.CellFormat(widths[i], 4.6, pdfLatin(h), "", 0, "L", false, 0, "")
			x += widths[i]
		}
		p.SetXY(p.GetX()-sum(widths), y+7)
		p.SetTextColor(30, 30, 30)
	}
	left := p.GetX()
	header()
	p.SetFont("Helvetica", "", 8.5)
	for n, row := range rows {
		cells := make([][]string, len(widths))
		lines := 1
		for i := range widths {
			text := ""
			if i < len(row) {
				text = strings.TrimSpace(row[i])
			}
			var split []string
			for _, l := range p.SplitLines([]byte(pdfLatin(text)), widths[i]) {
				split = append(split, string(l))
			}
			if len(split) == 0 {
				split = []string{""}
			}
			cells[i] = split
			lines = max(lines, len(split))
		}
		h := float64(lines)*tableLine + 2*tablePadY
		if p.GetY()+h > tableBottom {
			p.AddPage()
			p.SetX(left)
			header()
			p.SetFont("Helvetica", "", 8.5)
		}
		x, y := left, p.GetY()
		if n%2 == 1 {
			p.SetFillColor(244, 246, 248)
			p.Rect(left, y, sum(widths), h, "F")
		}
		p.SetDrawColor(222, 226, 230)
		p.Line(left, y+h, left+sum(widths), y+h)
		for i, w := range widths {
			p.SetXY(x, y+tablePadY)
			for _, l := range cells[i] {
				p.CellFormat(w, tableLine, l, "", 2, "L", false, 0, "")
			}
			x += w
		}
		p.SetXY(left, y+h)
	}
	p.SetCellMargin(0)
	p.Ln(2)
}

func sum(v []float64) (t float64) {
	for _, x := range v {
		t += x
	}
	return
}
