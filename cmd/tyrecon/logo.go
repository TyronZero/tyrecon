package main

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// Block letters of the wordmark, six rows each. They are joined letter by letter and padded to a
// common width, so spacing stays even.
var logoGlyphs = map[rune][6]string{
	'T': {"████████╗", "╚══██╔══╝", "   ██║   ", "   ██║   ", "   ██║   ", "   ╚═╝   "},
	'Y': {"██╗   ██╗", "╚██╗ ██╔╝", " ╚████╔╝ ", "  ╚██╔╝  ", "   ██║   ", "   ╚═╝   "},
	'R': {"██████╗ ", "██╔══██╗", "██████╔╝", "██╔══██╗", "██║  ██║", "╚═╝  ╚═╝"},
	'E': {"███████╗", "██╔════╝", "█████╗  ", "██╔══╝  ", "███████╗", "╚══════╝"},
	'C': {" ██████╗", "██╔════╝", "██║     ", "██║     ", "╚██████╗", " ╚═════╝"},
	'O': {" ██████╗ ", "██╔═══██╗", "██║   ██║", "██║   ██║", "╚██████╔╝", " ╚═════╝ "},
	'N': {"███╗   ██╗", "████╗  ██║", "██╔██╗ ██║", "██║╚██╗██║", "██║ ╚████║", "╚═╝  ╚═══╝"},
}

// logoRows returns the plain text rows of the wordmark.
func logoRows(word string) []string {
	rows := make([]string, 6)
	for _, l := range word {
		g := logoGlyphs[l]
		w := 0
		for _, r := range g {
			w = max(w, len([]rune(r)))
		}
		for i := range rows {
			rows[i] += g[i] + strings.Repeat(" ", w-len([]rune(g[i])))
		}
	}
	return rows
}

// logo draws the wordmark at rest.
func logo(width int) string { return logoSweep(width, -100) }

// logoSweep draws the wordmark with a slanted glint centred on column pos (col + 2*row).
// It returns "" when the wordmark does not fit the width.
func logoSweep(width, pos int) string {
	rows := logoRows("TYRECON")
	if len([]rune(rows[0]))+3 > width {
		return ""
	}
	solid := lipgloss.NewStyle().Foreground(cAccent)
	hot := lipgloss.NewStyle().Foreground(cHot).Bold(true)
	shadow := lipgloss.NewStyle().Foreground(cFaint)
	var b strings.Builder
	for y, row := range rows {
		b.WriteString("  ")
		for x, c := range []rune(row) {
			near := x+2*y >= pos-3 && x+2*y <= pos+3
			switch {
			case c == '█' && near:
				b.WriteString(hot.Render("█"))
			case c == '█':
				b.WriteString(solid.Render("█"))
			case c == ' ':
				b.WriteByte(' ')
			case near:
				b.WriteString(solid.Render(string(c)))
			default:
				b.WriteString(shadow.Render(string(c)))
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}
