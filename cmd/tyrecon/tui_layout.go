package main

import (
	"github.com/tyzero-security/tyrecon/internal/i18n"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// wrapText breaks s into lines of at most width cells at word boundaries; a word wider than a line
// is hard-split by cell width. Continuation lines start with indent. maxLines > 0 cuts the rest with "…".
func wrapText(s string, width int, indent string, maxLines int) []string {
	iw := lipgloss.Width(indent)
	width = max(width, iw+4)
	var lines []string
	cur, curW, has := "", 0, false
	begin := func() {
		cur, curW, has = "", 0, false
		if len(lines) > 0 {
			cur, curW = indent, iw
		}
	}
	push := func() { lines = append(lines, cur); begin() }
	begin()
	for _, w := range strings.Fields(s) {
		for w != "" {
			ww := lipgloss.Width(w)
			switch {
			case !has && curW+ww <= width:
				cur, curW, has, w = cur+w, curW+ww, true, ""
			case !has: // wider than the line: take what fits (at least one rune) and go on
				r := []rune(w)
				n, cw := 0, curW
				for _, c := range r {
					if rw := lipgloss.Width(string(c)); cw+rw > width && n > 0 {
						break
					} else {
						cw += rw
						n++
					}
				}
				cur, has, w = cur+string(r[:n]), true, string(r[n:])
				push()
			case curW+1+ww <= width:
				cur, curW, w = cur+" "+w, curW+1+ww, ""
			default:
				push()
			}
		}
	}
	if has {
		lines = append(lines, cur)
	}
	if maxLines > 0 && len(lines) > maxLines {
		lines = lines[:maxLines]
		r := []rune(lines[maxLines-1])
		if len(r) >= width {
			r = r[:width-1]
		}
		lines[maxLines-1] = string(r) + "…"
	}
	return lines
}

// priorityLimitation marks the notices the user must read whole: dead, nonexistent, historic or unstable DNS.
func priorityLimitation(l string) bool {
	for _, p := range []string{"El DNS no respondió", "El dominio ", "DNS inestable", "El resolvedor del sistema falló"} {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	return false
}

// limitationLines shows the first two limitations plus any priority one, wrapped to width. Priority
// notices and the first one are never cut; the others take at most 3 lines.
func limitationLines(limits []string, width int) []string {
	var out []string
	for i, l := range limits {
		pri := i == 0 || priorityLimitation(l)
		if i >= 2 && !pri {
			continue
		}
		maxL := 3
		if pri {
			maxL = 0
		}
		for k, ln := range wrapText(i18n.T(l), width-4, "", maxL) { // priority is decided on the Spanish text, the wrapping on the shown one
			mark := "  "
			if k == 0 {
				mark = tag("!") + " "
			}
			out = append(out, " "+mark+faint.Render(ln))
		}
	}
	return out
}

// keysFit lays the key hints out in as many lines as the width needs, never cutting a hint.
func keysFit(width int, pairs ...string) string {
	var lines []string
	cur, curW := "", 1
	for i := 0; i+1 < len(pairs); i += 2 {
		part := text.Bold(true).Render(pairs[i]) + " " + faint.Render(i18n.T(pairs[i+1]))
		w := lipgloss.Width(part)
		if cur != "" && curW+3+w > width {
			lines = append(lines, " "+cur)
			cur, curW = "", 1
		}
		if cur != "" {
			cur += faint.Render("   ")
			curW += 3
		}
		cur += part
		curW += w
	}
	lines = append(lines, " "+cur)
	return strings.Join(lines, "\n")
}

// fitLine wraps a plain status line to width with a hanging indent.
func fitLine(s string, width int) string {
	var out []string
	for _, l := range wrapText(s, width, "   ", 0) {
		out = append(out, faint.Render(" "+l))
	}
	return strings.Join(out, "\n")
}
