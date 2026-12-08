package main

import (
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/TyronZero/tyrecon/internal/report"
)

// ---- boot reveal: the wordmark appears one row at a time on launch ----

type bootMsg struct{}

const bootStep = 70 * time.Millisecond

func bootTick() tea.Cmd { return tea.Tick(bootStep, func(time.Time) tea.Msg { return bootMsg{} }) }

// revealRows cuts the wordmark to the first n rows (n <= 0 or n >= rows: all of it).
func revealRows(art string, n int) string {
	lines := strings.Split(strings.TrimRight(art, "\n"), "\n")
	if n <= 0 || n >= len(lines) {
		return art
	}
	return strings.Join(lines[:n], "\n") + strings.Repeat("\n", len(lines)-n+1)
}

// ---- live rhythm: names found per second, drawn as a sparkline ----

const rateSlots = 24

var sparkRunes = []rune("▁▂▃▄▅▆▇█")

// sparkline scales the values to the tallest one; zero stays at the lowest bar.
func sparkline(v []int) string {
	mx := 0
	for _, x := range v {
		mx = max(mx, x)
	}
	var b strings.Builder
	for _, x := range v {
		i := 0
		if mx > 0 && x > 0 {
			i = max(x*(len(sparkRunes)-1)/mx, 1)
		}
		b.WriteRune(sparkRunes[i])
	}
	return b.String()
}

// bump counts one discovery in the current second and slides the window forward.
func (m *tuiModel) bump(now time.Time) {
	sec := now.Unix()
	if m.rate == nil || m.rateSec == 0 {
		m.rate, m.rateSec = make([]int, rateSlots), sec
	}
	for ; m.rateSec < sec; m.rateSec++ {
		m.rate = append(m.rate[1:], 0)
		if sec-m.rateSec > rateSlots { // long pause: jump instead of looping
			m.rate, m.rateSec = make([]int, rateSlots), sec
			break
		}
	}
	m.rate[rateSlots-1]++
}

func (m tuiModel) rhythm() string {
	if len(m.rate) == 0 {
		return faint.Render(strings.Repeat("▁", rateSlots))
	}
	return lipgloss.NewStyle().Foreground(cAccent).Render(sparkline(m.rate))
}

// ---- result tabs ----

var tabNames = []string{"activos", "hallazgos", "IP y puertos"}

func (m tuiModel) tabBar() string {
	counts := []int{len(m.rows()), len(report.FindingRows(m.result)), len(m.result.IPInfo)}
	var parts []string
	for i, n := range tabNames {
		label := fmt.Sprintf("%s %d", n, counts[i])
		if i == m.tab {
			parts = append(parts, lipgloss.NewStyle().Foreground(cAccent).Bold(true).Render("▌"+label))
		} else {
			parts = append(parts, faint.Render(" "+label))
		}
	}
	return " " + strings.Join(parts, "   ")
}

// listLen is how many rows the active tab has, for cursor bounds.
func (m tuiModel) listLen() int {
	switch m.tab {
	case 1:
		return len(report.FindingRows(m.result))
	case 2:
		return len(m.result.IPInfo)
	}
	return len(m.rows())
}

// tabBody draws the findings or IP tab: a scrolling list with the same selection style as the table.
func (m tuiModel) tabBody(size int) (string, int) {
	var head string
	var rows []string
	switch m.tab {
	case 1:
		head = fmt.Sprintf("  %-9s %-28s %s", "Severidad", "Dónde", "Hallazgo")
		for _, f := range report.FindingRows(m.result) {
			chip := codeStyle(severityCode(f.Severity)).Render(fmt.Sprintf("%-9s", strings.ToUpper(f.Severity)))
			rows = append(rows, chip+" "+text.Render(fmt.Sprintf("%-28.28s", f.Where))+" "+text.Render(truncate(f.Title, max(m.width()-44, 20)))+faint.Render(" · "+truncate(f.Detail, max(m.width()-70, 10))))
		}
	default:
		head = fmt.Sprintf("  %-16s %-12s %-30s %s", "IP", "Tipo", "DNS inverso", "Puertos abiertos")
		for _, i := range m.result.IPInfo {
			kind, kc := "propia", cOK
			if i.Shared {
				kind, kc = "compartida", cFaint
			}
			ports := make([]string, len(i.OpenPorts))
			for k, p := range i.OpenPorts {
				ports[k] = fmt.Sprint(p)
			}
			rows = append(rows, muted.Render(fmt.Sprintf("%-16s", i.IP))+" "+lipgloss.NewStyle().Foreground(kc).Render(fmt.Sprintf("%-12s", kind))+" "+faint.Render(fmt.Sprintf("%-30.30s", i.PTR))+" "+text.Render(strings.Join(ports, " ")))
		}
	}
	var b strings.Builder
	b.WriteString(hdr.Render(head) + "\n")
	start := min(max(m.cursor-size/2, 0), max(len(rows)-size, 0))
	end := min(start+size, len(rows))
	for i := start; i < end; i++ {
		cur, line := " ", " "+rows[i]
		if i == m.cursor {
			cur = lipgloss.NewStyle().Foreground(cAccent).Render("▎")
		}
		b.WriteString(cur + line + "\n")
	}
	if len(rows) == 0 {
		b.WriteString(faint.Render("  nada que mostrar en esta vista") + "\n")
	}
	for i := max(end-start, 1); i < size; i++ {
		b.WriteString("\n")
	}
	return b.String(), len(rows)
}

// stageTag is the fixed-width stage column of a log line: "dns", "web"…
func stageTag(stage string) string { return fmt.Sprintf("%-9.9s", stage) }
