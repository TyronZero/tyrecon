package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/tyzero-security/tyrecon/internal/i18n"
	"github.com/tyzero-security/tyrecon/internal/recon"
	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-isatty"
)

type feedLine struct {
	at    time.Time
	born  int // frame the line appeared (+1; 0 = not stamped), for the decode effect
	stage string
	tag   string // + * ! x
	text  string
}

type tuiState int

const (
	stInput   tuiState = iota
	stConfirm          // asks whether the user is authorized to scan the domain
	stAnalyst
	stRunning
	stDone
	stDetail
)

// Palette: tinted graphite neutrals plus one accent. Color only carries meaning
// (green ok, amber warning, red problem); nothing glows.
var (
	cText   = lipgloss.Color("#e4e7ec")
	cMuted  = lipgloss.Color("#a3abb7")
	cFaint  = lipgloss.Color("#7b8491")
	cLine   = lipgloss.Color("#2c323b")
	cSel    = lipgloss.Color("#1d232c")
	cAccent = lipgloss.Color("#7dd3fc")
	cOK     = lipgloss.Color("#7bd88f")
	cWarn   = lipgloss.Color("#f0b866")
	cBad    = lipgloss.Color("#f07178")

	// Names kept from the previous theme so the rest of the file keeps working.
	phosphor = cAccent
	amber    = cWarn
	red      = cBad
	cyan     = cMuted
	dim      = cFaint
	title    = lipgloss.NewStyle().Foreground(cAccent).Bold(true)
	faint    = lipgloss.NewStyle().Foreground(cFaint)
	text     = lipgloss.NewStyle().Foreground(cText)
	muted    = lipgloss.NewStyle().Foreground(cMuted)
	hdr      = lipgloss.NewStyle().Foreground(cMuted)
	colors   = map[string]lipgloss.Color{"confirmado": cOK, "wildcard_distinto": cOK, "wildcard": cWarn, "no_comprobado": cWarn, "sin_resolucion": cBad, "candidato": cFaint}
)

type eventMsg recon.Event

func waitEvent(ch <-chan recon.Event) tea.Cmd {
	return func() tea.Msg { return eventMsg(<-ch) }
}

type scanDoneMsg struct {
	r    recon.Result
	path string
	err  error
}

var filterNames = []string{"todos", "2xx", "3xx", "4xx", "5xx", "sin respuesta"}
var sortNames = []string{"nombre", "código HTTP", "IP"}

type tuiModel struct {
	cfg        Config
	opts       scanOpts // Analyst/Company preset from flags or config
	state      tuiState
	input      textinput.Model
	spin       spinner.Model
	domain     string
	note       string // error or hint shown under the input
	started    time.Time
	result     recon.Result
	path       string
	filter     int
	sortBy     int
	unresolved bool
	query      string // search text over name, IP, title and provider
	searching  bool   // typing in the search box
	cursor     int
	w, h       int
	cancel     context.CancelFunc
	cancelling bool
	ptr        func(context.Context, string) ([]string, error)
	runner     func(ctx context.Context, out io.Writer, c Config, domain string, o scanOpts, emit func(recon.Event)) (recon.Result, string, error)
	events     chan recon.Event
	prog       map[string]recon.Event // last event per stage
	log        []feedLine
	resolvedN  int // live counters shown while scanning
	webN       int
	rate       []int // names found per second, last rateSlots seconds
	rateSec    int64
	tab        int // result view: 0 activos, 1 hallazgos, 2 IP y puertos
	reveal     int // boot animation: rows of the wordmark shown; 0 = all
	motion     bool
	ticking    bool
	frame      int
	doneAt     int
	blips      []blip
}

func newTUI(c Config, analyst string) tuiModel {
	in := textinput.New()
	in.Prompt = "❯ "
	in.Placeholder = i18n.T("dominio, URL o IP")
	in.PromptStyle = title
	in.PlaceholderStyle = faint
	in.Cursor.Style = lipgloss.NewStyle().Foreground(cAccent)
	in.TextStyle = text
	in.Width = 60
	in.Focus()
	sp := spinner.New(spinner.WithSpinner(spinner.MiniDot), spinner.WithStyle(title))
	o := reportOptions(c, analyst, "")
	if analyst == "" && c.Analyst == "" && c.Owner == "" {
		o.Owner = ""
	}
	return tuiModel{cfg: c, opts: scanOpts{Analyst: o.Owner, Company: o.Company, CRTSH: true}, input: in, spin: sp, ptr: systemPTR, runner: runScan}
}

func (m tuiModel) Init() tea.Cmd {
	if m.reveal > 0 {
		return tea.Batch(textinput.Blink, bootTick())
	}
	return textinput.Blink
}

// Update runs the model and keeps one frame ticker alive only while something is animating.
func (m tuiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	next, cmd := m.update(msg)
	nm := next.(tuiModel)
	if nm.motion && !nm.ticking && nm.animating() {
		nm.ticking = true
		cmd = tea.Batch(cmd, animTick())
	}
	return nm, cmd
}

func (m tuiModel) update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case animTickMsg:
		m.frame++
		if m.animating() {
			return m, animTick()
		}
		m.ticking = false
		return m, nil
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
		return m, nil
	case bootMsg:
		if m.reveal == 0 {
			return m, nil
		}
		if m.reveal++; m.reveal > 7 {
			m.reveal = 0
			return m, nil
		}
		return m, bootTick()
	case spinner.TickMsg:
		if m.state != stRunning {
			return m, nil
		}
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd
	case eventMsg:
		if m.state != stRunning {
			return m, nil
		}
		e := recon.Event(msg)
		m.prog[e.Stage] = e
		m.log = appendFeed(m.log, e)
		if e.Msg != "" && e.Kind != "start" {
			m.bump(time.Now())
			if e.Stage == "dns" && e.Kind == "progress" && len(m.blips) < 300 {
				m.blips = append(m.blips, blip{hashOf(e.Msg), m.frame})
			}
		}
		if n := len(m.log); n > 0 && m.log[n-1].born == 0 && m.log[n-1].text == e.Msg {
			m.log[n-1].born = m.frame + 1
		}
		if e.Kind == "progress" && e.Msg != "" {
			switch e.Stage {
			case "dns":
				m.resolvedN++
			case "web":
				m.webN++
			}
		}
		return m, waitEvent(m.events)
	case scanDoneMsg:
		m.cancelling = false
		if msg.err != nil {
			m.state, m.note = stInput, "Error: "+msg.err.Error()
			m.input.Reset()
			return m, textinput.Blink
		}
		m.state, m.result, m.path, m.cursor, m.domain, m.doneAt = stDone, msg.r, msg.path, 0, msg.r.Domain, m.frame
		m.filter, m.sortBy, m.unresolved, m.tab = 0, 0, false, 0
		return m, nil
	case tea.KeyMsg:
		return m.key(msg)
	}
	if m.state == stRunning || m.state == stDone || m.state == stDetail {
		return m, nil
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	return m, cmd
}

// appendFeed turns real scan events into terminal log lines (last 300 kept).
func appendFeed(log []feedLine, e recon.Event) []feedLine {
	var tag, msg string
	switch {
	case e.Kind == "start" && e.Stage == "fuentes":
		tag, msg = "*", "fuente: "+e.Msg
	case e.Kind == "start":
		tag, msg = "*", fmt.Sprintf(i18n.T("etapa %s: %d objetivos"), stageLabel(e.Stage), e.Total)
		if e.Msg != "" {
			msg = e.Msg
		}
	case e.Msg != "":
		tag, msg = "+", e.Msg
	default:
		return log
	}
	log = append(log, feedLine{at: time.Now(), stage: e.Stage, tag: tag, text: msg})
	if len(log) > 300 {
		log = log[len(log)-300:]
	}
	return log
}

func stageLabel(id string) string {
	for _, st := range stageNames {
		if st.id == id {
			return strings.ToLower(st.label)
		}
	}
	return id
}

func (m tuiModel) key(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	s := k.String()
	if m.reveal > 0 { // any key skips the animation and is still handled
		m.reveal = 0
	}
	if s == "ctrl+l" { // language switch, available on every screen; the next frame is drawn in the other language
		toggleLanguage()
		return m, nil
	}
	if s == "ctrl+c" || (s == "esc" && m.state == stRunning) {
		// While scanning, the first press cancels and keeps the partial result.
		if m.state == stRunning && !m.cancelling {
			m.cancelling = true
			m.cancel()
			return m, nil
		}
		if m.cancel != nil {
			m.cancel()
		}
		return m, tea.Quit
	}
	switch m.state {
	case stRunning:
		return m, nil
	case stConfirm:
		switch s {
		case "s", "S", "y", "Y":
			m.opts.NoPorts = false
			return m.afterAuth()
		case "p", "P":
			m.opts.NoPorts = true // authorized for the names, but no TCP connections to the addresses they point to
			return m.afterAuth()
		case "esc", "n", "N":
			m.state, m.note = stInput, ""
		}
		return m, nil
	case stDetail:
		if s == "esc" || s == "enter" || s == "q" {
			m.state = stDone
		}
		return m, nil
	case stDone:
		if m.searching {
			return m.searchKey(k)
		}
		return m.resultKey(s)
	}
	switch s {
	case "esc":
		if m.state == stInput {
			return m, tea.Quit
		}
		m.state, m.note = stInput, ""
		m.input.Reset()
		m.input.Placeholder = i18n.T("dominio, URL o IP")
		return m, nil
	case "enter":
		return m.submit()
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(k)
	return m, cmd
}

func (m tuiModel) resultKey(s string) (tea.Model, tea.Cmd) {
	n := m.listLen()
	switch s {
	case "tab", "right", "l":
		m.tab, m.cursor = (m.tab+1)%len(tabNames), 0
		return m, nil
	case "shift+tab", "left", "h":
		m.tab, m.cursor = (m.tab+len(tabNames)-1)%len(tabNames), 0
		return m, nil
	case "1", "2", "3":
		m.tab, m.cursor = int(s[0]-'1'), 0
		return m, nil
	}
	if m.tab != 0 && (s == "enter" || s == "/" || s == "f" || s == "s" || s == "u") {
		return m, nil // these only apply to the asset table
	}
	rows := m.rows()
	switch s {
	case "q", "esc":
		return m, tea.Quit
	case "n":
		m.state, m.note, m.domain = stInput, "", ""
		m.input.Reset()
		return m, textinput.Blink
	case "up", "k":
		m.cursor = max(m.cursor-1, 0)
	case "down", "j":
		m.cursor = min(m.cursor+1, max(n-1, 0))
	case "pgup":
		m.cursor = max(m.cursor-10, 0)
	case "pgdown":
		m.cursor = min(m.cursor+10, max(n-1, 0))
	case "home", "g":
		m.cursor = 0
	case "end", "G":
		m.cursor = max(n-1, 0)
	case "/":
		m.searching = true
	case "f":
		m.filter, m.cursor = (m.filter+1)%len(filterNames), 0
	case "s":
		m.sortBy, m.cursor = (m.sortBy+1)%len(sortNames), 0
	case "u":
		m.unresolved, m.cursor = !m.unresolved, 0
	case "enter":
		if len(rows) > 0 {
			m.state = stDetail
		}
	}
	return m, nil
}

// searchKey edits the search text; enter keeps it, esc clears it.
func (m tuiModel) searchKey(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch k.Type {
	case tea.KeyEnter:
		m.searching = false
	case tea.KeyEsc:
		m.searching, m.query = false, ""
	case tea.KeyBackspace:
		if r := []rune(m.query); len(r) > 0 {
			m.query = string(r[:len(r)-1])
		}
	case tea.KeyRunes, tea.KeySpace:
		if len([]rune(m.query)) < 60 {
			m.query += string(k.Runes)
			if k.Type == tea.KeySpace {
				m.query += " "
			}
		}
	}
	m.cursor = 0
	return m, nil
}

func (m tuiModel) submit() (tea.Model, tea.Cmd) {
	v := strings.TrimSpace(m.input.Value())
	m.note = ""
	switch m.state {
	case stInput:
		d, err := parseTarget(v, m.ptr)
		if err != nil {
			m.note = err.Error()
			return m, nil
		}
		if !configuredScopeAllows(d, m.cfg.AuthorizedDomains) {
			m.note = i18n.T("dominio fuera del alcance configurado")
			return m, nil
		}
		m.domain = d
		m.input.Reset()
		if listedInScope(d, m.cfg.AuthorizedDomains) { // the configuration already declares this domain as authorized
			return m.afterAuth()
		}
		m.state, m.note = stConfirm, ""
		return m, nil
	case stAnalyst:
		if v == "" {
			m.note = i18n.T("este dato es obligatorio")
			return m, nil
		}
		m.opts.Analyst = v
		m.input.Reset()
		return m.start()
	}
	return m, nil
}

func (m tuiModel) afterAuth() (tea.Model, tea.Cmd) {
	if m.opts.Analyst == "" {
		m.state = stAnalyst
		m.input.Placeholder = i18n.T("tu nombre o alias")
		return m, nil
	}
	return m.start()
}

func (m tuiModel) start() (tea.Model, tea.Cmd) {
	m.input.Placeholder = i18n.T("dominio, URL o IP")
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel, m.state, m.started = cancel, stRunning, time.Now()
	m.events, m.prog, m.log, m.cancelling = make(chan recon.Event, 256), map[string]recon.Event{}, nil, false
	m.resolvedN, m.webN = 0, 0
	o, c, d, run, ch := m.opts, m.cfg, m.domain, m.runner, m.events
	o.Profile = "standard" // the console interface always runs the full reconnaissance
	scan := func() tea.Msg {
		emit := func(e recon.Event) {
			select {
			case ch <- e:
			case <-ctx.Done():
			}
		}
		r, p, err := run(ctx, io.Discard, c, d, o, emit)
		return scanDoneMsg{r, p, err}
	}
	return m, tea.Batch(m.spin.Tick, scan, waitEvent(ch))
}

func (m tuiModel) width() int {
	if m.w <= 0 { // size not known yet
		return 100
	}
	return min(max(m.w-2, 20), 140)
}

func (m tuiModel) rule() string { return faint.Render(strings.Repeat("─", m.width())) }

// tag is a small colored dot that marks a feed line or a note.
func tag(t string) string {
	c := map[string]lipgloss.Color{"+": cOK, "*": cAccent, "!": cWarn, "x": cBad}[t]
	return lipgloss.NewStyle().Foreground(c).Render("●")
}

func keys(pairs ...string) string {
	var parts []string
	for i := 0; i+1 < len(pairs); i += 2 {
		parts = append(parts, text.Bold(true).Render(pairs[i])+" "+faint.Render(i18n.T(pairs[i+1])))
	}
	return " " + strings.Join(parts, faint.Render("   "))
}

func (m tuiModel) statusBar(extra ...string) string {
	var parts []string
	if m.domain != "" {
		parts = append(parts, text.Bold(true).Render(m.domain))
	}
	for _, e := range extra {
		parts = append(parts, muted.Render(e))
	}
	return " " + strings.Join(parts, faint.Render("  ·  "))
}

func (m tuiModel) header(full bool) string {
	brand := title.Render(" ● ") + text.Bold(true).Render("tyrecon")
	if full {
		avail := m.width()
		if m.w > 0 { // the real terminal width, not the padded layout width
			avail = m.w
		}
		if l := logoSweep(avail, m.sweepPos()); l != "" {
			return "\n" + revealRows(l, m.reveal) + "\n" + faint.Render(i18n.T("  Reconocimiento de subdominios · DNS, web y TLS  ·  v")+recon.Version) + "\n\n"
		}
		return "\n" + brand + faint.Render("  v"+recon.Version) + "\n" + faint.Render(i18n.T("   Subdominios, DNS, web y TLS en un solo escaneo")) + "\n\n"
	}
	return brand + faint.Render("  v"+recon.Version) + "\n" + m.rule() + "\n"
}

// panelWidth matches the wordmark so the screen reads as one block.
func (m tuiModel) panelWidth() int {
	return min(len([]rune(logoRows("TYRECON")[0]))+2, max(m.width()-4, 30))
}

// prompt draws the field as a viewfinder: corner marks in the state color, the label on the top
// edge, the key hint on the bottom edge. The frame color is the feedback (idle, valid, invalid).
func (m tuiModel) prompt(label, hint string, frame lipgloss.Color) string {
	w := m.panelWidth()
	corner := lipgloss.NewStyle().Foreground(frame)
	top := " " + corner.Render("┌") + " " + muted.Render(label)
	top += strings.Repeat(" ", max(w-lipgloss.Width(top)-1, 1)) + corner.Render("┐")
	field := lipgloss.NewStyle().Width(w - 5).Render(m.input.View())
	mid := "    " + field
	bottom := " " + corner.Render("└")
	tail := faint.Render(hint) + " " + corner.Render("┘")
	bottom += strings.Repeat(" ", max(w-lipgloss.Width(bottom)-lipgloss.Width(tail), 1)) + tail
	return top + "\n" + mid + "\n" + bottom
}

// targetFeedback answers while the user types: what will be scanned, or why it cannot be.
func (m tuiModel) targetFeedback() (string, lipgloss.Color) {
	v := m.input.Value()
	p := previewTarget(v)
	ok := lipgloss.NewStyle().Foreground(cOK)
	switch {
	case p.Kind == "":
		return "   " + faint.Render("ej. ") + muted.Render("example.com") + faint.Render("  ·  ") + muted.Render("https://example.com/ruta") + faint.Render("  ·  ") + muted.Render("203.0.113.7"), cFaint
	case p.Err != "" && len([]rune(strings.TrimSpace(v))) >= 3:
		return "   " + lipgloss.NewStyle().Foreground(cBad).Render("✗ "+p.Err), cBad
	case p.Err != "":
		return "   " + faint.Render("…"), cAccent
	case p.Kind == "ip":
		return "   " + ok.Render(i18n.T("✓ IP pública")) + faint.Render(i18n.T("  · se usará el dominio de su DNS inverso")), cAccent
	case strings.TrimSuffix(strings.ToLower(strings.TrimSpace(v)), ".") != p.Domain:
		return "   " + ok.Render("✓ "+p.Domain) + faint.Render(i18n.T("  · dominio principal de lo escrito")), cAccent
	}
	return "   " + ok.Render("✓ "+p.Domain) + faint.Render(i18n.T("  · dominio principal")), cAccent
}

func (m tuiModel) View() string {
	var b strings.Builder
	switch m.state {
	case stInput:
		b.WriteString(m.header(true))
		fb, frame := m.targetFeedback()
		b.WriteString(m.prompt("objetivo", i18n.T("⏎ lanzar"), frame) + "\n" + fb + "\n\n")
		b.WriteString(faint.Render(i18n.T("   fuentes públicas · DNS · permutaciones · HTTP y TLS · certificados · puertos")) + "\n")
		b.WriteString(faint.Render(i18n.T("   Úselo solo contra sistemas propios o con permiso")) + "\n\n")
		b.WriteString(m.noteLine() + "\n" + m.rule() + "\n" + keys("enter", "lanzar", "esc", "salir", "ctrl+l", "ES/EN"))
	case stConfirm:
		b.WriteString(m.header(true))
		b.WriteString(" " + text.Render(fmt.Sprintf(i18n.T("¿Tiene autorización para escanear %s?"), m.domain)) + "\n\n")
		for _, l := range wrapText(i18n.T("Se consultarán fuentes públicas y el DNS, y se conectará a los servidores a los que apuntan sus nombres: web, certificados y puertos TCP comunes. Hágalo solo con sistemas propios o con permiso escrito."), m.width()-6, "", 0) {
			b.WriteString(faint.Render("   "+l) + "\n")
		}
		b.WriteString("\n" + m.rule() + "\n" + keysFit(m.width(), "s", "sí, estoy autorizado", "p", "sí, pero sin conectar a puertos", "esc", "volver", "ctrl+l", "ES/EN"))
	case stAnalyst:
		b.WriteString(m.header(true))
		b.WriteString(" " + text.Render(i18n.T("¿Quién ejecuta el escaneo?")) + faint.Render(i18n.T("  Saldrá como analista en el informe")) + "\n\n")
		b.WriteString(m.prompt("analista", i18n.T("⏎ continuar"), cAccent) + "\n\n")
		b.WriteString(m.noteLine() + "\n" + m.rule() + "\n" + keys("enter", "continuar", "esc", "volver", "ctrl+l", "ES/EN"))
	case stRunning:
		b.WriteString(m.header(false) + m.runningView())
	case stDone:
		b.WriteString(m.header(false) + m.resultView())
	case stDetail:
		b.WriteString(m.header(false) + m.detailView())
	}
	out := b.String()
	if m.w > 0 && m.h > 0 {
		return lipgloss.Place(m.w, m.h, lipgloss.Left, lipgloss.Top, out)
	}
	return out
}

var stageNames = []struct {
	id, label string
	optional  bool
}{{"fuentes", "Fuentes públicas", false}, {"permutaciones", i18n.T("Variantes de nombres"), true}, {"dns", i18n.T("Resolución DNS"), false}, {"web", i18n.T("Web y TLS"), false},
	{"recursion", i18n.T("Subdominios anidados"), true}, {"san", i18n.T("Nombres nuevos hallados"), true}, {"ip", i18n.T("IP y DNS inverso"), true}, {"puertos", i18n.T("Puertos TCP"), true}}

// stageLabelWidth is the fixed label column: every label must fit it so the bars never shift.
const stageLabelWidth = 26

func (m tuiModel) runningView() string {
	var b strings.Builder
	names := 0
	if e, ok := m.prog["fuentes"]; ok && e.Kind == "done" {
		names = e.Done
	}
	b.WriteString(m.statusBar(time.Since(m.started).Round(time.Second).String(), fmt.Sprintf(i18n.T("%d nombres"), names), fmt.Sprintf(i18n.T("%d resueltos"), m.resolvedN), fmt.Sprintf(i18n.T("%d con web"), m.webN), i18n.T("ritmo ")+m.rhythm()) + "\n\n")
	var stages strings.Builder
	for _, st := range stageNames {
		e, seen := m.prog[st.id]
		if st.optional && !seen {
			continue
		}
		mark, bar, label := faint.Render("○"), strings.Repeat(" ", 24), muted
		switch {
		case seen && e.Kind == "done":
			mark, label = lipgloss.NewStyle().Foreground(cOK).Render("●"), muted
		case seen:
			mark, label = m.spin.View(), text
		}
		if seen && e.Total > 0 {
			bar = glintBar(e.Done, e.Total, 24, m.frame, e.Kind != "done")
		}
		count := ""
		if seen && e.Total > 0 {
			count = faint.Render(fmt.Sprintf("%d/%d", e.Done, e.Total))
		}
		fmt.Fprintf(&stages, " %s %s  %s  %s\n", mark, label.Render(fmt.Sprintf("%-*s", stageLabelWidth, i18n.T(st.label))), bar, count)
	}
	b.WriteString(m.withRadar(stages.String()))
	b.WriteString("\n" + m.rule() + "\n")
	rows := 8
	if m.h > 0 {
		rows = max(m.h-18, 5)
		if m.radarFits() {
			rows = max(m.h-24, 5) // the radar is taller than the stage list
		}
	}
	start := max(len(m.log)-rows, 0)
	for _, l := range m.log[start:] {
		fmt.Fprintf(&b, " %s %s %s %s\n", faint.Render(l.at.Format("15:04:05")), tag(l.tag), faint.Render(stageTag(l.stage)), m.logText(l))
	}
	for i := len(m.log) - start; i < rows; i++ {
		b.WriteString("\n")
	}
	b.WriteString(m.rule() + "\n")
	if m.cancelling {
		return b.String() + " " + tag("!") + " " + lipgloss.NewStyle().Foreground(cWarn).Render(i18n.T("Cancelando. Se guardará lo encontrado; ctrl+c otra vez para salir"))
	}
	return b.String() + keys("esc", i18n.T("cancelar y conservar lo encontrado"))
}

func progressBar(done, total, width int) string {
	n := 0
	if total > 0 {
		n = min(width, done*width/total)
	}
	return lipgloss.NewStyle().Foreground(cAccent).Render(strings.Repeat("━", n)) + lipgloss.NewStyle().Foreground(cLine).Render(strings.Repeat("─", width-n))
}

func (m tuiModel) noteLine() string {
	if m.note == "" {
		return " "
	}
	return " " + tag("x") + " " + lipgloss.NewStyle().Foreground(cBad).Render(i18n.T(m.note))
}

// primaryWeb returns the first web check that answered (https 443, then http 80, then alternates).
func primaryWeb(a recon.Asset) (recon.WebCheck, bool) { return recon.PrimaryWeb(a.Web) }

// codeClass maps an asset to a filter bucket: 1=2xx 2=3xx 3=4xx 4=5xx 5=sin respuesta.
func codeClass(a recon.Asset) int {
	w, ok := primaryWeb(a)
	switch {
	case !ok:
		return 5
	case w.StatusCode >= 500:
		return 4
	case w.StatusCode >= 400:
		return 3
	case w.StatusCode >= 300:
		return 2
	case w.StatusCode >= 200:
		return 1
	}
	return 5
}

func codeStyle(code int) lipgloss.Style {
	c := cFaint
	switch {
	case code >= 500:
		c = cBad
	case code >= 400:
		c = cWarn
	case code >= 300:
		c = cMuted
	case code >= 200:
		c = cOK
	}
	return lipgloss.NewStyle().Foreground(c)
}

// codeColor is the color of an HTTP status class.
func codeColor(code int) lipgloss.Color {
	switch {
	case code >= 500:
		return cBad
	case code >= 400:
		return cWarn
	case code >= 300:
		return cMuted
	case code >= 200:
		return cOK
	}
	return cFaint
}

func resolved(a recon.Asset) bool { return len(a.IPs) > 0 }

// rows applies the resolved/filter/sort selection to the result.
func (m tuiModel) rows() []recon.Asset {
	var out []recon.Asset
	for _, a := range m.result.Assets {
		if !resolved(a) && !m.unresolved && a.Risk == 0 { // never hide a lead such as a dangling CNAME
			continue
		}
		if m.filter > 0 && codeClass(a) != m.filter {
			continue
		}
		if q := strings.ToLower(strings.TrimSpace(m.query)); q != "" && !strings.Contains(strings.ToLower(a.Name+" "+strings.Join(a.IPs, " ")+" "+a.Provider+" "+webTitle(a)), q) {
			continue
		}
		out = append(out, a)
	}
	sort.SliceStable(out, func(i, j int) bool {
		switch m.sortBy {
		case 1:
			ci, _ := primaryWeb(out[i])
			cj, _ := primaryWeb(out[j])
			if ci.StatusCode != cj.StatusCode {
				return ci.StatusCode < cj.StatusCode
			}
		case 2:
			if firstIP(out[i]) != firstIP(out[j]) {
				return firstIP(out[i]) < firstIP(out[j])
			}
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func firstIP(a recon.Asset) string {
	if len(a.IPs) > 0 {
		return a.IPs[0]
	}
	return ""
}

// extraPorts lists answers on alternate ports, e.g. "8080:503 8443:200".
func extraPorts(a recon.Asset) string {
	var parts []string
	for _, w := range a.Web {
		if w.Error == "" && w.StatusCode > 0 && w.Port != 0 && w.Port != 80 && w.Port != 443 {
			parts = append(parts, fmt.Sprintf("%d:%d", w.Port, w.StatusCode))
		}
	}
	return strings.Join(parts, " ")
}

var shortState = map[string]string{"confirmado": "vivo", "wildcard": "wildcard", "wildcard_distinto": "wild≠", "no_comprobado": "sin-chk", "sin_resolucion": "nxdomain", "candidato": "candidato"}

func (m tuiModel) resultView() string {
	r := m.result
	var counts [6]int
	hidden := 0
	for _, a := range r.Assets {
		if !resolved(a) {
			hidden++
			continue
		}
		counts[codeClass(a)]++
	}
	mx := 0
	for _, c := range counts[1:] {
		mx = max(mx, c)
	}
	var b strings.Builder
	b.WriteString(m.statusBar("estado "+r.Status, r.FinishedAt.Sub(r.StartedAt).Round(time.Second).String()) + "\n\n")
	// Five cells of identical width, each with a track of identical length, so the bars are symmetric.
	const gap = 3
	const minCW = 14
	perLine := min(max((m.width()-2+gap)/(minCW+gap), 1), 5)
	cw := max((m.width()-2-(perLine-1)*gap)/perLine, 4)
	cell := func(label string, n int, c lipgloss.Style) (string, string) {
		num := fmt.Sprint(n)
		head := c.Render(label) + strings.Repeat(" ", max(cw-len([]rune(label))-len(num), 1)) + text.Bold(true).Render(num)
		fill := 0
		if mx > 0 && n > 0 {
			fill = min(max(n*cw/mx, 1), cw)
		}
		return head, c.Render(strings.Repeat("━", fill)) + lipgloss.NewStyle().Foreground(cLine).Render(strings.Repeat("─", cw-fill))
	}
	var heads, bars []string
	for _, x := range []struct {
		label string
		n     int
		st    lipgloss.Style
	}{{"2xx", counts[1], codeStyle(200)}, {"3xx", counts[2], codeStyle(300)}, {"4xx", counts[3], codeStyle(400)}, {"5xx", counts[4], codeStyle(500)}, {"sin respuesta", counts[5], faint}} {
		h, br := cell(x.label, x.n, x.st)
		heads, bars = append(heads, h), append(bars, br)
	}
	sep := strings.Repeat(" ", gap)
	for i := 0; i < len(heads); i += perLine {
		j := min(i+perLine, len(heads))
		b.WriteString(" " + strings.Join(heads[i:j], sep) + "\n " + strings.Join(bars[i:j], sep) + "\n")
	}
	b.WriteString("\n")
	sev := map[string]int{}
	for _, i := range r.Issues {
		sev[i.Severity]++
	}
	for _, a := range r.Assets {
		for _, i := range a.Issues {
			sev[i.Severity]++
		}
	}
	dot := func(c lipgloss.Color, n int, label string) string {
		return lipgloss.NewStyle().Foreground(c).Render("●") + " " + muted.Render(fmt.Sprintf("%d %s", n, label))
	}
	dots := dot(cBad, sev["alta"], "alta") + "   " + dot(cWarn, sev["media"], "media") + "   " + dot(cMuted, sev["baja"], "baja")
	count := text.Render(fmt.Sprintf(i18n.T("%d encontrados · %d vivos · %d IP"), len(r.Assets), len(r.Assets)-hidden, len(r.IPInfo)))
	if m.width() < 72 { // both groups do not fit on one line
		fmt.Fprintf(&b, " %s\n %s\n\n", count, dots)
	} else {
		fmt.Fprintf(&b, " %s   %s\n\n", count, dots)
	}
	if m.tab != 0 {
		size := 12
		if m.h > 0 && m.h-26 > 5 {
			size = m.h - 26
		}
		body, n := m.tabBody(size)
		b.WriteString(m.tabBar() + "\n" + body + m.rule() + "\n")
		b.WriteString(fitLine(fmt.Sprintf(i18n.T("%d/%d · informes %s"), min(m.cursor+1, n), n, m.path), m.width()) + "\n")
		return b.String() + keysFit(m.width(), "↑↓", "mover", "tab", i18n.T("cambiar vista"), "1 2 3", "ir a", "n", "nuevo", "q", "salir")
	}
	rows := m.rows()
	b.WriteString(m.tabBar() + "\n")
	search := faint.Render(i18n.T(" / buscar"))
	if m.searching || m.query != "" {
		cursor := ""
		if m.searching {
			cursor = "▌"
		}
		search = title.Render(" /") + text.Render(m.query+cursor) + faint.Render(fmt.Sprintf(i18n.T("   %d resultados"), len(rows)))
	}
	b.WriteString(search + "\n")
	size := 12
	if m.h > 0 && m.h-26 > 5 {
		size = m.h - 26
	}
	start := min(max(m.cursor-size/2, 0), max(len(rows)-size, 0))
	end := min(start+size, len(rows))
	end = min(end, start+m.cascadeRows(size))
	// Columns drop by priority when the terminal is narrow: title, IP, state and risk go before name and HTTP.
	W := m.width()
	showDetail, showIP, showState, showRisk := true, true, true, true
	used := func() int { // fixed cost of the visible columns besides the name and the title
		n := 2 + 1 + 5 // cursor+gap, gap, HTTP
		for _, c := range []struct {
			on   bool
			cost int
		}{{showIP, 16}, {showState, 12}, {showRisk, 7}, {showDetail, 1}} {
			if c.on {
				n += c.cost
			}
		}
		return n
	}
	const minName, minDetail = 16, 10
	for _, f := range []*bool{&showDetail, &showRisk, &showState, &showIP} {
		need := minName
		if showDetail {
			need += minDetail
		}
		if W-used() >= need {
			break
		}
		*f = false
	}
	nameW := min(max(W-used(), 8), 48)
	if showDetail {
		nameW = min(min(max(W-70, 28), 48), W-used()-minDetail)
	}
	detailW := max(W-nameW-used()-1, 1)
	hcols := []string{fmt.Sprintf("%-*s", nameW, i18n.T("Subdominio"))}
	if showIP {
		hcols = append(hcols, fmt.Sprintf("%-15s", "IP"))
	}
	hcols = append(hcols, fmt.Sprintf("%-5s", "HTTP"))
	if showState {
		hcols = append(hcols, fmt.Sprintf("%-11s", "Estado"))
	}
	if showRisk {
		hcols = append(hcols, fmt.Sprintf("%-6s", i18n.T("Riesgo")))
	}
	if showDetail {
		hcols = append(hcols, truncate(i18n.T("Título · puertos"), detailW))
	}
	b.WriteString(hdr.Render("  "+strings.Join(hcols, " ")) + "\n")
	for i := start; i < end; i++ {
		a := rows[i]
		sel := i == m.cursor
		seg := func(fg lipgloss.Color, bold bool, w int, s string) string {
			st := lipgloss.NewStyle().Foreground(fg).Bold(bold)
			if sel {
				st = st.Background(cSel)
			}
			return st.Render(fmt.Sprintf("%-*.*s", w, w, s))
		}
		gapS := lipgloss.NewStyle()
		if sel {
			gapS = gapS.Background(cSel)
		}
		g := gapS.Render(" ")
		codeS, codeC, detail := "—", cFaint, ""
		if w, ok := primaryWeb(a); ok {
			codeS, codeC = fmt.Sprint(w.StatusCode), codeColor(w.StatusCode)
			detail = w.Title
		}
		if ep := extraPorts(a); ep != "" {
			detail = strings.TrimSpace(detail + " +" + ep)
		}
		nameC := cText
		if a.Status == "wildcard" {
			nameC = cFaint
		}
		cur := " "
		if sel {
			cur = lipgloss.NewStyle().Foreground(cAccent).Background(cSel).Render("▎")
		}
		riskS, riskC := "·", cFaint
		if a.Risk > 0 {
			riskS = fmt.Sprint(a.Risk)
			switch {
			case a.Risk >= 10:
				riskC = cBad
			case a.Risk >= 4:
				riskC = cWarn
			default:
				riskC = cMuted
			}
		}
		line := cur + g + seg(nameC, sel, nameW, a.Name)
		if showIP {
			line += g + seg(cMuted, false, 15, firstIP(a))
		}
		line += g + seg(codeC, true, 5, codeS)
		if showState {
			line += g + seg(colors[a.Status], false, 11, "● "+shortState[a.Status])
		}
		if showRisk {
			line += g + seg(riskC, true, 6, riskS)
		}
		if showDetail {
			line += g + seg(cFaint, false, detailW, detail)
		}
		b.WriteString(line + "\n")
	}
	if len(rows) == 0 {
		b.WriteString(faint.Render(i18n.T("  sin activos para este filtro")) + "\n")
	}
	for i := end - start; i < size; i++ {
		b.WriteString("\n")
	}
	b.WriteString(m.rule() + "\n")
	offscreen := 0 // unresolved names without a lead stay out of the table unless asked for
	for _, a := range r.Assets {
		if !resolved(a) && a.Risk == 0 {
			offscreen++
		}
	}
	state := map[bool]string{true: "visibles", false: "ocultos"}[m.unresolved]
	b.WriteString(fitLine(fmt.Sprintf(i18n.T("%d/%d · filtro %s · orden %s · %d sin resolver %s · informes %s"),
		min(m.cursor+1, len(rows)), len(rows), i18n.T(filterNames[m.filter]), i18n.T(sortNames[m.sortBy]), offscreen, state, m.path), m.width()) + "\n")
	for _, l := range limitationLines(r.Limitations, m.width()) {
		b.WriteString(l + "\n")
	}
	b.WriteString(keysFit(m.width(), "↑↓", "mover", "tab", "vista", "enter", "detalle", "/", "buscar", "f", "filtro", "s", "orden", "u", "sin resolver", "n", "nuevo", "ctrl+l", "ES/EN", "q", "salir"))
	return b.String()
}

func (m tuiModel) detailView() string {
	rows := m.rows()
	if m.cursor >= len(rows) {
		return faint.Render(i18n.T("sin selección"))
	}
	a := rows[m.cursor]
	var b strings.Builder
	b.WriteString(m.statusBar(a.Status) + "\n\n")
	fmt.Fprintf(&b, " %s\n\n", title.Render(a.Name))
	line := func(k, v string) {
		if v != "" {
			fmt.Fprintf(&b, " %s %s\n", faint.Render(fmt.Sprintf("%-9s", k)), text.Render(truncate(v, m.width()-14)))
		}
	}
	line("ip", strings.Join(a.IPs, ", "))
	line("cname", strings.Join(a.CNAMEs, ", "))
	line("fuentes", strings.Join(a.Sources, ", "))
	line("proveedor", a.Provider)
	if a.Risk > 0 {
		line("riesgo", fmt.Sprintf(i18n.T("%d (alta 10, media 4, baja 1)"), a.Risk))
	}
	for _, is := range a.Issues {
		fmt.Fprintf(&b, " %s %s\n", codeStyle(severityCode(is.Severity)).Render(fmt.Sprintf("%-6s", is.Severity)), text.Render(truncate(is.Title, m.width()-12)))
	}
	b.WriteString("\n")
	for _, w := range a.Web {
		port := ""
		if w.Port != 0 {
			port = fmt.Sprintf(":%d", w.Port)
		}
		if w.Error != "" {
			fmt.Fprintf(&b, " %s\n", faint.Render(fmt.Sprintf(i18n.T("%-12s sin respuesta"), w.Scheme+port)))
			continue
		}
		fmt.Fprintf(&b, " %s %s %s\n", text.Render(fmt.Sprintf("%-12s", w.Scheme+port)), codeStyle(w.StatusCode).Render(fmt.Sprintf("%d", w.StatusCode)), faint.Render(truncate(strings.TrimSpace(w.Title+" · "+w.Server), 60)))
		if w.Location != "" {
			fmt.Fprintf(&b, " %s\n", faint.Render("             → "+truncate(w.Location, 70)))
		}
		if w.CertIssuer != "" {
			fmt.Fprintf(&b, " %s\n", faint.Render(fmt.Sprintf(i18n.T("             cert %s hasta %s %s"), w.CertIssuer, w.CertNotAfter.Format("2006-01-02"), w.TLSVersion)))
		}
		if w.CertError != "" {
			fmt.Fprintf(&b, " %s\n", faint.Render("             certificado no verificado: "+truncate(w.CertError, 65)))
		}
	}
	for _, w := range a.Web {
		if len(w.CertSANs) > 0 {
			b.WriteString("\n")
			line("san", strings.Join(w.CertSANs, ", "))
			break
		}
	}
	b.WriteString("\n" + m.rule() + "\n" + keys("esc", "volver"))
	return b.String()
}

// severityCode maps an issue severity to an HTTP-like class so it reuses the code colors.
func severityCode(sev string) int {
	switch sev {
	case "alta":
		return 500
	case "media":
		return 400
	case "baja":
		return 300
	}
	return 200
}

func webTitle(a recon.Asset) string {
	if w, ok := primaryWeb(a); ok {
		return w.Title
	}
	return ""
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		if n < 1 {
			return ""
		}
		return string(r[:n-1]) + "…"
	}
	return s
}

func runTUI(c Config, analyst string) error {
	if servers, err := recon.ParseDNSServers(c.DNS); err != nil {
		return err
	} else {
		recon.SetDNSServers(servers) // reverse lookups of typed IPs honor the configured resolvers too
	}
	m := newTUI(c, analyst)
	m.motion = motionAllowed()
	if m.motion {
		m.reveal = 1
	}
	_, err := tea.NewProgram(m, tea.WithAltScreen()).Run()
	return err
}

func isTerminal(f *os.File) bool {
	return isatty.IsTerminal(f.Fd()) || isatty.IsCygwinTerminal(f.Fd())
}
