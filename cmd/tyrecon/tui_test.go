package main

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/tyzero-security/tyrecon/internal/recon"
	tea "github.com/charmbracelet/bubbletea"
)

func noPTR(context.Context, string) ([]string, error) { return nil, errors.New("sin PTR") }

func TestParseTargetAcceptsDomainURLAndIP(t *testing.T) {
	ptr := func(_ context.Context, ip string) ([]string, error) { return []string{"srv1.example.co.uk."}, nil }
	for in, want := range map[string]string{
		"ejemplo.org":                        "ejemplo.org",
		"https://www.Ejemplo.org:8443/a?b=1": "ejemplo.org",
		"api.sub.example.com/x":              "example.com",
		"93.184.216.34":                      "example.co.uk",
		"http://93.184.216.34/":              "example.co.uk",
	} {
		if got, err := parseTarget(in, ptr); err != nil || got != want {
			t.Errorf("%q -> %q, %v (want %q)", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "   ", "localhost", "10.0.0.1", "127.0.0.1", "100.64.1.1", "com"} {
		if got, err := parseTarget(bad, ptr); err == nil {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
	if _, err := parseTarget("93.184.216.34", noPTR); err == nil {
		t.Error("IP without reverse name accepted")
	}
}

func typeText(m tuiModel, s string) tuiModel {
	for _, r := range s {
		next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		m = next.(tuiModel)
	}
	return m
}

func press(m tuiModel, k tea.KeyType) (tuiModel, tea.Cmd) {
	next, cmd := m.Update(tea.KeyMsg{Type: k})
	return next.(tuiModel), cmd
}

func fakeTUI(analyst string, ran *scanOpts) tuiModel {
	m := newTUI(Config{}, analyst)
	m.ptr = noPTR
	m.runner = func(_ context.Context, _ io.Writer, _ Config, d string, o scanOpts, _ func(recon.Event)) (recon.Result, string, error) {
		*ran = o
		return recon.Result{Domain: d}, "reports/x", nil
	}
	return m
}

func TestTUIRunsFullScanDirectlyAndAsksAnalystOnlyWhenMissing(t *testing.T) {
	var ran scanOpts
	m := fakeTUI("", &ran)
	m = typeText(m, "https://example.com/a")
	m, _ = press(m, tea.KeyEnter)
	if m.state != stConfirm { // the authorization question comes before anything is contacted
		t.Fatalf("state=%v note=%q", m.state, m.note)
	}
	m = typeText(m, "s")
	if m.state != stAnalyst {
		t.Fatalf("state=%v note=%q", m.state, m.note)
	}
	m, _ = press(m, tea.KeyEnter) // empty analyst is refused
	if m.state != stAnalyst || m.note == "" {
		t.Fatal("empty analyst accepted")
	}
	m = typeText(m, "Amigo")
	m, cmd := press(m, tea.KeyEnter)
	if m.state != stRunning || cmd == nil {
		t.Fatalf("state=%v", m.state)
	}
	done := cmd().(tea.BatchMsg)[1]().(scanDoneMsg)
	if ran.Analyst != "Amigo" || ran.Profile != "standard" || done.err != nil {
		t.Fatalf("ran=%+v", ran)
	}
	m2 := fakeTUI("Preset", &ran)
	m2 = typeText(m2, "example.com")
	m2, _ = press(m2, tea.KeyEnter)
	m2 = typeText(m2, "s")
	if m2.state != stRunning {
		t.Fatalf("known analyst still asked: state=%v", m2.state)
	}
}

func TestTUIAsksForAuthorizationBeforeScanning(t *testing.T) {
	var ran scanOpts
	m := fakeTUI("Ana", &ran)
	m = typeText(m, "example.com")
	m, _ = press(m, tea.KeyEnter)
	if m.state != stConfirm || !strings.Contains(m.View(), "example.com") || !strings.Contains(m.View(), "autorización") {
		t.Fatalf("no authorization question: state=%v\n%s", m.state, m.View())
	}
	if m, _ = press(m, tea.KeyEnter); m.state != stConfirm {
		t.Fatal("enter must not count as an answer")
	}
	if m, _ = press(m, tea.KeyEsc); m.state != stInput {
		t.Fatalf("esc must go back to the domain: state=%v", m.state)
	}
	if ran.Profile != "" {
		t.Fatal("nothing may run before the user answers")
	}
	// "p": authorized, but without connections to ports
	m = typeText(m, "example.com")
	m, _ = press(m, tea.KeyEnter)
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	m = next.(tuiModel)
	if m.state != stRunning || cmd == nil {
		t.Fatalf("state=%v", m.state)
	}
	cmd().(tea.BatchMsg)[1]()
	if !ran.NoPorts {
		t.Fatal("answer p must scan without ports")
	}
	// "s": full scan
	m = fakeTUI("Ana", &ran)
	m = typeText(m, "example.com")
	m, _ = press(m, tea.KeyEnter)
	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	cmd().(tea.BatchMsg)[1]()
	if ran.NoPorts || next.(tuiModel).state != stRunning {
		t.Fatalf("answer s must run the full scan: %+v", ran)
	}
}

func TestTUISkipsTheQuestionForDomainsListedInTheConfiguration(t *testing.T) {
	var ran scanOpts
	m := fakeTUI("Ana", &ran)
	m.cfg.AuthorizedDomains = []string{"example.com"}
	m = typeText(m, "example.com")
	if m, _ = press(m, tea.KeyEnter); m.state != stRunning {
		t.Fatalf("a configured authorized domain must not be asked again: state=%v", m.state)
	}
}

func TestTUIRespectsOptionalAllowList(t *testing.T) {
	var ran scanOpts
	m := fakeTUI("Amigo", &ran)
	m.cfg.AuthorizedDomains = []string{"otro.org"}
	m = typeText(m, "example.com")
	m, _ = press(m, tea.KeyEnter)
	if m.state != stInput || m.note == "" {
		t.Fatalf("out-of-scope domain accepted: state=%v", m.state)
	}
}

func TestTUIFirstCtrlCCancelsWithoutQuittingSecondQuits(t *testing.T) {
	var ran scanOpts
	m := fakeTUI("A", &ran)
	m = typeText(m, "example.com")
	m, _ = press(m, tea.KeyEnter)
	m = typeText(m, "s")
	if m.state != stRunning {
		t.Fatalf("state=%v", m.state)
	}
	cancelled := false
	m.cancel = func() { cancelled = true }
	m, cmd := press(m, tea.KeyCtrlC)
	if !cancelled || !m.cancelling || m.state != stRunning || cmd != nil {
		t.Fatalf("first ctrl+c: cancelled=%v state=%v", cancelled, m.state)
	}
	if _, cmd = press(m, tea.KeyCtrlC); cmd == nil || cmd() != tea.Quit() {
		t.Fatal("second ctrl+c did not quit")
	}
}

func TestTUIFeedShowsRealEventsWithTimestampsAndStages(t *testing.T) {
	var ran scanOpts
	m := fakeTUI("A", &ran)
	m.domain = "example.com"
	next, _ := m.start()
	m = next.(tuiModel)
	for _, e := range []recon.Event{
		{Stage: "fuentes", Kind: "start", Msg: "crt.sh"},
		{Stage: "fuentes", Kind: "done", Done: 3, Total: 3, Msg: "3 activos únicos"},
		{Stage: "dns", Kind: "progress", Done: 1, Total: 3, Msg: "a.example.com → 192.0.2.1 [confirmado]"},
		{Stage: "web", Kind: "progress", Done: 1, Total: 3, Msg: "a.example.com → 503 Down"},
	} {
		next, _ := m.Update(eventMsg(e))
		m = next.(tuiModel)
	}
	v := m.View()
	for _, want := range []string{"1 resueltos", "1 con web", "3 nombres", "Fuentes públicas", "Resolución DNS", "1/3", "fuente: crt.sh", "a.example.com → 192.0.2.1", "503 Down", "●"} {
		if !strings.Contains(v, want) {
			t.Fatalf("missing %q in\n%s", want, v)
		}
	}
}

func resultModel() tuiModel {
	var ran scanOpts
	m := fakeTUI("A", &ran)
	m.state = stDone
	m.result = recon.Result{Domain: "example.com", Status: "completo", Assets: []recon.Asset{
		{Name: "ok.example.com", Status: "confirmado", IPs: []string{"192.0.2.1"}, Web: []recon.WebCheck{{Scheme: "https", Port: 443, StatusCode: 200, Title: "Home"}}},
		{Name: "down.example.com", Status: "confirmado", IPs: []string{"192.0.2.2"}, Web: []recon.WebCheck{{Scheme: "https", Port: 443, StatusCode: 503, Title: "Unavailable"}, {Scheme: "http", Port: 8080, StatusCode: 200}}},
		{Name: "silent.example.com", Status: "confirmado", IPs: []string{"192.0.2.3"}, Web: []recon.WebCheck{{Scheme: "https", Port: 443, Error: "refused"}}},
		{Name: "gone.example.com", Status: "sin_resolucion"},
	}}
	return m
}

func TestTUIResultsShowIPsHTTPCodesAndHideUnresolved(t *testing.T) {
	m := resultModel()
	v := m.View()
	for _, want := range []string{"192.0.2.1", "200", "503", "Unavailable", "8080:200", "ok.example.com", "5xx"} {
		if !strings.Contains(v, want) {
			t.Fatalf("missing %q in\n%s", want, v)
		}
	}
	if strings.Contains(v, "gone.example.com") {
		t.Fatal("unresolved name shown by default")
	}
	m, _ = pressRune(m, 'u')
	if !strings.Contains(m.View(), "gone.example.com") {
		t.Fatal("u did not reveal unresolved names")
	}
}

func pressRune(m tuiModel, r rune) (tuiModel, tea.Cmd) {
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	return next.(tuiModel), cmd
}

func TestTUIFilterByHTTPClassAndDetail(t *testing.T) {
	m := resultModel()
	m, _ = pressRune(m, 'f') // 2xx
	if r := m.rows(); len(r) != 1 || r[0].Name != "ok.example.com" {
		t.Fatalf("2xx rows=%v", r)
	}
	for i := 0; i < 3; i++ { // 3xx, 4xx, 5xx
		m, _ = pressRune(m, 'f')
	}
	if r := m.rows(); len(r) != 1 || r[0].Name != "down.example.com" {
		t.Fatalf("5xx rows=%v", r)
	}
	m, _ = press(m, tea.KeyEnter)
	if m.state != stDetail || !strings.Contains(m.View(), "503") || !strings.Contains(m.View(), ":8080") {
		t.Fatalf("detail view:\n%s", m.View())
	}
	m, _ = press(m, tea.KeyEsc)
	if m.state != stDone {
		t.Fatalf("state=%v", m.state)
	}
}

func TestTUIViewsRender(t *testing.T) {
	m := resultModel()
	for _, s := range []tuiState{stInput, stAnalyst, stRunning, stDone, stDetail} {
		m.state = s
		if m.prog == nil {
			m.prog = map[string]recon.Event{}
		}
		if m.View() == "" {
			t.Fatalf("empty view for %v", s)
		}
	}
}

func TestTUISearchFiltersRowsAndEscClears(t *testing.T) {
	var ran scanOpts
	m := fakeTUI("A", &ran)
	m.state = stDone
	m.result = recon.Result{Assets: []recon.Asset{
		{Name: "api.example.com", Status: "confirmado", IPs: []string{"192.0.2.1"}, Web: []recon.WebCheck{{Scheme: "https", StatusCode: 200, Title: "API"}}},
		{Name: "blog.example.com", Status: "confirmado", IPs: []string{"192.0.2.2"}, Provider: "Cloudflare", Web: []recon.WebCheck{{Scheme: "https", StatusCode: 200, Title: "Blog"}}},
	}}
	m, _ = pressRune(m, '/')
	m = typeText(m, "cloud")
	if !m.searching || len(m.rows()) != 1 || m.rows()[0].Name != "blog.example.com" {
		t.Fatalf("search=%v rows=%d", m.searching, len(m.rows()))
	}
	m, _ = press(m, tea.KeyEnter)
	if m.searching || len(m.rows()) != 1 {
		t.Fatal("enter must keep the filter")
	}
	m, _ = pressRune(m, '/')
	m, _ = press(m, tea.KeyEsc)
	if m.query != "" || len(m.rows()) != 2 {
		t.Fatalf("esc must clear: %q %d", m.query, len(m.rows()))
	}
}

func TestTUIShowsRiskyUnresolvedLeadsByDefault(t *testing.T) {
	var ran scanOpts
	m := fakeTUI("A", &ran)
	m.state = stDone
	m.result = recon.Result{Assets: []recon.Asset{
		{Name: "old.example.com", Status: "sin_resolucion", Risk: 10},
		{Name: "gone.example.com", Status: "sin_resolucion"},
	}}
	if r := m.rows(); len(r) != 1 || r[0].Name != "old.example.com" {
		t.Fatalf("rows=%v", r)
	}
	if strings.Contains(m.View(), "MODO") {
		t.Fatal("no modes exist")
	}
}

func TestTUIAnalystStepAsksForNameNotDomain(t *testing.T) {
	var ran scanOpts
	m := fakeTUI("", &ran)
	m = typeText(m, "example.com")
	m, _ = press(m, tea.KeyEnter)
	m = typeText(m, "s")
	if m.state != stAnalyst || m.input.Placeholder != "tu nombre o alias" || !strings.Contains(m.View(), "tu nombre") {
		t.Fatalf("state=%v placeholder=%q", m.state, m.input.Placeholder)
	}
	m = typeText(m, "Ana")
	m, _ = press(m, tea.KeyEnter)
	if m.input.Placeholder != "dominio, URL o IP" {
		t.Fatalf("placeholder not restored: %q", m.input.Placeholder)
	}
}

func TestStageLabelsFitTheFixedColumn(t *testing.T) {
	for _, st := range stageNames {
		if n := len([]rune(st.label)); n > stageLabelWidth {
			t.Errorf("%q has %d characters, the column holds %d", st.label, n, stageLabelWidth)
		}
	}
}
