package main

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/tyzero-security/tyrecon/internal/recon"
)

func TestSparklineScalesToTheTallestValue(t *testing.T) {
	if got := sparkline([]int{0, 1, 4, 8}); got != "▁▂▄█" {
		t.Fatalf("sparkline=%q", got)
	}
	if got := sparkline([]int{0, 0}); got != "▁▁" {
		t.Fatalf("flat sparkline=%q", got)
	}
}

func TestRhythmWindowSlidesAndSurvivesLongPauses(t *testing.T) {
	var m tuiModel
	t0 := time.Unix(1000, 0)
	m.bump(t0)
	m.bump(t0)
	m.bump(t0.Add(2 * time.Second))
	if len(m.rate) != rateSlots || m.rate[rateSlots-1] != 1 || m.rate[rateSlots-3] != 2 {
		t.Fatalf("rate=%v", m.rate)
	}
	m.bump(t0.Add(time.Hour)) // a long pause must not loop for an hour or keep old counts
	if sum := func() (n int) {
		for _, x := range m.rate {
			n += x
		}
		return
	}(); sum != 1 {
		t.Fatalf("rate after pause=%v", m.rate)
	}
}

func TestRevealRowsShowsOnlyTheFirstRows(t *testing.T) {
	art := logo(200)
	if strings.Count(revealRows(art, 2), "\n") != strings.Count(art, "\n") {
		t.Fatal("the cut wordmark must keep its height so the screen does not jump")
	}
	if strings.Contains(revealRows(art, 2), "╚═╝") || revealRows(art, 0) != art || revealRows(art, 9) != art {
		t.Fatal("reveal must hide the lower rows until done")
	}
}

func TestBootAnimationEndsAndAnyKeySkipsIt(t *testing.T) {
	var ran scanOpts
	m := fakeTUI("", &ran)
	m.reveal = 1
	for i := 0; i < 8 && m.reveal > 0; i++ {
		next, _ := m.Update(bootMsg{})
		m = next.(tuiModel)
	}
	if m.reveal != 0 {
		t.Fatalf("animation did not finish: %d", m.reveal)
	}
	m.reveal = 3
	m, _ = press(m, tea.KeyRunes)
	if m.reveal != 0 {
		t.Fatal("a key must skip the animation")
	}
}

func demoResult() recon.Result {
	return recon.Result{Domain: "example.com", Status: "completo",
		Assets: []recon.Asset{
			{Name: "a.example.com", Status: "confirmado", IPs: []string{"198.51.100.1"}, Issues: []recon.Issue{{Severity: "alta", Title: "Panel expuesto"}}, Risk: 10},
			{Name: "b.example.com", Status: "confirmado", IPs: []string{"198.51.100.2"}},
		},
		IPInfo: []recon.IPInfo{{IP: "198.51.100.1", OpenPorts: []int{22, 443}}, {IP: "198.51.100.2", Shared: true}},
		Issues: []recon.Issue{{Severity: "media", Title: "DMARC con p=none"}}}
}

func TestResultTabsSwitchAndKeepTheirOwnCursor(t *testing.T) {
	var ran scanOpts
	m := fakeTUI("x", &ran)
	m.state, m.result = stDone, demoResult()
	if !strings.Contains(m.View(), "activos 2") || !strings.Contains(m.View(), "hallazgos 2") || !strings.Contains(m.View(), "IP y puertos 2") {
		t.Fatal("the tab bar must show the three counts")
	}
	m, _ = press(m, tea.KeyTab)
	if m.tab != 1 || !strings.Contains(m.View(), "Panel expuesto") || !strings.Contains(m.View(), "DMARC con p=none") {
		t.Fatalf("findings tab not shown: tab=%d", m.tab)
	}
	m, _ = press(m, tea.KeyDown)
	m, _ = press(m, tea.KeyDown)
	m, _ = press(m, tea.KeyDown)
	if m.cursor != 1 { // two findings: the cursor stops at the last row
		t.Fatalf("cursor=%d", m.cursor)
	}
	m, _ = press(m, tea.KeyEnter)
	if m.state != stDone {
		t.Fatal("enter must not open a detail view from the findings tab")
	}
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("3")})
	m = next.(tuiModel)
	if m.tab != 2 || m.cursor != 0 || !strings.Contains(m.View(), "22, 443") || !strings.Contains(m.View(), "compartida") {
		t.Fatalf("IP tab not shown: tab=%d", m.tab)
	}
	m, _ = press(m, tea.KeyShiftTab)
	if m.tab != 1 {
		t.Fatalf("shift+tab went to %d", m.tab)
	}
}

func TestLogLinesShowTheirStageColumn(t *testing.T) {
	var ran scanOpts
	m := fakeTUI("x", &ran)
	m.state, m.started, m.prog = stRunning, time.Now(), map[string]recon.Event{}
	m.log = appendFeed(nil, recon.Event{Kind: "progress", Stage: "dns", Msg: "a.example.com → 198.51.100.1"})
	if v := m.View(); !strings.Contains(v, "dns") || !strings.Contains(v, "a.example.com") || !strings.Contains(v, "ritmo") {
		t.Fatalf("running view lacks the stage column or rhythm:\n%s", v)
	}
}
