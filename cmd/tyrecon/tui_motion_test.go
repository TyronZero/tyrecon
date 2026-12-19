package main

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/tyzero-security/tyrecon/internal/recon"
)

func TestDecodeResolvesFromNoiseAndKeepsLengthAndSpaces(t *testing.T) {
	src := "dev.example.com → 198.51.100.40"
	for age := 0; age < decodeFrames; age++ {
		got := decodeText(src, age, 3)
		if len([]rune(got)) != len([]rune(src)) {
			t.Fatalf("age %d changed the length: %q", age, got)
		}
		for i, r := range []rune(src) {
			if r == ' ' && []rune(got)[i] != ' ' {
				t.Fatalf("age %d moved a space: %q", age, got)
			}
		}
	}
	if decodeText(src, 0, 3) == src || decodeText(src, decodeFrames, 3) != src {
		t.Fatal("it must start as noise and end as the real text")
	}
}

func TestRadarPlacesOneDotPerNameAndTheSweepMoves(t *testing.T) {
	blips := []blip{{hashOf("a.example.com"), 0}, {hashOf("b.example.com"), 0}, {hashOf("c.example.com"), 0}}
	count := func(f int) (dots int, sweep string) {
		g := radarGrid(f, blips, true)
		var b strings.Builder
		for y := range g {
			for x := range g[y] {
				switch g[y][x].r {
				case '●', '◉', '•':
					dots++
				}
				b.WriteRune(g[y][x].r)
			}
		}
		return dots, b.String()
	}
	d1, s1 := count(100)
	_, s2 := count(110)
	if d1 < 2 || d1 > 3 { // two dots can share a cell, none may be lost
		t.Fatalf("dots=%d", d1)
	}
	if s1 == s2 {
		t.Fatal("the sweep did not move between frames")
	}
	still := radarGrid(0, nil, false)
	for y := range still {
		for x := range still[y] {
			if r := still[y][x].r; r == '▓' || r == '▒' {
				t.Fatal("without motion the radar must not draw the sweep")
			}
		}
	}
}

func TestMotionOffDrawsNoGlintAndNoCascade(t *testing.T) {
	var ran scanOpts
	m := fakeTUI("x", &ran)
	if m.sweepPos() >= 0 || m.cascadeRows(12) != 12 || m.animating() && m.motion {
		t.Fatal("motion must be off by default in the model (tests, NO_MOTION)")
	}
	m.motion, m.state, m.doneAt, m.frame = true, stDone, 0, 0
	if m.cascadeRows(12) >= 12 {
		t.Fatal("results must cascade in when motion is on")
	}
	m.frame = cascadeFrames + 3
	if m.cascadeRows(12) != 12 || m.animating() {
		t.Fatal("the cascade must finish and the ticker must stop on a settled screen")
	}
}

func TestTickerStartsOnlyWhenNeededAndStopsWhenSettled(t *testing.T) {
	var ran scanOpts
	m := fakeTUI("x", &ran)
	m.motion = true
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("a")}) // start screen animates
	m = next.(tuiModel)
	if cmd == nil || !m.ticking {
		t.Fatal("the start screen must start the frame ticker")
	}
	m.state, m.doneAt, m.frame = stDetail, 0, 100 // a settled screen
	next, cmd = m.Update(animTickMsg{})
	m = next.(tuiModel)
	if m.ticking || cmd != nil {
		t.Fatal("the ticker must stop on a settled screen")
	}
}

func TestRunningViewShowsRadarOnlyWhenWideEnough(t *testing.T) {
	var ran scanOpts
	m := fakeTUI("x", &ran)
	m.state, m.started, m.prog = stRunning, time.Now(), map[string]recon.Event{"dns": {Kind: "progress", Done: 1, Total: 3, Stage: "dns"}}
	m.w, m.h = 140, 40
	if !strings.Contains(m.View(), "radar") {
		t.Fatal("wide terminals show the radar")
	}
	m.w = 90
	if strings.Contains(m.View(), "radar") {
		t.Fatal("narrow terminals must not show the radar")
	}
}

func lipglossWidth(s string) int { return lipgloss.Width(s) }
