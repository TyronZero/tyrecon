package main

import (
	"strings"
	"testing"
)

func TestPreviewTargetAnswersWithoutTheNetwork(t *testing.T) {
	cases := []struct {
		in, domain, kind string
		bad              bool
	}{
		{"", "", "", false},
		{"example.com", "example.com", "dominio", false},
		{"  WWW.Example.COM. ", "example.com", "dominio", false},
		{"https://shop.example.co.uk/a?b=1", "example.co.uk", "url", false},
		{"8.8.8.8", "", "ip", false},
		{"10.0.0.1", "", "ip", true},
		{"localhost", "", "dominio", true},
		{"no es un dominio", "", "dominio", true},
	}
	for _, c := range cases {
		p := previewTarget(c.in)
		if p.Domain != c.domain || p.Kind != c.kind || (p.Err != "") != c.bad {
			t.Errorf("previewTarget(%q)=%+v, want domain=%q kind=%q bad=%v", c.in, p, c.domain, c.kind, c.bad)
		}
	}
}

func TestTargetScreenGivesLiveFeedbackAndKeepsItsWidth(t *testing.T) {
	var ran scanOpts
	m := fakeTUI("", &ran)
	m.w, m.h = 120, 30
	if !strings.Contains(m.View(), "https://example.com/ruta") {
		t.Fatal("an empty field must show examples of what it accepts")
	}
	m = typeText(m, "https://www.example.com/x")
	v := m.View()
	if !strings.Contains(v, "✓ example.com") || !strings.Contains(v, "⏎ lanzar") {
		t.Fatalf("a valid target must show its domain and the launch hint:\n%s", v)
	}
	m.input.Reset()
	m = typeText(m, "10.0.0.1")
	if !strings.Contains(m.View(), "✗ la IP no es pública") {
		t.Fatal("an invalid target must say why while typing")
	}
	w := 0
	for _, l := range strings.Split(m.prompt("objetivo", "⏎ lanzar", cAccent), "\n") {
		if n := lipglossWidth(l); n > w {
			w = n
		}
	}
	if w > m.panelWidth()+2 {
		t.Fatalf("the field overflows its panel: %d > %d", w, m.panelWidth()+2)
	}
}
