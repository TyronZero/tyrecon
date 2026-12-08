package main

import (
	"strings"
	"testing"
)

func TestLogoRowsAreEvenAndFitOrFallBack(t *testing.T) {
	rows := logoRows("TYRECON")
	w := len([]rune(rows[0]))
	for i, r := range rows {
		if n := len([]rune(r)); n != w {
			t.Fatalf("row %d is %d wide, row 0 is %d", i, n, w)
		}
	}
	if logo(w+3) == "" || logo(w+2) != "" {
		t.Fatal("the logo must appear only when it fits")
	}
	if got := strings.Count(logo(200), "\n"); got != 6 {
		t.Fatalf("logo has %d rows", got)
	}
}

func TestStartScreenShowsLogoWideAndCompactBrandNarrow(t *testing.T) {
	var ran scanOpts
	m := fakeTUI("", &ran)
	m.w, m.h = 120, 30
	if !strings.Contains(m.View(), "╚═╝") {
		t.Fatal("wide terminal must show the wordmark")
	}
	m.w = 60
	if v := m.View(); strings.Contains(v, "╚═╝") || !strings.Contains(v, "tyrecon") {
		t.Fatal("narrow terminal must fall back to the compact brand")
	}
}
