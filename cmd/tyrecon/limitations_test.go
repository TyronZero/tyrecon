package main

import (
	"bytes"
	"github.com/charmbracelet/lipgloss"
	"regexp"
	"strings"
	"testing"

	"github.com/tyzero-security/tyrecon/internal/recon"
)

// Messages as the engine writes them (internal/recon): they must reach the console and the TUI as the first limitation.
var scanWarnings = map[string]string{
	"DNS caído":           "El DNS no respondió: 26 de 26 consultas caducaron o fallaron; el resultado no es fiable. Compruebe su resolvedor/VPN y repita el escaneo.",
	"dominio inexistente": "El dominio ejemplo.invalid no tiene registros DNS ni activos conocidos: compruebe que está bien escrito.",
	"dominio histórico":   "El dominio ejemplo.org ya no tiene registros DNS; los 3 activos proceden de fuentes históricas y pueden no existir hoy.",
	"DNS inestable":       "DNS inestable: 25 de 26 consultas necesitaron reintentos; el escaneo se completó pero repítalo si faltan resultados.",
}

func TestConsoleSummaryPrintsFirstLimitationOnItsOwnLine(t *testing.T) {
	for name, msg := range scanWarnings {
		var out bytes.Buffer
		printSummary(&out, recon.Result{Status: "parcial", Limitations: []string{msg, "DNS a.example.org: lookup : i/o timeout"}}, "reports/x")
		lines := strings.Split(out.String(), "\n")
		if !strings.Contains(out.String(), "Informes: reports/x\n") || len(lines) < 4 || lines[2] != "Limitación: "+msg {
			t.Errorf("%s: salida\n%s", name, out.String())
		}
	}
}

func TestTUIResultsShowFirstLimitation(t *testing.T) {
	for name, msg := range scanWarnings {
		m := resultModel()
		m.result.Limitations = []string{msg, "otra"}
		if v := m.View(); !strings.Contains(v, msg[:60]) {
			t.Errorf("%s: la vista no muestra %q\n%s", name, msg[:60], v)
		}
	}
}

func plain(s string) string { return ansiRE.ReplaceAllString(s, "") }

var ansiRE = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// squash joins wrapped lines so a message can be searched whole.
func squash(s string) string { return strings.Join(strings.Fields(s), " ") }

func TestTUILimitationsWrapWholeAtEveryWidth(t *testing.T) {
	for _, w := range []int{40, 60, 80, 120} {
		for name, msg := range scanWarnings {
			lines := limitationLines([]string{msg, "DNS a.example.org: lookup : i/o timeout"}, w-2)
			var all []string
			for _, l := range lines {
				p := plain(l)
				if lipgloss.Width(p) > w-2 {
					t.Errorf("w=%d %s: línea de %d columnas: %q", w, name, lipgloss.Width(p), p)
				}
				all = append(all, strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(p), "●")))
			}
			if !strings.Contains(squash(strings.Join(all, " ")), msg) {
				t.Errorf("w=%d %s: el aviso se cortó:\n%s", w, name, strings.Join(all, "\n"))
			}
		}
	}
}

func TestTUIResultViewFitsNarrowWidthsAndKeepsWarning(t *testing.T) {
	msg := scanWarnings["dominio inexistente"]
	for _, w := range []int{40, 60, 80, 120} {
		m := resultModel()
		m.w = w
		m.result.Limitations = []string{msg, "otra limitación"}
		for tab := 0; tab < 3; tab++ {
			m.tab = tab
			v := plain(m.View())
			if tab == 0 && !strings.Contains(squash(v), msg) {
				t.Errorf("w=%d: la vista no muestra el aviso completo", w)
			}
			for _, l := range strings.Split(v, "\n") {
				if lipgloss.Width(l) > w {
					t.Errorf("w=%d tab=%d: línea de %d columnas: %q", w, tab, lipgloss.Width(l), l)
				}
			}
			if !strings.Contains(squash(v), "q salir") {
				t.Errorf("w=%d tab=%d: falta la ayuda completa", w, tab)
			}
		}
	}
}

func TestTUIKeysBarWrapsInsteadOfCutting(t *testing.T) {
	pairs := []string{"↑↓", "mover", "tab", "vista", "enter", "detalle", "/", "buscar", "f", "filtro", "s", "orden", "u", "sin resolver", "n", "nuevo", "q", "salir"}
	for _, w := range []int{20, 40, 60, 80, 120} {
		out := plain(keysFit(w, pairs...))
		for _, l := range strings.Split(out, "\n") {
			if lipgloss.Width(l) > max(w, 22) {
				t.Errorf("w=%d: %q", w, l)
			}
		}
		if !strings.Contains(squash(out), "u sin resolver") || !strings.Contains(squash(out), "q salir") {
			t.Errorf("w=%d: se perdió una tecla: %q", w, out)
		}
	}
}

func TestTUITinyAndNegativeWidthsDoNotPanic(t *testing.T) {
	for _, w := range []int{-50, -1, 0, 1, 5, 10, 19, 20, 25} {
		m := resultModel()
		m.w, m.h = w, 10
		m.result.Limitations = []string{scanWarnings["DNS caído"], "x"}
		for tab := 0; tab < 3; tab++ {
			m.tab = tab
			_ = m.View()
		}
		m.tab = 0
		m.state = stDone
		_ = limitationLines([]string{scanWarnings["DNS caído"]}, w)
		_ = keysFit(w, "a", "b")
		_ = wrapText("palabra_larguísima_sin_espacios_para_romper", w, "  ", 2)
		_ = truncate("hola", w)
	}
}

func TestWrapTextHardSplitsLongWords(t *testing.T) {
	word := strings.Repeat("ab", 100) // 200 characters
	for _, w := range []int{20, 40, 80} {
		for _, s := range []string{word, "inicio " + word + " fin", strings.Repeat("日本", 60)} {
			lines := wrapText(s, w, "  ", 0)
			for _, l := range lines {
				if lipgloss.Width(l) > w {
					t.Errorf("w=%d: línea de %d celdas: %q", w, lipgloss.Width(l), l)
				}
			}
			if strings.ReplaceAll(strings.Join(lines, ""), " ", "") != strings.ReplaceAll(s, " ", "") {
				t.Errorf("w=%d: se perdió texto", w)
			}
		}
	}
}
