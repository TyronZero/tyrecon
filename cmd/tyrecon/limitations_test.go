package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/TyronZero/tyrecon/internal/recon"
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
