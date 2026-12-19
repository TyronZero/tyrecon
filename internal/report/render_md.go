package report

import (
	"fmt"
	"strings"

	"github.com/tyzero-security/tyrecon/internal/i18n"
	"github.com/tyzero-security/tyrecon/internal/recon"
)

// Fixed texts shared by every format.
const (
	noteResolution = "Una fuente que menciona un nombre no prueba que hoy resuelva. Solo se marca como confirmado lo que resolvió por DNS durante este escaneo."
	noteMethod     = "No se ejecutaron pruebas de explotación. Los nombres de fuentes públicas pueden ser históricos y el informe no asegura haber descubierto todos los subdominios."
	noteFindings   = "Los hallazgos proceden de comprobaciones automáticas y no se han validado manualmente."
	noteRisk       = "Mayor puntaje de riesgo (alta 10, media 4, baja 1)"
	noteTechTitle  = "Resumen técnico"
)

func (g infraGroup) Header() string {
	h := strings.Join(g.IPs, ", ")
	if g.Provider != "" {
		h = g.Provider + ": " + h
	}
	return h
}

func (g infraGroup) CommonLine() string {
	if g.Common == "" {
		return ""
	}
	return fmt.Sprintf(i18n.T("Puertos alternos en %d de %d activos: %s"), g.CommonN, len(g.Assets), g.Common)
}

func markdown(r recon.Result, o Options) string {
	v := buildView(r, o)
	var b strings.Builder
	fmt.Fprintf(&b, i18n.T("# Informe de reconocimiento · %s\n\n| Campo | Valor |\n|---|---|\n"), r.Domain)
	for _, row := range v.Cover {
		fmt.Fprintf(&b, "| %s | %s |\n", row[0], md(row[1]))
	}
	b.WriteString(i18n.T("\n## Resumen ejecutivo\n\n") + i18n.T(noteResolution) + i18n.T("\n\n| Cifra | Valor |\n|---|---|\n"))
	for _, f := range v.Figures {
		fmt.Fprintf(&b, "| %s | %s |\n", f[0], f[1])
	}
	if len(v.Top) > 0 {
		b.WriteString(i18n.T("\nHallazgos de mayor severidad:\n\n"))
		for _, g := range v.Top {
			fmt.Fprintf(&b, "- %s: %s (%s)\n", sevLabel(g.Severity), md(g.Title), plural(len(g.Affected), i18n.T("afectado"), i18n.T("afectados")))
		}
	}
	if v.RiskLine != "" {
		fmt.Fprintf(&b, "\n%s: %s.\n", i18n.T(noteRisk), md(v.RiskLine))
	}
	fmt.Fprintf(&b, i18n.T("\n## Superficie expuesta\n\nActivos con IP: %d. Grupos que comparten infraestructura: %d.\n"), len(v.Own)+groupedAssets(v.Shared), len(v.Shared))
	if len(v.Shared) > 0 {
		fmt.Fprintf(&b, i18n.T("\nLos nombres de los grupos son relativos a %s (@ es el propio dominio).\n"), md(r.Domain))
	}
	for _, g := range v.Shared {
		fmt.Fprintf(&b, "\n### %s (%s)\n\n", md(g.Header()), plural(len(g.Assets), i18n.T("activo"), i18n.T("activos")))
		if c := g.CommonLine(); c != "" {
			b.WriteString(md(c) + "\n\n")
		}
		b.WriteString(i18n.T("| Estado | HTTP | Título | Excepciones | Activos |\n|---|---|---|---|---|\n"))
		for _, a := range g.Sets {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", md(a.Status), a.Code, md(a.Title), md(a.Extra), md(strings.Join(a.Names, ", ")))
		}
	}
	if len(v.Own) > 0 {
		b.WriteString(i18n.T("\n### Activos con IP propia\n\n| Activo | IP | Estado | HTTP | Título | Puertos alternos |\n|---|---|---|---|---|---|\n"))
		for _, a := range v.Own {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", md(a.Name), md(a.IP), md(a.Status), a.Code, md(a.Title), md(a.Extra))
		}
	}
	fmt.Fprintf(&b, i18n.T("\n## Hallazgos (%d)\n\n"), len(v.Findings))
	if len(v.Findings) == 0 {
		b.WriteString(i18n.T("Sin hallazgos.\n"))
	} else {
		b.WriteString(i18n.T("| Severidad | Hallazgo | Afectados | Detalle |\n|---|---|---|---|\n"))
		for _, g := range v.Findings {
			fmt.Fprintf(&b, "| %s | %s | %s: %s | %s |\n", sevLabel(g.Severity), md(g.Title), plural(len(g.Affected), i18n.T("afectado"), i18n.T("afectados")), md(g.List(0)), md(g.Detail))
		}
	}
	b.WriteString(i18n.T("\n## Excepciones web y certificados\n\n"))
	if len(v.Exceptions) == 0 {
		b.WriteString(i18n.T("Sin certificados caducados, por caducar o no confiables, ni respuestas 5xx del origen.\n"))
	} else {
		b.WriteString(i18n.T("| Problema | Destino | Activos |\n|---|---|---|\n"))
		for _, e := range v.Exceptions {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", md(e.Problem), e.Target, md(strings.Join(e.Names, ", ")))
		}
	}
	b.WriteString(i18n.T("\n## Cambios desde el escaneo anterior\n\n") + md(strings.Join(v.Changes, "\n")) + "\n")
	b.WriteString(i18n.T("\n## Cobertura y limitaciones\n\n"))
	for _, c := range v.Coverage {
		note := ""
		if c.Note != "" {
			note = ": " + md(c.Note)
		}
		fmt.Fprintf(&b, "- %s: %s (%d)%s\n", md(c.Source), c.Status, c.Count, note)
	}
	b.WriteString("\n" + i18n.T(noteMethod) + " " + i18n.T(noteFindings) + "\n")
	for _, x := range v.Limits {
		fmt.Fprintf(&b, "\n- %s", md(x))
	}
	b.WriteString(i18n.T("\n\n## Parámetros del escaneo\n\n| Parámetro | Valor |\n|---|---|\n"))
	for _, row := range v.Params {
		fmt.Fprintf(&b, "| %s | %s |\n", md(row[0]), md(row[1]))
	}
	b.WriteString(i18n.T("\n## Apéndice técnico\n"))
	if len(v.Tech) > 0 {
		b.WriteString("\n### " + i18n.T(noteTechTitle) + "\n\n" + v.TechNote + "\n\n")
		for _, g := range v.Tech {
			fmt.Fprintf(&b, "- %s\n  - %s\n", md(g.Line()), md(g.CompactFor(r.Domain)))
		}
	}
	b.WriteString(i18n.T("\n### Direcciones IP\n\n| IP | DNS inverso | Proveedor | Tipo | Puertos abiertos |\n|---|---|---|---|---|\n"))
	for _, i := range v.IPs {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", md(i.IP), md(i.PTR), md(i.Provider), i.Kind, md(i.Ports))
	}
	if len(v.CNAMEs) > 0 {
		b.WriteString(i18n.T("\n### CNAME observados\n\n"))
		for _, c := range v.CNAMEs {
			fmt.Fprintf(&b, "- %s\n", md(c))
		}
	}
	b.WriteString(i18n.T("\n### Inventario\n\n| Activo | Estado | Proveedor | Fuentes |\n|---|---|---|---|\n"))
	for _, a := range v.Inventory {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", md(a.Name), md(a.Status), md(a.Provider), a.Sources)
	}
	b.WriteString("\n---\n" + i18n.T(credit) + "\n")
	return b.String()
}

func groupedAssets(gs []infraGroup) (n int) {
	for _, g := range gs {
		n += len(g.Assets)
	}
	return
}
