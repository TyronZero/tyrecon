package report

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/tyzero-security/tyrecon/internal/i18n"
	"github.com/tyzero-security/tyrecon/internal/recon"
)

// Repetitive technical results (timeouts, refused connections, Cloudflare 52x) are not findings about
// an asset: the reports group them in a closing "Resumen técnico". results.json and the CSV keep every check.

// techKind returns the group of a web check that is technical noise, or "" when it is real content.
func techKind(w recon.WebCheck) string {
	if w.Error != "" {
		e := strings.ToLower(w.Error)
		switch {
		case strings.Contains(e, "timeout") || strings.Contains(e, "deadline"):
			return "timeouts"
		case strings.Contains(e, "refused"):
			return i18n.T("conexiones rechazadas")
		case strings.Contains(e, "no such host"):
			return i18n.T("fallos de resolución")
		}
		return i18n.T("otros errores de conexión")
	}
	if cdnCode(w.StatusCode) {
		return "HTTP " + strconv.Itoa(w.StatusCode) + i18n.T(" de CDN (Cloudflare)")
	}
	return ""
}

// cdnCode: Cloudflare's own 52x answers say its origin connection failed, not that the asset has a flaw.
func cdnCode(c int) bool { return c >= 520 && c <= 527 }

// quietWeb drops the technical-noise checks, for the per-asset parts of the body.
func quietWeb(checks []recon.WebCheck) []recon.WebCheck {
	var out []recon.WebCheck
	for _, c := range checks {
		if techKind(c) == "" {
			out = append(out, c)
		}
	}
	return out
}

func checkPort(w recon.WebCheck) int {
	switch {
	case w.Port != 0:
		return w.Port
	case w.Scheme == "http":
		return 80
	}
	return 443
}

type techGroup struct {
	Kind   string
	Count  int
	Ports  []int
	Assets []string
}

// Line is "174 timeouts en puertos 8000, 8888: 87 activos".
func (g techGroup) Line() string {
	ports := make([]string, len(g.Ports))
	for i, p := range g.Ports {
		ports[i] = strconv.Itoa(p)
	}
	return fmt.Sprintf(i18n.T("%d %s en %s %s: %d activos"), g.Count, g.Kind, map[bool]string{true: i18n.T("puerto"), false: i18n.T("puertos")}[len(ports) == 1], strings.Join(ports, ", "), len(g.Assets))
}

// maxTechAssets bounds the asset list of one group in the PDF and Markdown; the HTML detail and results.json have all.
const maxTechAssets = 40

// Compact lists the affected assets, cut at maxTechAssets.
func (g techGroup) Compact() string { return g.CompactFor("") }

// CompactFor writes the names relative to domain (empty domain: as they are), cut at maxTechAssets.
func (g techGroup) CompactFor(domain string) string {
	names := g.Assets
	if domain != "" {
		names = make([]string, len(g.Assets))
		for i, n := range g.Assets {
			names[i] = relName(n, domain)
		}
	}
	if len(names) <= maxTechAssets {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf(i18n.T("%s y %d más (lista completa en results.json)"), strings.Join(names[:maxTechAssets], ", "), len(names)-maxTechAssets)
}

func techSummary(r recon.Result) []techGroup {
	by := map[string]*techGroup{}
	ports := map[string]map[int]bool{}
	seen := map[string]map[string]bool{}
	for _, a := range r.Assets {
		for _, w := range a.Web {
			k := techKind(w)
			if k == "" {
				continue
			}
			g := by[k]
			if g == nil {
				g = &techGroup{Kind: k}
				by[k], ports[k], seen[k] = g, map[int]bool{}, map[string]bool{}
			}
			g.Count++
			ports[k][checkPort(w)] = true
			if !seen[k][a.Name] {
				seen[k][a.Name] = true
				g.Assets = append(g.Assets, a.Name)
			}
		}
	}
	var out []techGroup
	for k, g := range by {
		for p := range ports[k] {
			g.Ports = append(g.Ports, p)
		}
		sort.Ints(g.Ports)
		sort.Strings(g.Assets)
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool { // by volume; Cloudflare codes are listed apart, after the connection errors
		ci, cj := strings.HasPrefix(out[i].Kind, "HTTP"), strings.HasPrefix(out[j].Kind, "HTTP")
		if ci != cj {
			return !ci
		}
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Kind < out[j].Kind
	})
	return out
}

// techDetail is every noisy check, one per asset, for the folded HTML detail.
func techDetail(r recon.Result) []string {
	var out []string
	for _, a := range r.Assets {
		var noisy []recon.WebCheck
		for _, w := range a.Web {
			if techKind(w) != "" {
				noisy = append(noisy, w)
			}
		}
		if len(noisy) > 0 {
			out = append(out, a.Name+": "+webSummary(noisy))
		}
	}
	return out
}

func techNote(groups []techGroup) string {
	if len(groups) == 0 {
		return ""
	}
	return i18n.T("Resultados técnicos repetitivos, agrupados por tipo. Los nombres son relativos al dominio escaneado. results.json e inventory.csv conservan cada comprobación.")
}
