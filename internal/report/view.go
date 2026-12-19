package report

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tyzero-security/tyrecon/internal/i18n"
	"github.com/tyzero-security/tyrecon/internal/recon"
)

// The three renderers (HTML, PDF, Markdown) draw the same view, so a fact appears once and in the
// same place in every format. results.json and inventory.csv keep the full data.

// surfaceRow is one asset in the exposed-surface listing.
type surfaceRow struct{ Name, IP, Status, Code, Title, Extra string }

// infraGroup is a set of assets that resolve to the same IP addresses.
type infraGroup struct {
	Provider string
	IPs      []string
	Common   string // alternate ports shared by several members
	CommonN  int
	Assets   []surfaceRow
	Sets     []surfaceSet
}

// surfaceSet is a run of assets in one group that answer the same way.
type surfaceSet struct {
	Status, Code, Title, Extra string
	Names                      []string
}

// relName writes a name relative to the scanned domain ("api.example.com" -> "api", the apex -> "@").
func relName(name, domain string) string {
	if name == domain {
		return "@"
	}
	return strings.TrimSuffix(name, "."+domain)
}

// affected is one entry of a finding: an asset, an IP or the domain, with optional parts (ports).
type affected struct {
	Label   string
	Parts   []string
	Details []string // every distinct detail of this place, in order
}

func (a affected) String() string {
	if len(a.Parts) == 0 {
		return a.Label
	}
	return a.Label + " (" + strings.Join(a.Parts, ", ") + ")"
}

// findingGroup is one finding with every place it applies.
type findingGroup struct {
	Severity, Title, Detail string
	Affected                []affected
}

func (g findingGroup) List(limit int) string {
	var s []string
	for i, a := range g.Affected {
		if limit > 0 && i == limit {
			s = append(s, fmt.Sprintf(i18n.T("y %d más (lista completa en results.json)"), len(g.Affected)-limit))
			break
		}
		s = append(s, a.String())
	}
	return strings.Join(s, ", ")
}

// exception is a web check that needs attention: certificate problems and origin errors.
type exception struct {
	Problem, Target string
	Names           []string
}

type invRow struct{ Name, Status, Provider, Sources string }

type ipRow struct{ IP, PTR, Provider, Kind, Ports string }

type covRow struct {
	Source, Status, Note string
	Count, Pct           int
}

type view struct {
	R          recon.Result
	O          Options
	Cover      [][]string
	Stats      LiveStats
	Confirmed  int
	Figures    [][]string
	Top        []findingGroup
	RiskLine   string
	Shared     []infraGroup
	Own        []surfaceRow
	Findings   []findingGroup
	Exceptions []exception
	Changes    []string
	Coverage   []covRow
	Params     [][]string
	Tech       []techGroup
	TechNote   string
	TechAll    []string
	IPs        []ipRow
	CNAMEs     []string
	Inventory  []invRow
	Limits     []string
}

func buildView(r recon.Result, o Options) view {
	st, _ := liveStats(r)
	v := view{R: r, O: o, Cover: cover(r, o), Stats: st, Confirmed: confirmed(r), Changes: changeLines(o), Params: params(r)}
	v.Shared, v.Own = infraGroups(r)
	v.Findings = translateGroups(groupFindings(r))
	for _, g := range v.Findings {
		if g.Severity != "info" && len(v.Top) < 8 {
			v.Top = append(v.Top, g)
		}
	}
	var risk []string
	for _, a := range weakest(r, 5) {
		risk = append(risk, fmt.Sprintf("%s (%d)", a.Name, a.Risk))
	}
	v.RiskLine = strings.Join(risk, ", ")
	v.Exceptions = webExceptions(r)
	v.Figures = [][]string{
		{i18n.T("Activos identificados"), fmtInt(st.Total)}, {i18n.T("Confirmados por DNS"), fmtInt(v.Confirmed)},
		{i18n.T("Resuelven a una IP"), fmtInt(st.Resolved)}, {i18n.T("Responden por HTTP"), fmtInt(st.Responding)},
		{i18n.T("Respuestas 2xx / 3xx"), fmtInt(st.C2) + " / " + fmtInt(st.C3)}, {i18n.T("Respuestas 4xx / 5xx"), fmtInt(st.C4) + " / " + fmtInt(st.C5)},
		{i18n.T("Resuelven sin web"), fmtInt(st.NoWeb)}, {i18n.T("Solo por wildcard"), fmtInt(st.Wildcard)},
		{i18n.T("Sin resolución"), fmtInt(st.Unresolved)}, {i18n.T("Fuentes consultadas"), fmtInt(len(r.Coverage))},
	}
	maxCov := 1
	for _, c := range r.Coverage {
		maxCov = max(maxCov, c.Count)
	}
	for _, c := range r.Coverage {
		v.Coverage = append(v.Coverage, covRow{i18n.T(c.Source), i18n.T(c.Status), i18n.T(c.Error), c.Count, c.Count * 100 / maxCov})
	}
	for _, l := range r.Limitations {
		dup := false
		for _, c := range r.Coverage {
			dup = dup || c.Error != "" && l == "Fuente "+c.Source+": "+c.Error
		}
		if !dup { // a failed source already shows its error in the coverage table
			v.Limits = append(v.Limits, i18n.T(l))
		}
	}
	v.Tech = techSummary(r)
	v.TechNote = techNote(v.Tech)
	v.TechAll = techDetail(r)
	for _, i := range r.IPInfo {
		kind := i18n.T("propia")
		if i.Shared {
			kind = i18n.T("compartida")
		}
		v.IPs = append(v.IPs, ipRow{i.IP, i.PTR, i.Provider, kind, i.PortsLabel()})
	}
	byTarget := map[string][]string{}
	var targets []string
	for _, a := range r.Assets {
		for _, c := range a.CNAMEs {
			if _, ok := byTarget[c]; !ok {
				targets = append(targets, c)
			}
			byTarget[c] = append(byTarget[c], a.Name)
		}
		v.Inventory = append(v.Inventory, invRow{a.Name, statusText(a.Status), a.Provider, plural(len(a.Sources), i18n.T("fuente"), i18n.T("fuentes"))})
	}
	sort.Strings(targets)
	for _, t := range targets {
		v.CNAMEs = append(v.CNAMEs, t+": "+strings.Join(byTarget[t], ", "))
	}
	return v
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// fmtInt writes a count with a thin separator only from 10,000 up, the same in every format.
func fmtInt(n int) string {
	s := strconv.Itoa(n)
	if n < 10000 {
		return s
	}
	var out []byte
	for i, c := range []byte(s) {
		if i > 0 && (len(s)-i)%3 == 0 {
			out = append(out, '.')
		}
		out = append(out, c)
	}
	return string(out)
}

// canonicalIP writes an address in its shortest standard form; unparsable text is kept.
func canonicalIP(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String()
	}
	return s
}

func canonicalIPs(ips []string) []string {
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = canonicalIP(ip)
	}
	sort.Strings(out)
	return out
}

func altPorts(a recon.Asset) string {
	var extra []string
	for _, c := range a.Web {
		if c.Error == "" && c.StatusCode > 0 && !cdnCode(c.StatusCode) && c.Port != 0 && c.Port != 80 && c.Port != 443 {
			extra = append(extra, fmt.Sprintf("%d:%d", c.Port, c.StatusCode))
		}
	}
	return strings.Join(extra, " ")
}

// infraGroups puts assets with the same set of IPs in one block. Groups of one asset go to own, a
// single table that shows the IP per asset.
func infraGroups(r recon.Result) (shared []infraGroup, own []surfaceRow) {
	provider := map[string]string{}
	for _, i := range r.IPInfo {
		if i.Provider != "" {
			provider[canonicalIP(i.IP)] = i.Provider
		}
	}
	byKey := map[string]*infraGroup{}
	var order []string
	rows := map[string][]surfaceRow{}
	sigs := map[string]map[string]int{}
	for _, a := range r.Assets {
		if len(a.IPs) == 0 {
			continue
		}
		ips := canonicalIPs(a.IPs)
		key := strings.Join(ips, " ")
		g := byKey[key]
		if g == nil {
			g = &infraGroup{IPs: ips, Provider: a.Provider}
			for _, ip := range ips {
				if p := provider[ip]; p != "" {
					g.Provider = p
					break
				}
			}
			byKey[key], sigs[key] = g, map[string]int{}
			order = append(order, key)
		}
		code, title := "-", ""
		if w, ok := recon.PrimaryWeb(a.Web); ok {
			code, title = strconv.Itoa(w.StatusCode), w.Title
		}
		sig := altPorts(a)
		sigs[key][sig]++
		rows[key] = append(rows[key], surfaceRow{a.Name, strings.Join(ips, " "), statusText(a.Status), code, title, sig})
	}
	for _, key := range order {
		g := byKey[key]
		rs := rows[key]
		if len(rs) == 1 {
			own = append(own, rs[0])
			continue
		}
		for sig, n := range sigs[key] { // most frequent non-empty set, at least twice
			if sig != "" && n >= 2 && (n > g.CommonN || n == g.CommonN && sig < g.Common) {
				g.Common, g.CommonN = sig, n
			}
		}
		for i := range rs {
			if rs[i].Extra == g.Common {
				rs[i].Extra = ""
			}
			rs[i].IP = ""
		}
		sort.SliceStable(rs, func(i, j int) bool { return rs[i].Name < rs[j].Name })
		g.Assets = rs
		idx := map[surfaceRow]int{}
		for _, a := range rs {
			k := surfaceRow{Status: a.Status, Code: a.Code, Title: a.Title, Extra: a.Extra}
			i, ok := idx[k]
			if !ok {
				i = len(g.Sets)
				idx[k] = i
				g.Sets = append(g.Sets, surfaceSet{a.Status, a.Code, a.Title, a.Extra, nil})
			}
			g.Sets[i].Names = append(g.Sets[i].Names, relName(a.Name, r.Domain))
		}
		sort.SliceStable(g.Sets, func(i, j int) bool { return len(g.Sets[i].Names) > len(g.Sets[j].Names) })
		shared = append(shared, *g)
	}
	sort.SliceStable(shared, func(i, j int) bool { return len(shared[i].Assets) > len(shared[j].Assets) })
	sort.SliceStable(own, func(i, j int) bool { return own[i].Name < own[j].Name })
	return shared, own
}

var (
	reUnconfirmed = regexp.MustCompile(`^(.+) abierto sin confirmar \(([^()]+):(\d+)\)$`)
	reIPIssue     = regexp.MustCompile(`^IP (\S+) (.+)$`)
)

var sevRank = map[string]int{"alta": 0, "media": 1, "baja": 2, "info": 3}

// groupFindings merges findings with the same severity, title and detail into one entry that lists
// every place. Findings that differ only by an IP address in the title (open ports without banner,
// catch-all addresses) are merged by IP.
func groupFindings(r recon.Result) []findingGroup {
	var groups []findingGroup
	index := map[string]int{}
	add := func(sev, title, detail, label, part string) {
		key := sev + "\x00" + title
		i, ok := index[key]
		if !ok {
			i = len(groups)
			index[key] = i
			groups = append(groups, findingGroup{Severity: sev, Title: title})
		}
		g := &groups[i]
		for k := range g.Affected {
			if g.Affected[k].Label == label {
				if part != "" {
					g.Affected[k].Parts = append(g.Affected[k].Parts, part)
				}
				if detail != "" && !slices.Contains(g.Affected[k].Details, detail) { // never drop a different detail
					g.Affected[k].Details = append(g.Affected[k].Details, detail)
				}
				return
			}
		}
		a := affected{Label: label}
		if detail != "" {
			a.Details = []string{detail}
		}
		if part != "" {
			a.Parts = []string{part}
		}
		g.Affected = append(g.Affected, a)
	}
	for _, i := range r.Issues {
		if m := reUnconfirmed.FindStringSubmatch(i.Title); m != nil {
			// The service name goes into the part; the wording of the cause stays exact (catch-all confirmed or undecided).
			title, detail := i18n.T("Puertos abiertos sin confirmar"), strings.Replace(i.Detail, " como "+m[1], i18n.T(" con el protocolo esperado"), 1)
			if strings.HasPrefix(i.Detail, "se perdió la conexión") {
				title = i18n.T("Puertos abiertos sin confirmar, comprobación de catch-all interrumpida")
			}
			add(i.Severity, title, detail, m[2], m[1]+" "+m[3])
		} else if m := reIPIssue.FindStringSubmatch(i.Title); m != nil {
			add(i.Severity, i18n.T("IP que ")+m[2], i.Detail, m[1], "")
		} else {
			add(i.Severity, i.Title, i.Detail, r.Domain, "")
		}
	}
	for _, a := range r.Assets {
		for _, i := range a.Issues {
			add(i.Severity, i.Title, i.Detail, a.Name, "")
		}
	}
	// One detail for the whole group when every place has the same; otherwise it goes next to each place.
	for gi := range groups {
		g := &groups[gi]
		same := true
		for _, a := range g.Affected {
			same = same && slices.Equal(a.Details, g.Affected[0].Details)
		}
		if same && len(g.Affected[0].Details) <= 1 {
			if len(g.Affected[0].Details) == 1 {
				g.Detail = g.Affected[0].Details[0]
			}
			continue
		}
		for k := range g.Affected {
			g.Affected[k].Parts = append(slices.Clone(g.Affected[k].Details), g.Affected[k].Parts...)
		}
	}
	sort.SliceStable(groups, func(x, y int) bool {
		if sevRank[groups[x].Severity] != sevRank[groups[y].Severity] {
			return sevRank[groups[x].Severity] < sevRank[groups[y].Severity]
		}
		return len(groups[x].Affected) > len(groups[y].Affected)
	})
	return groups
}

// translateGroups puts the texts that come from the scan data (Spanish) in the active language. It runs after
// the grouping, which matches on the Spanish wording.
func translateGroups(gs []findingGroup) []findingGroup {
	for i := range gs {
		g := &gs[i]
		g.Title, g.Detail = i18n.T(g.Title), i18n.T(g.Detail)
		for k := range g.Affected {
			for j, p := range g.Affected[k].Parts {
				g.Affected[k].Parts[j] = i18n.T(p)
			}
			for j, d := range g.Affected[k].Details {
				g.Affected[k].Details[j] = i18n.T(d)
			}
		}
	}
	return gs
}

func sevLabel(s string) string {
	switch s {
	case "alta":
		return i18n.T("Alta")
	case "media":
		return i18n.T("Media")
	case "baja":
		return i18n.T("Baja")
	case "info":
		return i18n.T("Informativa")
	}
	return s
}

// webExceptions lists only the web checks that need attention: certificates that are untrusted,
// expired or about to expire, and 5xx answers from the origin (not Cloudflare's own 52x).
func webExceptions(r recon.Result) []exception {
	ref := r.FinishedAt
	if ref.IsZero() {
		ref = r.StartedAt
	}
	if ref.IsZero() {
		ref = time.Now()
	}
	var out []exception
	index := map[string]int{}
	add := func(problem, target, name string) {
		key := problem + "\x00" + target
		i, ok := index[key]
		if !ok {
			i = len(out)
			index[key] = i
			out = append(out, exception{Problem: problem, Target: target})
		}
		for _, n := range out[i].Names {
			if n == name {
				return
			}
		}
		out[i].Names = append(out[i].Names, name)
	}
	for _, a := range r.Assets {
		for _, w := range a.Web {
			target := fmt.Sprintf("%s:%d", w.Scheme, checkPort(w))
			switch {
			case w.Error != "" || a.Status == "wildcard": // a wildcard name only repeats the control answer
				continue
			case w.CertError != "":
				add(i18n.T("certificado no confiable: ")+w.CertError, target, a.Name)
			case !w.CertNotAfter.IsZero() && w.CertNotAfter.Year() > 1 && w.CertNotAfter.Before(ref):
				add(i18n.T("certificado caducado el ")+w.CertNotAfter.UTC().Format("2006-01-02"), target, a.Name)
			case !w.CertNotAfter.IsZero() && w.CertNotAfter.Year() > 1 && w.CertNotAfter.Before(ref.AddDate(0, 0, 30)):
				add(i18n.T("certificado caduca el ")+w.CertNotAfter.UTC().Format("2006-01-02"), target, a.Name)
			}
			if w.StatusCode >= 500 && !cdnCode(w.StatusCode) {
				add(fmt.Sprintf(i18n.T("respuesta HTTP %d del origen"), w.StatusCode), target, a.Name)
			}
		}
	}
	return out
}

func (g findingGroup) Count() string {
	return plural(len(g.Affected), i18n.T("afectado"), i18n.T("afectados"))
}

// statusText turns an asset status identifier into the label shown in reports (the identifier stays in results.json).
func statusText(s string) string {
	switch s {
	case "wildcard":
		return i18n.T("Wildcard")
	case "wildcard_distinto":
		return i18n.T("Wildcard con respuesta propia")
	case "sin_resolucion":
		return i18n.T("Sin resolución")
	case "no_comprobado":
		return i18n.T("No comprobado")
	case "confirmado":
		return i18n.T("Confirmado")
	case "candidato":
		return i18n.T("Candidato")
	}
	return s
}
