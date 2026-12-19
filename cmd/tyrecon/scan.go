package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/tyzero-security/tyrecon/internal/i18n"
	"github.com/tyzero-security/tyrecon/internal/recon"
	"github.com/tyzero-security/tyrecon/internal/report"
	"github.com/tyzero-security/tyrecon/internal/storage"
)

type scanOpts struct {
	Profile, Inventory, Analyst, Company string
	Ranges                               []string // extra declared blocks (CIDR), added to own_ranges
	OTX, CRTSH                           bool
	DNS                                  []string              // resolvers (--dns); empty: config dns, then the system's
	Resume                               string                // --reanudar: "" no, resumeLatest, or a checkpoint ID
	NoCheckpoint                         bool                  // --sin-checkpoint: write no checkpoints
	NoPorts                              bool                  // --sin-puertos: no TCP connections to the resolved addresses
	NetWait                              time.Duration         // --espera-red: 0 default, negative: do not wait
	Confirm                              func(msg string) bool // asked only when the checkpoint is old and there is a terminal; nil: go on
}

// resumeLatest is the --reanudar value without an ID: the newest checkpoint of that domain and profile.
const resumeLatest = "ultimo"

// checkpointDir lives next to the history database, in the app's own data directory.
func checkpointDir(c Config) string { return filepath.Join(filepath.Dir(c.Database), "checkpoints") }

// reportOptions picks the name shown as analyst: explicit input, then config.
// The tool's own authorship line is separate and always kept.
func reportOptions(c Config, analyst, company string) report.Options {
	if analyst == "" {
		analyst = c.Analyst
	}
	if analyst == "" {
		analyst = c.Owner
	}
	if analyst == "" {
		analyst = "No indicado" // canonical; translated when the report shows it
	}
	if company == "" {
		company = c.Company
	}
	return report.Options{Company: company, Owner: analyst, Classification: c.Classification}
}

// runScan validates scope, runs the scan, stores it and writes the reports.
func runScan(ctx context.Context, out io.Writer, c Config, domain string, o scanOpts, emit func(recon.Event)) (recon.Result, string, error) {
	var zero recon.Result
	if o.Profile != "passive" && o.Profile != "inventory" && o.Profile != "standard" && o.Profile != "offline" {
		return zero, "", errors.New("perfil desconocido")
	}
	if o.Profile == "offline" {
		return zero, "", errors.New(i18n.T("use report para regenerar sin comunicaciones"))
	}
	// authorized_domains is an optional allow-list: when set, other domains are refused.
	if !configuredScopeAllows(domain, c.AuthorizedDomains) {
		return zero, "", errors.New(i18n.T("dominio fuera del alcance configurado (authorized_domains)"))
	}
	if o.Profile == "inventory" && o.Inventory == "" {
		return zero, "", errors.New("inventory requiere --inventory")
	}
	cpDir := checkpointDir(c)
	var blocks []netip.Prefix
	var err error
	var resume *recon.Checkpoint
	var stale time.Duration
	if o.Resume != "" {
		id := o.Resume
		if id == resumeLatest {
			id = ""
		}
		path, e := recon.FindCheckpoint(cpDir, domain, o.Profile, id)
		if e != nil {
			return zero, "", e
		}
		cp, e := recon.LoadCheckpoint(path)
		if e == nil {
			e = cp.Validate(domain, o.Profile)
		}
		if e != nil {
			return zero, "", e
		}
		resume = &cp
		if age := time.Since(cp.SavedAt); age > recon.ResumeMaxAge {
			stale = age
			if o.Confirm != nil && !o.Confirm(recon.StaleNote(age)+i18n.T(" ¿Continuar?")) {
				return zero, "", errors.New(i18n.T("reanudación cancelada; ") + i18n.T("inicie un escaneo nuevo (sin --reanudar)"))
			}
		}
		if len(o.DNS) == 0 { // the same configuration as the interrupted scan unless the user says otherwise
			o.DNS = cp.Config.DNS
		}
		if !configuredScopeAllows(cp.Domain, c.AuthorizedDomains) {
			return zero, "", errors.New(i18n.T("dominio fuera del alcance configurado (authorized_domains)"))
		}
		// The --rango blocks of the interrupted scan are part of its state: flag > checkpoint > config.
		// A different --rango is refused (never mixed); config own_ranges are added below as always.
		have, e := normalizedRanges(o.Ranges)
		if e != nil {
			return zero, "", e
		}
		want, e := normalizedRanges(cp.Config.Ranges) // same rules as --rango: a doctored checkpoint cannot widen the scope
		if e != nil {
			return zero, "", fmt.Errorf(i18n.T("el punto de control no es válido (%v); inicie un escaneo nuevo (sin --reanudar)"), e)
		}
		if len(have) > 0 && !slices.Equal(have, want) {
			return zero, "", fmt.Errorf(i18n.T("configuración incompatible: el punto de control se hizo con los rangos [%s] y ahora se piden [%s]; reanude sin --rango o inicie un escaneo nuevo (sin --reanudar)"), strings.Join(want, ", "), strings.Join(have, ", "))
		}
		o.Ranges = want
	}
	cliRanges, err := normalizedRanges(o.Ranges) // what the checkpoint stores: the config's own_ranges are not copied into it
	if err != nil {
		return zero, "", err
	}
	blocks, err = recon.ParseRanges(uniqueRanges(append(append([]string{}, c.OwnRanges...), cliRanges...)))
	if err != nil {
		return zero, "", err
	}
	dnsIn := o.DNS
	if len(dnsIn) == 0 {
		dnsIn = c.DNS
	}
	dnsServers, err := recon.ParseDNSServers(dnsIn)
	if err != nil {
		return zero, "", err
	}
	if o.Profile == "standard" && !o.NoPorts && resume == nil && o.Confirm != nil && !listedInScope(domain, c.AuthorizedDomains) &&
		!o.Confirm(fmt.Sprintf(i18n.T("¿Tiene autorización para escanear %s? Se conectará a los servidores a los que apuntan sus nombres, incluidos puertos TCP comunes (con --sin-puertos no se abren conexiones a puertos)."), domain)) {
		return zero, "", errors.New(i18n.T("escaneo cancelado: sin autorización confirmada"))
	}
	providers := providersForScan(o.Profile, o.Inventory, o.OTX, o.CRTSH)
	db, dbErr := openDB(c) // also keeps the last good answer of each public source, for when one is down
	if dbErr == nil {
		defer db.Close()
		for i, p := range providers {
			providers[i] = db.CacheSource(p)
		}
	}
	fmt.Fprintf(out, i18n.T("Objetivo: %s | Tipo de escaneo: %s | Fuentes: %d\n"), domain, report.ScanKind(o.Profile, o.NoPorts), len(providers))
	if emit == nil {
		emit = func(e recon.Event) {
			if e.Kind == "start" || e.Kind == "done" || e.Kind == "limit" {
				fmt.Fprintf(out, "  [%s] %s %s\n", i18n.T(e.Stage), e.Kind, i18n.T(e.Msg))
			}
		}
	}
	plan := recon.Plan{Domain: domain, Profile: o.Profile, Providers: providers, Active: o.Profile == "standard", ExtraPorts: !o.NoPorts, PortScan: !o.NoPorts, OwnRanges: blocks, DNS: dnsServers,
		NetWatch: true, NetWait: o.NetWait, Resume: resume}
	if !o.NoCheckpoint {
		plan.Checkpoint = func(cp recon.Checkpoint) error {
			cp.Config = recon.CheckpointConfig{DNS: dnsServers, Ranges: cliRanges}
			return recon.SaveCheckpoint(cpDir, cp)
		}
	}
	if resume != nil {
		fmt.Fprintf(out, i18n.T("Reanudando el escaneo %s: fases ya completadas (%s) no se repiten. Rangos: %s | DNS: %s\n"), resume.Result.ID, strings.Join(resume.Completed, ", "), orNone(cliRanges), orNone(dnsServers))
	}
	r := recon.Scan(ctx, plan, emit)
	r.EffectiveConfig = map[string]any{"profile": o.Profile, "scope": domain}
	if len(blocks) > 0 {
		var b []string
		for _, p := range blocks {
			b = append(b, p.String())
		}
		r.EffectiveConfig["declared_ranges"] = strings.Join(b, ", ")
	}
	if len(dnsServers) > 0 {
		r.EffectiveConfig["dns"] = strings.Join(dnsServers, ", ")
	}
	if o.Profile == "standard" {
		r.EffectiveConfig["wordlist"] = len(recon.CommonDNSLabels)
	}
	if resume != nil {
		r.EffectiveConfig["resumed_from"] = resume.Result.ID
		if stale > 0 {
			r.Limitations = append(r.Limitations, recon.StaleNote(stale))
		}
	}
	if o.Profile == "inventory" {
		r.Limitations = append(r.Limitations, i18n.T("Inventario importado sin validación DNS actual"))
	}
	if dbErr != nil {
		return r, "", dbErr
	}
	if e := db.Save(r); e != nil {
		return r, "", e
	}
	ro := reportOptions(c, o.Analyst, o.Company)
	if prev, perr := db.Previous(r.Domain, r.ID); perr == nil {
		d := storage.Compare(prev, r)
		ro.HasPrevious, ro.NewNames, ro.GoneNames = true, d.New, d.NotObserved
	}
	path, e := report.Generate(c.ReportsDir, r, ro)
	if e != nil {
		return r, "", e
	}
	if !o.NoCheckpoint && (r.Status == "completo" || r.Status == "completo con avisos") {
		recon.RemoveCheckpoint(cpDir, r.ID) // finished cleanly: nothing left to resume
		if resume != nil {
			recon.RemoveCheckpoint(cpDir, resume.Result.ID)
		}
	}
	printSummary(out, r, path)
	return r, path, nil
}

// printSummary writes the closing console lines: result header, reports path and every limitation.
func printSummary(out io.Writer, r recon.Result, path string) {
	fmt.Fprintf(out, i18n.T("ID: %s | Estado: %s | Activos únicos: %d | Duración: %s\nInformes: %s\n"), r.ID, i18n.T(r.Status), len(r.Assets), r.FinishedAt.Sub(r.StartedAt).Round(time.Millisecond), path)
	for _, x := range r.Limitations {
		fmt.Fprintln(out, i18n.T("Limitación:"), i18n.T(x))
	}
}

// openDB creates the database directory on first use.
func openDB(c Config) (*storage.DB, error) {
	if err := os.MkdirAll(filepath.Dir(c.Database), 0700); err != nil {
		return nil, err
	}
	return storage.Open(c.Database)
}

// normalizedRanges validates --rango values with the scan's own rules and returns them masked, sorted, unique.
func normalizedRanges(in []string) ([]string, error) {
	ps, err := recon.ParseRanges(in)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, p := range ps {
		out = append(out, p.String())
	}
	sort.Strings(out)
	return slices.Compact(out), nil
}

// uniqueRanges drops repeated blocks (config and flag may name the same one) so they are swept once.
func uniqueRanges(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		k := strings.TrimSpace(s)
		if p, err := netip.ParsePrefix(k); err == nil {
			k = p.Masked().String()
		}
		if !seen[k] {
			seen[k] = true
			out = append(out, s)
		}
	}
	return out
}

func orNone(l []string) string {
	if len(l) == 0 {
		return "ninguno"
	}
	return strings.Join(l, ", ")
}
