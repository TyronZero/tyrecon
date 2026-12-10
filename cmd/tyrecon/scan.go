package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TyronZero/tyrecon/internal/recon"
	"github.com/TyronZero/tyrecon/internal/report"
	"github.com/TyronZero/tyrecon/internal/storage"
)

type scanOpts struct {
	Profile, Inventory, Analyst, Company string
	Ranges                               []string // extra declared blocks (CIDR), added to own_ranges
	OTX, CRTSH                           bool
}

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
		analyst = "No indicado"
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
		return zero, "", errors.New("use report para regenerar sin comunicaciones")
	}
	// authorized_domains is an optional allow-list: when set, other domains are refused.
	if !configuredScopeAllows(domain, c.AuthorizedDomains) {
		return zero, "", errors.New("dominio fuera del alcance configurado (authorized_domains)")
	}
	if o.Profile == "inventory" && o.Inventory == "" {
		return zero, "", errors.New("inventory requiere --inventory")
	}
	blocks, err := recon.ParseRanges(append(append([]string{}, c.OwnRanges...), o.Ranges...))
	if err != nil {
		return zero, "", err
	}
	providers := providersForScan(o.Profile, o.Inventory, o.OTX, o.CRTSH)
	fmt.Fprintf(out, "Objetivo: %s | Tipo de escaneo: %s | Fuentes: %d\n", domain, report.ScanKind(o.Profile), len(providers))
	if emit == nil {
		emit = func(e recon.Event) {
			if e.Kind == "start" || e.Kind == "done" {
				fmt.Fprintf(out, "  [%s] %s %s\n", e.Stage, e.Kind, e.Msg)
			}
		}
	}
	r := recon.Scan(ctx, recon.Plan{Domain: domain, Profile: o.Profile, Providers: providers, Active: o.Profile == "standard", ExtraPorts: true, PortScan: true, OwnRanges: blocks}, emit)
	r.EffectiveConfig = map[string]any{"profile": o.Profile, "scope": domain}
	if len(blocks) > 0 {
		var b []string
		for _, p := range blocks {
			b = append(b, p.String())
		}
		r.EffectiveConfig["declared_ranges"] = strings.Join(b, ", ")
	}
	if o.Profile == "standard" {
		r.EffectiveConfig["wordlist"] = len(recon.CommonDNSLabels)
	}
	if o.Profile == "inventory" {
		r.Limitations = append(r.Limitations, "Inventario importado sin validación DNS actual")
	}
	db, e := openDB(c)
	if e != nil {
		return r, "", e
	}
	defer db.Close()
	if e = db.Save(r); e != nil {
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
	printSummary(out, r, path)
	return r, path, nil
}

// printSummary writes the closing console lines: result header, reports path and every limitation.
func printSummary(out io.Writer, r recon.Result, path string) {
	fmt.Fprintf(out, "ID: %s | Estado: %s | Activos únicos: %d | Duración: %s\nInformes: %s\n", r.ID, r.Status, len(r.Assets), r.FinishedAt.Sub(r.StartedAt).Round(time.Millisecond), path)
	for _, x := range r.Limitations {
		fmt.Fprintln(out, "Limitación:", x)
	}
}

// openDB creates the database directory on first use.
func openDB(c Config) (*storage.DB, error) {
	if err := os.MkdirAll(filepath.Dir(c.Database), 0700); err != nil {
		return nil, err
	}
	return storage.Open(c.Database)
}
