package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/TyronZero/tyrecon/internal/recon"
	"github.com/TyronZero/tyrecon/internal/report"
	"github.com/TyronZero/tyrecon/internal/storage"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

type Config struct {
	ReportsDir        string   `yaml:"reports_dir"`
	Database          string   `yaml:"database"`
	AuthorizedDomains []string `yaml:"authorized_domains"`
	OwnRanges         []string `yaml:"own_ranges"` // IPv4 blocks of the target (CIDR) swept and scanned by IP
	Company           string   `yaml:"company"`
	Owner             string   `yaml:"owner"`
	Analyst           string   `yaml:"analyst"`
	Classification    string   `yaml:"classification"`
}

func configuredScopeAllows(domain string, domains []string) bool {
	if len(domains) == 0 {
		return true
	}
	for _, allowed := range domains {
		normalized, err := recon.NormalizeDomain(allowed)
		if err == nil && normalized == domain {
			return true
		}
	}
	return false
}

func providersForScan(profile, inventory string, includeOTX, includeCRTSH bool) []recon.Provider {
	var providers []recon.Provider
	if inventory != "" {
		providers = append(providers, recon.InventoryFile{Path: inventory})
	}
	if profile == "passive" || profile == "standard" {
		providers = append(providers, recon.URLScan{})
		if includeCRTSH {
			providers = append(providers, recon.CRTSH{})
		}
		providers = append(providers, recon.CertSpotter{}, recon.HackerTarget{}, recon.Wayback{})
		providers = append(providers, recon.KeyedSources()...)
		if includeOTX {
			providers = append(providers, recon.OTX{})
		}
	}
	if profile == "standard" {
		providers = append(providers, recon.DNSRecords{}, recon.AXFR{}, recon.DNSGuess{})
	}
	return providers
}

func main() {
	if e := command().Execute(); e != nil {
		fmt.Fprintln(os.Stderr, "Error:", e)
		os.Exit(1)
	}
}
func command() *cobra.Command {
	var cfgPath, tuiAnalyst string
	root := &cobra.Command{Use: "tyrecon", Short: "Descubrimiento e inventario de subdominios autorizados", SilenceUsage: true, SilenceErrors: true}
	root.Flags().StringVar(&tuiAnalyst, "analyst", "", "Nombre de quien ejecuta el escaneo en la interfaz")
	root.PersistentFlags().StringVar(&cfgPath, "config", "", "Archivo YAML de configuración")
	load := func() (Config, error) {
		c := Config{ReportsDir: "reports", Database: ".tyrecon/history.db", Classification: "Sin clasificar"}
		if cfgPath == "" {
			return c, nil
		}
		b, e := os.ReadFile(cfgPath)
		if e != nil {
			return c, e
		}
		decoder := yaml.NewDecoder(strings.NewReader(string(b)))
		decoder.KnownFields(true)
		e = decoder.Decode(&c)
		return c, e
	}
	root.RunE = func(cmd *cobra.Command, args []string) error {
		if !isTerminal(os.Stdin) {
			return cmd.Help()
		}
		c, e := load()
		if e != nil {
			return e
		}
		return runTUI(c, tuiAnalyst)
	}
	root.AddCommand(&cobra.Command{Use: "version", Run: func(cmd *cobra.Command, args []string) {
		fmt.Println("tyrecon", recon.Version, "| Created by", recon.Creator)
	}})
	var upSHA, upSums string
	var upDry, upForce, upRollback bool
	update := &cobra.Command{Use: "update [PAQUETE]", Args: cobra.MaximumNArgs(1), Short: "Actualiza desde un paquete cuya procedencia se verifica", Long: "Instala una versión nueva desde un paquete tyrecon_X.Y.Z_sistema_arquitectura (.tar.gz o .zip).\nPor defecto verifica con GitHub CLI (gh) la atestación del paquete, su repositorio, el flujo de publicación y la etiqueta de versión. Para uso sin conexión, --sha256 acepta una huella recibida por un canal independiente. --checksums solo comprueba integridad y no sustituye la atestación.\nGuarda la versión anterior como tyrecon.old; --rollback la restaura. La configuración y el historial no se tocan.", RunE: func(cmd *cobra.Command, args []string) error {
		target, err := installedTarget()
		if err != nil {
			return err
		}
		if upRollback {
			if err := runRollback(target); err != nil {
				return err
			}
			fmt.Println("Versión anterior restaurada en", target)
			return nil
		}
		if len(args) == 0 {
			return errors.New("indique el paquete a instalar, por ejemplo: tyrecon update tyrecon_0.2.0_linux_amd64.tar.gz")
		}
		res, err := runUpdate(updateOptsDefaults(updateOpts{Archive: args[0], SHA256: upSHA, Checksums: upSums, Current: recon.Version, DryRun: upDry, Force: upForce}, target))
		if err != nil {
			return err
		}
		fmt.Printf("SHA-256 del paquete: %s\n", res.Hash)
		if upSHA == "" {
			fmt.Println("Origen verificado mediante atestación del flujo de publicación de tyrecon.")
		}
		if upDry {
			fmt.Printf("Simulación: se actualizaría de %s a %s sin cambiar nada.\n", res.From, res.To)
			return nil
		}
		fmt.Printf("Actualizado de %s a %s. Copia anterior: %s (use `tyrecon update --rollback` para volver).\n", res.From, res.To, res.Backup)
		return nil
	}}
	update.Flags().StringVar(&upSHA, "sha256", "", "SHA-256 esperado del paquete (recibido por otro canal)")
	update.Flags().StringVar(&upSums, "checksums", "", "Comprobación adicional de integridad; no demuestra el origen")
	update.Flags().BoolVar(&upDry, "dry-run", false, "Verifica todo y muestra qué haría, sin cambiar nada")
	update.Flags().BoolVar(&upForce, "force", false, "Permite reinstalar la misma versión o una anterior")
	update.Flags().BoolVar(&upRollback, "rollback", false, "Restaura la copia anterior (tyrecon.old)")
	root.AddCommand(update)
	root.AddCommand(&cobra.Command{Use: "config [show]", RunE: func(cmd *cobra.Command, args []string) error {
		c, e := load()
		if e != nil {
			return e
		}
		b, _ := yaml.Marshal(c)
		fmt.Print(string(b))
		return nil
	}})
	ui := &cobra.Command{Use: "interactive", Aliases: []string{"ui"}, Short: "Interfaz de consola a pantalla completa", RunE: func(cmd *cobra.Command, args []string) error {
		c, e := load()
		if e != nil {
			return e
		}
		return runTUI(c, tuiAnalyst)
	}}
	ui.Flags().StringVar(&tuiAnalyst, "analyst", "", "Nombre de quien ejecuta el escaneo")
	root.AddCommand(ui)
	root.AddCommand(&cobra.Command{Use: "doctor", Run: func(cmd *cobra.Command, args []string) {
		fmt.Println("Go: incorporado en binario; SQLite: incorporado; PDF: incorporado; crt.sh: opcional, requiere red")
	}})
	var profile, inventory string
	var ranges []string
	var jsonl bool
	var authorized, noColor, includeOTX, includeCRTSH, noCRTSH bool
	var analyst, company string
	scan := &cobra.Command{Use: "scan DOMINIO", Args: cobra.ExactArgs(1), Short: "Ejecuta reconocimiento y genera informes", RunE: func(cmd *cobra.Command, args []string) error {
		domain, e := recon.NormalizeDomain(args[0])
		if e != nil {
			return e
		}
		c, e := load()
		if e != nil {
			return e
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		out := io.Writer(os.Stdout)
		if jsonl { // machine output on stdout, human progress on stderr
			out = os.Stderr
		}
		r, _, e := runScan(ctx, out, c, domain, scanOpts{Profile: profile, Inventory: inventory, OTX: includeOTX, CRTSH: includeCRTSH && !noCRTSH, Analyst: analyst, Company: company, Ranges: ranges}, nil)
		if jsonl {
			if we := writeJSONL(os.Stdout, r); we != nil && e == nil {
				e = we
			}
		}
		return e
	}}
	scan.Flags().StringVar(&analyst, "analyst", "", "Nombre de quien ejecuta el escaneo (aparece en el informe)")
	scan.Flags().BoolVar(&jsonl, "jsonl", false, "Imprime un objeto JSON por activo en stdout (el progreso va a stderr)")
	scan.Flags().StringVar(&company, "company", "", "Empresa que aparece en el informe")
	scan.Flags().StringSliceVar(&ranges, "rango", nil, "Bloque IPv4 (CIDR, máx. /20) que usted declara del objetivo: se barre, escanea y analiza por IP")
	scan.Flags().StringVar(&profile, "profile", "standard", "standard (completo), passive o inventory")
	scan.Flags().StringVar(&inventory, "inventory", "", "Archivo de inventario, un nombre por línea")
	scan.Flags().BoolVar(&authorized, "authorized", false, "Obsoleto: ya no es necesario")
	_ = scan.Flags().MarkDeprecated("authorized", "ya no es necesario")
	scan.Flags().BoolVar(&includeOTX, "otx", false, "Añade AlienVault OTX; puede rechazar consultas anónimas")
	scan.Flags().BoolVar(&includeCRTSH, "crtsh", true, "Consulta crt.sh (por defecto); puede tardar o no responder")
	scan.Flags().BoolVar(&noCRTSH, "no-crtsh", false, "Omite crt.sh aunque se haya solicitado")
	scan.Flags().BoolVar(&noColor, "no-color", false, "Desactiva colores")
	_ = noColor
	root.AddCommand(scan)
	root.AddCommand(&cobra.Command{Use: "history DOMINIO", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		c, e := load()
		if e != nil {
			return e
		}
		db, e := openDB(c)
		if e != nil {
			return e
		}
		defer db.Close()
		domain, e := recon.NormalizeDomain(args[0])
		if e != nil {
			return e
		}
		ids, e := db.List(domain)
		if e != nil {
			return e
		}
		for _, id := range ids {
			fmt.Println(id)
		}
		return nil
	}})
	var reportAnalyst string
	reportCmd := &cobra.Command{Use: "report ID", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		c, e := load()
		if e != nil {
			return e
		}
		db, e := openDB(c)
		if e != nil {
			return e
		}
		defer db.Close()
		r, e := db.Load(args[0])
		if e != nil {
			return e
		}
		path, e := report.Generate(c.ReportsDir, r, reportOptions(c, reportAnalyst, ""))
		if e == nil {
			fmt.Println(path)
		}
		return e
	}}
	reportCmd.Flags().StringVar(&reportAnalyst, "analyst", "", "Nombre de quien genera el informe")
	root.AddCommand(reportCmd)
	root.AddCommand(&cobra.Command{Use: "compare ID1 ID2", Args: cobra.ExactArgs(2), RunE: func(cmd *cobra.Command, args []string) error {
		c, e := load()
		if e != nil {
			return e
		}
		db, e := openDB(c)
		if e != nil {
			return e
		}
		defer db.Close()
		a, e := db.Load(args[0])
		if e != nil {
			return e
		}
		b, e := db.Load(args[1])
		if e != nil {
			return e
		}
		if a.Domain != b.Domain {
			return errors.New("dominios diferentes")
		}
		out := storage.Compare(a, b)
		v, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(v))
		return nil
	}})
	root.SetHelpCommand(&cobra.Command{Use: "help [comando]", Run: func(cmd *cobra.Command, args []string) {
		if len(args) == 0 {
			fmt.Print(root.UsageString())
			return
		}
		c, _, e := root.Find(args)
		if e != nil {
			fmt.Println(e)
			return
		}
		fmt.Print(c.UsageString())
	}})
	return root
}
