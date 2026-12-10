package recon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"
)

const Version = "0.1.1"
const Creator = "TyZero"
const Brand = "TyZero Security"

func buildRevision() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "desconocido"
	}
	for _, setting := range info.Settings {
		if setting.Key == "vcs.revision" {
			return setting.Value
		}
	}
	return "desconocido"
}

type Evidence struct {
	Source     string    `json:"source"`
	Reference  string    `json:"reference"`
	ObservedAt time.Time `json:"observed_at"`
}
type Asset struct {
	Name     string     `json:"name"`
	Status   string     `json:"status"`
	Sources  []string   `json:"sources"`
	Evidence []Evidence `json:"evidence"`
	IPs      []string   `json:"ips,omitempty"`
	CNAMEs   []string   `json:"cnames,omitempty"`
	Web      []WebCheck `json:"web,omitempty"`
	Provider string     `json:"provider,omitempty"`
	Issues   []Issue    `json:"issues,omitempty"`
	// Risk adds up the weight of the issues (alta 10, media 4, baja 1). It ranks leads, it is not a CVSS score.
	Risk      int       `json:"risk,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}
type WebCheck struct {
	Scheme       string    `json:"scheme"`
	Port         int       `json:"port,omitempty"`
	StatusCode   int       `json:"status_code,omitempty"`
	TLSVersion   string    `json:"tls_version,omitempty"`
	CertNotAfter time.Time `json:"cert_not_after,omitempty"`
	CertIssuer   string    `json:"cert_issuer,omitempty"`
	CertSANs     []string  `json:"cert_sans,omitempty"`
	Server       string    `json:"server,omitempty"`
	Title        string    `json:"title,omitempty"`
	Location     string    `json:"location,omitempty"`
	Error        string    `json:"error,omitempty"`
	// TakeoverHint names a service whose "unclaimed resource" page the body matches.
	TakeoverHint string `json:"takeover_hint,omitempty"`
	// CertError is why the certificate is not trusted (expired, self-signed, wrong name...).
	CertError string `json:"cert_error,omitempty"`
	// Hosts are in-scope names found in the body, headers and same-host scripts.
	Hosts []string `json:"hosts,omitempty"`
	// MissingHeaders lists absent browser security headers (https only).
	MissingHeaders []string `json:"missing_headers,omitempty"`
	// Tech lists hints from Server, X-Powered-By and the generator meta tag.
	Tech []string `json:"tech,omitempty"`

	netErr error // the transport error, kept to tell a lost connection from a closed port
}
type Coverage struct {
	Source string `json:"source"`
	Status string `json:"status"`
	Count  int    `json:"count"`
	Error  string `json:"error,omitempty"`
}
type Result struct {
	SchemaVersion   string         `json:"schema_version"`
	ID              string         `json:"id"`
	EngineVersion   string         `json:"engine_version"`
	Creator         string         `json:"creator"`
	BuildCommit     string         `json:"build_commit"`
	Domain          string         `json:"domain"`
	Profile         string         `json:"profile"`
	NoPorts         bool           `json:"no_ports,omitempty"` // the scan opened no TCP connections to resolved addresses
	Status          string         `json:"status"`
	StartedAt       time.Time      `json:"started_at"`
	FinishedAt      time.Time      `json:"finished_at"`
	Assets          []Asset        `json:"assets"`
	Coverage        []Coverage     `json:"coverage"`
	Limitations     []string       `json:"limitations"`
	IPInfo          []IPInfo       `json:"ip_info,omitempty"`
	Issues          []Issue        `json:"issues,omitempty"`
	EffectiveConfig map[string]any `json:"effective_config,omitempty"`

	// DNS retry tally across validation batches, for the "DNS inestable" notice.
	dnsRetried, dnsQueries int
}
type Finding struct {
	Name      string
	Reference string
}
type Provider interface {
	Name() string
	Find(context.Context, string) ([]Finding, error)
}
type StaticProvider struct {
	ProviderName string
	Names        []string
	Err          error
}

func (p StaticProvider) Name() string { return p.ProviderName }
func (p StaticProvider) Find(_ context.Context, _ string) ([]Finding, error) {
	var f []Finding
	for i, n := range p.Names {
		f = append(f, Finding{n, fmt.Sprintf("item:%d", i+1)})
	}
	return f, p.Err
}

func normalize(s string) (string, error) {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if s == "" || strings.ContainsAny(s, "/:*?\\#@ ") {
		return "", errors.New("nombre DNS inválido")
	}
	ascii, err := idna.Lookup.ToASCII(s)
	if err != nil {
		return "", err
	}
	if len(ascii) > 253 {
		return "", errors.New("nombre DNS demasiado largo")
	}
	for _, label := range strings.Split(ascii, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("etiqueta DNS inválida")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", errors.New("carácter DNS inválido")
			}
		}
	}
	return ascii, nil
}
func NormalizeDomain(s string) (string, error) {
	n, e := normalize(s)
	if e != nil {
		return "", e
	}
	if !strings.Contains(n, ".") {
		return "", errors.New("se requiere un dominio completo")
	}
	return n, nil
}
func NormalizeAsset(s, root string) (string, error) {
	n, e := normalize(s)
	if e != nil {
		return "", e
	}
	if !strings.HasSuffix(n, "."+root) {
		return "", errors.New("fuera del alcance")
	}
	return n, nil
}

type Inventory struct {
	root   string
	assets map[string]*Asset
}

func NewInventory(root string) *Inventory { return &Inventory{root: root, assets: map[string]*Asset{}} }
func (i *Inventory) Add(name, source, ref string) bool {
	n, e := NormalizeAsset(name, i.root)
	if e != nil {
		return false
	}
	a := i.assets[n]
	now := time.Now().UTC()
	if a == nil {
		a = &Asset{Name: n, Status: "candidato", FirstSeen: now}
		i.assets[n] = a
	}
	a.LastSeen = now
	isNewSource := true
	for _, s := range a.Sources {
		if s == source {
			isNewSource = false
		}
	}
	if isNewSource {
		a.Sources = append(a.Sources, source)
	}
	for _, ev := range a.Evidence {
		if ev.Source == source && ev.Reference == ref {
			return isNewSource
		}
	}
	a.Evidence = append(a.Evidence, Evidence{Source: source, Reference: ref, ObservedAt: now})
	return isNewSource
}
func (i *Inventory) Assets() []Asset {
	out := make([]Asset, 0, len(i.assets))
	for _, a := range i.assets {
		sort.Strings(a.Sources)
		out = append(out, *a)
	}
	sort.Slice(out, func(x, y int) bool { return out[x].Name < out[y].Name })
	return out
}
func newID() string {
	idbytes := make([]byte, 8)
	_, _ = rand.Read(idbytes)
	return hex.EncodeToString(idbytes)
}
func Run(ctx context.Context, root, profile string, providers []Provider) Result {
	start := time.Now().UTC()
	r := Result{SchemaVersion: "1.0", ID: newID(), EngineVersion: Version, Creator: Creator, BuildCommit: buildRevision(), Domain: root, Profile: profile, Status: "completo", StartedAt: start}
	inv := NewInventory(root)
	type outcome struct {
		found []Finding
		err   error
	}
	outcomes := make([]outcome, len(providers))
	if ctx.Err() != nil {
		r.Status = "interrumpido"
		r.Limitations = append(r.Limitations, "Ejecución interrumpida")
		providers = nil
	}
	// Sources are independent network calls: run them together, then merge in order.
	var wg sync.WaitGroup
	for i, p := range providers {
		wg.Add(1)
		go func(i int, p Provider) {
			defer wg.Done()
			f, e := p.Find(ctx, root)
			outcomes[i] = outcome{f, e}
		}(i, p)
	}
	wg.Wait()
	noRecords := false
	for i, p := range providers {
		f, e := outcomes[i].found, outcomes[i].err
		c := Coverage{Source: p.Name(), Status: "completada"}
		for _, v := range f {
			if inv.Add(v.Name, p.Name(), v.Reference) {
				c.Count++
			}
		}
		if e != nil {
			c.Status = "fallida"
			if c.Count > 0 {
				c.Status = "parcial"
			}
			c.Error = e.Error()
			var dnsErr *dnsUnreliableErr
			if errors.Is(e, errNoDNSRecords) {
				noRecords = true
			} else if errors.As(e, &dnsErr) {
				markDNSUnreliable(&r, dnsErr.msg) // a dead resolver makes the whole scan unreliable
			} else {
				r.Limitations = append(r.Limitations, fmt.Sprintf("Fuente %s: %v", p.Name(), e))
				r.Status = worseStatus(r.Status, "completo con avisos") // a source failed; the others still ran
			}
		}
		r.Coverage = append(r.Coverage, c)
	}
	if len(r.Coverage) > 0 && r.Status == "completo con avisos" {
		ok := false
		for _, c := range r.Coverage {
			ok = ok || c.Status == "completada"
		}
		if !ok { // every source failed: nothing public was learned
			r.Status = "parcial"
		}
	}
	if ctx.Err() != nil && r.Status != "interrumpido" {
		r.Status = "interrumpido"
		r.Limitations = append(r.Limitations, "Ejecución interrumpida")
	}
	r.Assets = inv.Assets()
	dnsDown := slices.ContainsFunc(r.Limitations, func(l string) bool { return strings.HasPrefix(l, dnsDownPrefix) })
	switch {
	case noRecords && len(r.Assets) == 0 && !dnsDown:
		r.Limitations = append([]string{fmt.Sprintf("El dominio %s no tiene registros DNS ni activos conocidos: compruebe que está bien escrito.", root)}, r.Limitations...)
		r.Status = worseStatus(r.Status, "parcial")
	case noRecords && len(r.Assets) > 0 && !dnsDown: // informative only: the sources are not wrong, they are old
		r.Limitations = append([]string{fmt.Sprintf("El dominio %s ya no tiene registros DNS; los %d activos proceden de fuentes históricas y pueden no existir hoy.", root, len(r.Assets))}, r.Limitations...)
	}
	r.FinishedAt = time.Now().UTC()
	return r
}
