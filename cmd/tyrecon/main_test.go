package main

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/tyzero-security/tyrecon/internal/recon"
)

func TestScanNeedsNoAuthorizationFlag(t *testing.T) {
	scan, _, err := command().Find([]string{"scan"})
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := scan.Flags().GetString("profile"); v != "standard" {
		t.Fatalf("default profile=%q", v)
	}
}

func TestRunScanRefusesDomainOutsideConfiguredAllowList(t *testing.T) {
	c := Config{AuthorizedDomains: []string{"example.com"}, Database: t.TempDir() + "/h.db", ReportsDir: t.TempDir()}
	_, _, err := runScan(context.Background(), io.Discard, c, "other.example", scanOpts{Profile: "standard"}, nil)
	if err == nil || !strings.Contains(err.Error(), "alcance") {
		t.Fatalf("err=%v", err)
	}
}

func TestConfiguredScopeRestrictsActiveTarget(t *testing.T) {
	if configuredScopeAllows("other.example", []string{"example.com"}) {
		t.Fatal("accepted outside configured scope")
	}
	if !configuredScopeAllows("example.com", []string{"example.com"}) {
		t.Fatal("rejected exact configured scope")
	}
	if !configuredScopeAllows("example.com", nil) {
		t.Fatal("empty configured scope should defer to explicit flag")
	}
}

func providerNames(p []recon.Provider) []string {
	var n []string
	for _, x := range p {
		n = append(n, x.Name())
	}
	return n
}

func TestProvidersPerProfile(t *testing.T) {
	has := func(p []recon.Provider, name string) bool {
		for _, n := range providerNames(p) {
			if n == name {
				return true
			}
		}
		return false
	}
	passive := providersForScan("passive", "", false, true)
	for _, want := range []string{"urlscan.io (escaneos históricos)", "crt.sh (histórico CT)", "CertSpotter (histórico CT)", "HackerTarget (DNS pasivo)"} {
		if !has(passive, want) {
			t.Fatalf("passive lacks %q: %v", want, providerNames(passive))
		}
	}
	if has(passive, "DNS común (autorizado)") || has(passive, "Registros DNS (MX, NS, SPF)") {
		t.Fatalf("passive profile runs active DNS sources: %v", providerNames(passive))
	}
	if has(providersForScan("passive", "", false, false), "crt.sh (histórico CT)") {
		t.Fatal("--no-crtsh ignored")
	}
	if has(passive, "AlienVault OTX (DNS histórico)") || !has(providersForScan("passive", "", true, true), "AlienVault OTX (DNS histórico)") {
		t.Fatal("OTX must be opt-in")
	}
	standard := providersForScan("standard", "", false, true)
	if !has(standard, "DNS común (autorizado)") || !has(standard, "Registros DNS (MX, NS, SPF)") {
		t.Fatalf("standard=%v", providerNames(standard))
	}
	if p := providersForScan("inventory", "inventory.txt", false, true); len(p) != 1 {
		t.Fatalf("inventory providers=%v", providerNames(p))
	}
}

func TestCRTSHIsOnByDefaultAndCanBeDisabled(t *testing.T) {
	scan, _, err := command().Find([]string{"scan"})
	if err != nil {
		t.Fatal(err)
	}
	if v, err := scan.Flags().GetBool("crtsh"); err != nil || !v {
		t.Fatalf("crtsh default=%v err=%v", v, err)
	}
	if scan.Flags().Lookup("no-crtsh") == nil {
		t.Fatal("--no-crtsh missing")
	}
}
func TestReportOptionsUseEnteredAnalystOverConfig(t *testing.T) {
	c := Config{Owner: "Owner", Analyst: "Config Analyst", Company: "Acme"}
	if o := reportOptions(c, "Amigo", ""); o.Owner != "Amigo" || o.Company != "Acme" {
		t.Fatalf("options=%+v", o)
	}
	if o := reportOptions(c, "", ""); o.Owner != "Config Analyst" {
		t.Fatalf("options=%+v", o)
	}
	if o := reportOptions(Config{}, "", ""); o.Owner != "No indicado" {
		t.Fatalf("options=%+v", o)
	}
}
