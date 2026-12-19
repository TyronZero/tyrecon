package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tyzero-security/tyrecon/internal/recon"
)

func resumeCfg(t *testing.T) Config {
	d := t.TempDir()
	return Config{Database: filepath.Join(d, "data", "h.db"), ReportsDir: filepath.Join(d, "r"), Classification: "x"}
}

func invFile(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "inv.txt")
	if err := os.WriteFile(p, []byte("a.example.com\nb.example.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func cpFor(id string, age time.Duration) recon.Checkpoint {
	return recon.Checkpoint{Domain: "example.com", Profile: "inventory", Completed: []string{"fuentes"},
		SavedAt: time.Now().Add(-age).UTC(),
		Result:  recon.Result{ID: id, SchemaVersion: "1.0", Domain: "example.com", Profile: "inventory", Status: "completo", Assets: []recon.Asset{{Name: "old.example.com", Status: "candidato"}}}}
}

func TestInterruptedScanStillStoresPartialResultAndReports(t *testing.T) {
	c := resumeCfg(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out bytes.Buffer
	r, path, err := runScan(ctx, &out, c, "example.com", scanOpts{Profile: "inventory", Inventory: invFile(t)}, nil)
	if err != nil || r.Status != "interrumpido" {
		t.Fatalf("status=%s err=%v", r.Status, err)
	}
	db, _ := openDB(c)
	defer db.Close()
	saved, err := db.Load(r.ID)
	if err != nil || saved.Status != "interrumpido" {
		t.Fatalf("no se guardó el parcial: %v %+v", err, saved.Status)
	}
	if _, err := os.Stat(filepath.Join(path, "results.json")); err != nil {
		t.Fatal("no se generaron los informes:", err)
	}
}

func TestResumeSkipsCompletedPhasesAndCleansUp(t *testing.T) {
	c := resumeCfg(t)
	dir := checkpointDir(c)
	if err := recon.SaveCheckpoint(dir, cpFor("00000000000000a1", 0)); err != nil {
		t.Fatal(err)
	}
	// the inventory file does not exist: the sources phase must not run again
	r, _, err := runScan(context.Background(), &bytes.Buffer{}, c, "example.com", scanOpts{Profile: "inventory", Inventory: "no-existe.txt", Resume: resumeLatest}, nil)
	if err != nil || r.Status != "completo" || len(r.Assets) != 1 || r.Assets[0].Name != "old.example.com" || r.ID == "00000000000000a1" {
		t.Fatalf("%+v err=%v", r, err)
	}
	if r.EffectiveConfig["resumed_from"] != "00000000000000a1" {
		t.Fatalf("%v", r.EffectiveConfig)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.json")); len(left) != 0 {
		t.Fatalf("el checkpoint debía borrarse al completar: %v", left)
	}
}

func TestResumeErrorsAreClearAndNeverPanic(t *testing.T) {
	c := resumeCfg(t)
	dir := checkpointDir(c)
	run := func(domain, profile, id string) error {
		_, _, err := runScan(context.Background(), &bytes.Buffer{}, c, domain, scanOpts{Profile: profile, Inventory: invFile(t), Resume: id}, nil)
		return err
	}
	if err := run("example.com", "inventory", resumeLatest); err == nil || !strings.Contains(err.Error(), "escaneo nuevo") {
		t.Fatalf("sin checkpoint: %v", err)
	}
	_ = recon.SaveCheckpoint(dir, cpFor("00000000000000b2", 0))
	if err := run("other.example", "inventory", "00000000000000b2"); err == nil || !strings.Contains(err.Error(), "example.com") {
		t.Fatalf("otro dominio: %v", err)
	}
	if err := run("example.com", "passive", "00000000000000b2"); err == nil || !strings.Contains(err.Error(), "perfil") {
		t.Fatalf("otro perfil: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "00000000000000b3.json"), []byte("{no es json"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run("example.com", "inventory", "00000000000000b3"); err == nil || !strings.Contains(err.Error(), "dañado") || !strings.Contains(err.Error(), "escaneo nuevo") {
		t.Fatalf("corrupto: %v", err)
	}
	if err := run("example.com", "inventory", "../../x"); err == nil {
		t.Fatal("ID con ruta aceptado")
	}
}

func TestResumeOfOldCheckpointWarnsAndAsksOnlyWhenAsked(t *testing.T) {
	c := resumeCfg(t)
	dir := checkpointDir(c)
	_ = recon.SaveCheckpoint(dir, cpFor("00000000000000c4", 30*time.Hour))
	asked := ""
	_, _, err := runScan(context.Background(), &bytes.Buffer{}, c, "example.com", scanOpts{Profile: "inventory", Inventory: "x", Resume: resumeLatest,
		Confirm: func(m string) bool { asked = m; return false }}, nil)
	if err == nil || asked == "" || !strings.Contains(asked, "desactualizados") {
		t.Fatalf("err=%v asked=%q", err, asked)
	}
	// non-interactive (Confirm nil): never blocks, the result carries the informative limitation
	r, _, err := runScan(context.Background(), &bytes.Buffer{}, c, "example.com", scanOpts{Profile: "inventory", Inventory: "x", Resume: resumeLatest}, nil)
	if err != nil || r.Status != "completo" || !strings.Contains(strings.Join(r.Limitations, "\n"), "pueden estar desactualizados") {
		t.Fatalf("err=%v %+v", err, r.Limitations)
	}
}

func TestScanFlagsForResumeCheckpointsAndNetworkWait(t *testing.T) {
	scan, _, _ := command().Find([]string{"scan"})
	if d, _ := scan.Flags().GetDuration("espera-red"); d != recon.DefaultNetWait {
		t.Fatalf("espera-red=%v", d)
	}
	for _, f := range []string{"reanudar", "sin-checkpoint"} {
		if scan.Flags().Lookup(f) == nil {
			t.Fatalf("falta --%s", f)
		}
	}
	if scan.Flags().Lookup("sin-checkpoint").DefValue != "false" {
		t.Fatal("los checkpoints deben estar activos por defecto")
	}
}

func TestNetworkLossNoticeIsFirstInConsoleAndTUI(t *testing.T) {
	msg := "La conexión se perdió durante la fase de puertos: 12 puertos de 66 no se pudieron comprobar; no se interpretan como cerrados."
	var out bytes.Buffer
	printSummary(&out, recon.Result{Status: "parcial", Limitations: []string{msg, "otra"}}, "reports/x")
	if lines := strings.Split(out.String(), "\n"); lines[2] != "Limitación: "+msg {
		t.Fatalf("%s", out.String())
	}
	m := resultModel()
	m.result.Limitations = []string{msg, "otra"}
	if v := plain(m.View()); !strings.Contains(squash(v), "no se interpretan como cerrados") {
		t.Fatalf("la vista trunca el aviso:\n%s", v)
	}
}

func TestResumeReusesDeclaredRangesOfTheCheckpointAndRefusesOtherOnes(t *testing.T) {
	c := resumeCfg(t)
	dir := checkpointDir(c)
	cp := cpFor("00000000000000d5", 0)
	cp.Config = recon.CheckpointConfig{Ranges: []string{"203.0.113.0/30"}}
	if err := recon.SaveCheckpoint(dir, cp); err != nil {
		t.Fatal(err)
	}
	run := func(ranges ...string) (recon.Result, error) {
		r, _, err := runScan(context.Background(), &bytes.Buffer{}, c, "example.com", scanOpts{Profile: "inventory", Inventory: "x", Resume: resumeLatest, Ranges: ranges}, nil)
		return r, err
	}
	if _, err := run("203.0.113.8/30"); err == nil || !strings.Contains(err.Error(), "incompatible") || !strings.Contains(err.Error(), "203.0.113.0/30") {
		t.Fatalf("rango distinto: %v", err)
	}
	r, err := run("203.0.113.0/30") // the same block is fine
	if err != nil || r.EffectiveConfig["declared_ranges"] != "203.0.113.0/30" {
		t.Fatalf("err=%v %v", err, r.EffectiveConfig)
	}
	_ = recon.SaveCheckpoint(dir, cp)
	r, err = run() // no --rango: the interrupted scan's ranges come back
	if err != nil || r.EffectiveConfig["declared_ranges"] != "203.0.113.0/30" {
		t.Fatalf("sin --rango se pierden los rangos: err=%v %v", err, r.EffectiveConfig)
	}
}

func TestResumeRangesFromACheckpointFollowScanRulesAndAreNotDuplicatedByConfig(t *testing.T) {
	c := resumeCfg(t)
	c.OwnRanges = []string{"203.0.113.0/30"} // the config already declares the block the checkpoint also names
	dir := checkpointDir(c)
	cp := cpFor("00000000000000e6", 0)
	cp.Config = recon.CheckpointConfig{Ranges: []string{"10.0.0.0/8"}} // doctored: not a public /20-or-smaller block
	_ = recon.SaveCheckpoint(dir, cp)
	if _, _, err := runScan(context.Background(), &bytes.Buffer{}, c, "example.com", scanOpts{Profile: "inventory", Inventory: "x", Resume: resumeLatest}, nil); err == nil {
		t.Fatal("rango no público restaurado sin validar")
	}
	cp.Config = recon.CheckpointConfig{Ranges: []string{"203.0.113.0/30"}}
	_ = recon.SaveCheckpoint(dir, cp)
	var out bytes.Buffer
	r, _, err := runScan(context.Background(), &out, c, "example.com", scanOpts{Profile: "inventory", Inventory: "x", Resume: resumeLatest}, nil)
	if err != nil || r.EffectiveConfig["declared_ranges"] != "203.0.113.0/30" { // once, not twice
		t.Fatalf("err=%v %v", err, r.EffectiveConfig)
	}
	if !strings.Contains(out.String(), "Rangos: 203.0.113.0/30") {
		t.Fatalf("no muestra lo restaurado:\n%s", out.String())
	}
}
