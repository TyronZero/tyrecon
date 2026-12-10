package recon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// saved writes cp through SaveCheckpoint (so the checksum is VALID) and loads it back.
func saved(t *testing.T, cp Checkpoint) Checkpoint {
	t.Helper()
	dir := privDir(t)
	if err := SaveCheckpoint(dir, cp); err != nil {
		t.Fatal(err)
	}
	got, err := LoadCheckpoint(filepath.Join(dir, cp.Result.ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestValidateRejectsDoctoredContentWithValidChecksum(t *testing.T) {
	cases := map[string]func(*Checkpoint){
		"dominio del Result":    func(c *Checkpoint) { c.Result.Domain = "other.org" },
		"perfil del Result":     func(c *Checkpoint) { c.Result.Profile = "passive" },
		"activo fuera":          func(c *Checkpoint) { c.Result.Assets = []Asset{{Name: "evil.other.test"}} },
		"activo sin normalizar": func(c *Checkpoint) { c.Result.Assets = []Asset{{Name: "A.example.com"}} },
		"IP inválida":           func(c *Checkpoint) { c.Result.Assets = []Asset{{Name: "a.example.com", IPs: []string{"not-an-ip"}}} },
		"IP de IPInfo inválida": func(c *Checkpoint) { c.Result.IPInfo = []IPInfo{{IP: "300.1.1.1"}} },
		"fase desconocida":      func(c *Checkpoint) { c.Completed = []string{"fuentes", "exploit"} },
		"fase duplicada":        func(c *Checkpoint) { c.Completed = []string{"dns", "dns"} },
		"estado inexistente":    func(c *Checkpoint) { c.Result.Status = "bogus" },
		"estado degradado":      func(c *Checkpoint) { c.Result.Status = "parcial" },
	}
	for name, mutate := range cases {
		cp := sampleCheckpoint()
		mutate(&cp)
		got := saved(t, cp) // loads fine: the checksum is valid
		if err := got.Validate("example.com", "standard"); err == nil || !strings.Contains(err.Error(), "escaneo nuevo") {
			t.Errorf("%s: aceptado (%v)", name, err)
		}
	}
	big := sampleCheckpoint()
	big.Result.Assets = make([]Asset, maxCheckpointAssets+1)
	for i := range big.Result.Assets {
		big.Result.Assets[i].Name = "a.example.com"
	}
	if err := big.Validate("example.com", "standard"); err == nil {
		t.Error("100001 activos aceptados")
	}
	if err := saved(t, sampleCheckpoint()).Validate("example.com", "standard"); err != nil {
		t.Errorf("el checkpoint sano se rechaza: %v", err)
	}
}

func TestCheckpointFileNameMustMatchItsScanID(t *testing.T) {
	dir := privDir(t)
	cp := sampleCheckpoint()
	if err := SaveCheckpoint(dir, cp); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "00000000000000ff.json") // A.json renamed to B.json: its content says A
	if err := os.Rename(filepath.Join(dir, cp.Result.ID+".json"), other); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCheckpoint(other); err == nil || !strings.Contains(err.Error(), "identificador") {
		t.Fatalf("%v", err)
	}
}

func TestSaveSweepsOnlyStaleTempsAndFindIgnoresFutureCheckpoints(t *testing.T) {
	dir := privDir(t)
	old, fresh := filepath.Join(dir, ".cp-old.tmp"), filepath.Join(dir, ".cp-new.tmp")
	for _, f := range []string{old, fresh} {
		_ = os.WriteFile(f, []byte("x"), 0600)
	}
	_ = os.Chtimes(old, time.Now().Add(-2*time.Hour), time.Now().Add(-2*time.Hour))
	cp := sampleCheckpoint()
	cp.SavedAt = time.Now().Add(time.Hour) // a clock set far ahead must not win "the most recent"
	if err := SaveCheckpoint(dir, cp); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); err == nil {
		t.Error("el temporal viejo sigue ahí")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Error("se borró un temporal reciente")
	}
	if _, err := FindCheckpoint(dir, "example.com", "standard", ""); err == nil {
		t.Error("se eligió un checkpoint con fecha futura")
	}
}

// privDir is a temp directory closed to others, as checkpoint directories must be (TempDir follows the umask).
func privDir(t *testing.T) string {
	d := t.TempDir()
	if err := os.Chmod(d, 0700); err != nil {
		t.Fatal(err)
	}
	return d
}
