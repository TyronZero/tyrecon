//go:build !windows

package recon

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestCheckpointDirMustBePrivateRealAndOwned(t *testing.T) {
	cp := sampleCheckpoint()
	open := filepath.Join(t.TempDir(), "cp")
	if err := os.Mkdir(open, 0700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(open, 0777)
	if err := SaveCheckpoint(open, cp); err == nil || !strings.Contains(err.Error(), "chmod 700") {
		t.Errorf("dir 0777 aceptado: %v", err)
	}
	if _, err := FindCheckpoint(open, "example.com", "standard", ""); err == nil || !strings.Contains(err.Error(), "chmod 700") {
		t.Errorf("dir 0777 aceptado al buscar: %v", err)
	}
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := SaveCheckpoint(link, cp); err == nil {
		t.Error("enlace simbólico a directorio aceptado")
	}
	if got := filepath.Join(t.TempDir(), "nuevo"); SaveCheckpoint(got, cp) != nil {
		t.Error("no creó el directorio")
	} else if fi, _ := os.Stat(got); fi.Mode().Perm() != 0700 {
		t.Errorf("permisos %v", fi.Mode().Perm())
	}
}

func TestLoadCheckpointRefusesLinksHugeFilesAndFIFOsWithoutHanging(t *testing.T) {
	dir := privDir(t)
	id := "0123456789abcdef"
	path := filepath.Join(dir, id+".json")
	load := func() error {
		done := make(chan error, 1)
		go func() { _, err := LoadCheckpoint(path); done <- err }()
		select {
		case err := <-done:
			return err
		case <-time.After(5 * time.Second):
			t.Fatal("LoadCheckpoint se colgó")
			return nil
		}
	}
	if err := os.Symlink("/dev/zero", path); err != nil {
		t.Fatal(err)
	}
	if err := load(); err == nil {
		t.Error("enlace a /dev/zero aceptado")
	}
	_ = os.Remove(path)
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := load(); err == nil {
		t.Error("FIFO aceptada")
	}
	_ = os.Remove(path)
	if err := os.WriteFile(path, make([]byte, 33<<20), 0600); err != nil {
		t.Fatal(err)
	}
	if err := load(); err == nil || !strings.Contains(err.Error(), "demasiado grande") {
		t.Errorf("archivo de 33 MiB: %v", err)
	}
	if _, err := FindCheckpoint(dir, "example.com", "standard", ""); err == nil {
		t.Error("Find debe ignorar el archivo enorme")
	}
}
