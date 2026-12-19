package storage

import (
	"github.com/tyzero-security/tyrecon/internal/recon"
	"os"
	"runtime"
	"testing"
	"time"
)

func TestSaveLoadAndCompare(t *testing.T) {
	path := t.TempDir() + "/history.db"
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	info, err := os.Stat(path)
	if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
		t.Fatalf("database permissions: %v %v", info, err)
	}
	now := time.Now().UTC()
	first := recon.Result{SchemaVersion: "1.0", ID: "one", Domain: "example.com", Profile: "inventory", StartedAt: now, Assets: []recon.Asset{{Name: "a.example.com"}}}
	second := recon.Result{SchemaVersion: "1.0", ID: "two", Domain: "example.com", Profile: "inventory", StartedAt: now.Add(time.Second), Assets: []recon.Asset{{Name: "b.example.com"}}}
	if err := db.Save(first); err != nil {
		t.Fatal(err)
	}
	if err := db.Save(second); err != nil {
		t.Fatal(err)
	}
	got, err := db.Load("one")
	if err != nil || len(got.Assets) != 1 {
		t.Fatalf("load=%+v %v", got, err)
	}
	ids, err := db.List("example.com")
	if err != nil || len(ids) != 2 || ids[0] != "two" {
		t.Fatalf("list=%v %v", ids, err)
	}
	diff := Compare(first, second)
	if len(diff.New) != 1 || diff.New[0] != "b.example.com" || len(diff.NotObserved) != 1 || diff.NotObserved[0] != "a.example.com" {
		t.Fatalf("diff=%+v", diff)
	}
}
