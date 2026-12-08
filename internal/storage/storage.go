package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/TyronZero/tyrecon/internal/recon"
	_ "modernc.org/sqlite"
)

type DB struct{ *sql.DB }

func Open(path string) (*DB, error) {
	db, e := sql.Open("sqlite", path)
	if e != nil {
		return nil, e
	}
	db.SetMaxOpenConns(1)
	if _, e = db.Exec(`CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY, domain TEXT NOT NULL, started TEXT NOT NULL, result BLOB NOT NULL); CREATE INDEX IF NOT EXISTS scans_domain ON scans(domain,started DESC)`); e != nil {
		db.Close()
		return nil, e
	}
	if e = os.Chmod(path, 0600); e != nil {
		db.Close()
		return nil, e
	}
	return &DB{db}, nil
}
func (d *DB) Save(r recon.Result) error {
	b, e := json.Marshal(r)
	if e != nil {
		return e
	}
	_, e = d.Exec(`INSERT INTO scans(id,domain,started,result) VALUES(?,?,?,?)`, r.ID, r.Domain, r.StartedAt.Format(time.RFC3339Nano), b)
	return e
}
func (d *DB) Load(id string) (recon.Result, error) {
	var b []byte
	var r recon.Result
	e := d.QueryRow(`SELECT result FROM scans WHERE id=?`, id).Scan(&b)
	if e != nil {
		return r, e
	}
	e = json.Unmarshal(b, &r)
	return r, e
}
func (d *DB) List(domain string) ([]string, error) {
	rows, e := d.Query(`SELECT id FROM scans WHERE domain=? ORDER BY started DESC`, domain)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			return nil, e
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

type Diff struct {
	New         []string `json:"new"`
	NotObserved []string `json:"not_observed_again"`
}

func Compare(a, b recon.Result) Diff {
	first := map[string]bool{}
	second := map[string]bool{}
	for _, x := range a.Assets {
		first[x.Name] = true
	}
	for _, x := range b.Assets {
		second[x.Name] = true
	}
	var d Diff
	for n := range second {
		if !first[n] {
			d.New = append(d.New, n)
		}
	}
	for n := range first {
		if !second[n] {
			d.NotObserved = append(d.NotObserved, n)
		}
	}
	sort.Strings(d.New)
	sort.Strings(d.NotObserved)
	return d
}
func (d *DB) Previous(domain, id string) (recon.Result, error) {
	ids, e := d.List(domain)
	if e != nil {
		return recon.Result{}, e
	}
	for i, x := range ids {
		if x == id && i+1 < len(ids) {
			return d.Load(ids[i+1])
		}
	}
	return recon.Result{}, fmt.Errorf("sin ejecución anterior comparable")
}
