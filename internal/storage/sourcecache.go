package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/tyzero-security/tyrecon/internal/recon"
)

// sourceCacheMaxAge bounds how old a cached answer may be to stand in for a source that failed now.
const sourceCacheMaxAge = 30 * 24 * time.Hour

// CacheSource wraps a public passive source: every good answer is stored per domain and, when the source
// fails later, its last good answer (at most 30 days old) is returned with the error, so the scan keeps the
// coverage and the report says the names are not from today. Other providers pass through unchanged.
func (d *DB) CacheSource(p recon.Provider) recon.Provider {
	switch p.(type) {
	case recon.URLScan, recon.CRTSH, recon.CertSpotter, recon.HackerTarget, recon.RapidDNS, recon.Wayback, recon.KeyedSource, recon.OTX:
		return cachedProvider{p, d}
	}
	return p
}

type cachedProvider struct {
	recon.Provider
	db *DB
}

type cachedFinding struct{ Name, Reference string }

func (c cachedProvider) Find(ctx context.Context, domain string) ([]recon.Finding, error) {
	f, err := c.Provider.Find(ctx, domain)
	if err == nil {
		c.save(domain, f)
		return f, nil
	}
	if len(f) > 0 || ctx.Err() != nil {
		return f, err // a partial answer is already something; an interrupted scan must not look cached
	}
	old, at, ok := c.load(domain)
	if !ok {
		return f, err
	}
	return old, fmt.Errorf("%w (se usaron %d nombres de la caché del %s, no son de hoy)", err, len(old), at.Format("2006-01-02"))
}

func (c cachedProvider) save(domain string, f []recon.Finding) {
	if len(f) == 0 {
		return // an empty answer must not erase a useful one
	}
	rows := make([]cachedFinding, len(f))
	for i, x := range f {
		rows[i] = cachedFinding{x.Name, x.Reference}
	}
	b, e := json.Marshal(rows)
	if e != nil {
		return
	}
	_, _ = c.db.Exec(`CREATE TABLE IF NOT EXISTS source_cache(domain TEXT NOT NULL, source TEXT NOT NULL, saved TEXT NOT NULL, findings BLOB NOT NULL, PRIMARY KEY(domain,source))`)
	_, _ = c.db.Exec(`INSERT OR REPLACE INTO source_cache(domain,source,saved,findings) VALUES(?,?,?,?)`, domain, c.Name(), time.Now().UTC().Format(time.RFC3339), b)
}

func (c cachedProvider) load(domain string) ([]recon.Finding, time.Time, bool) {
	var saved string
	var b []byte
	if c.db.QueryRow(`SELECT saved,findings FROM source_cache WHERE domain=? AND source=?`, domain, c.Name()).Scan(&saved, &b) != nil {
		return nil, time.Time{}, false
	}
	at, e := time.Parse(time.RFC3339, saved)
	if e != nil || time.Since(at) > sourceCacheMaxAge {
		return nil, time.Time{}, false
	}
	var rows []cachedFinding
	if json.Unmarshal(b, &rows) != nil {
		return nil, time.Time{}, false
	}
	out := make([]recon.Finding, len(rows))
	for i, x := range rows {
		out[i] = recon.Finding{Name: x.Name, Reference: "caché del " + at.Format("2006-01-02") + ": " + x.Reference}
	}
	return out, at, true
}
