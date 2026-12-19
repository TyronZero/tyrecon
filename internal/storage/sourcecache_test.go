package storage

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tyzero-security/tyrecon/internal/recon"
)

type flaky struct {
	recon.CRTSH
	f   []recon.Finding
	err error
}

func (flaky) Name() string { return "crt.sh (histórico CT)" }
func (p flaky) Find(context.Context, string) ([]recon.Finding, error) {
	return p.f, p.err
}

func TestCacheSourceFallsBackToLastGoodAnswer(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	wrap := func(p flaky) recon.Provider {
		// flaky embeds CRTSH so the type switch treats it as cacheable only through cachedProvider directly
		return cachedProvider{p, db}
	}
	ctx := context.Background()
	if _, err := wrap(flaky{f: []recon.Finding{{Name: "a.example.com", Reference: "x"}}}).Find(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	got, err := wrap(flaky{err: errors.New("HTTP 502")}).Find(ctx, "example.com")
	if err == nil || !strings.Contains(err.Error(), "HTTP 502") || !strings.Contains(err.Error(), "caché") {
		t.Fatalf("error must keep the cause and say the cache was used: %v", err)
	}
	if len(got) != 1 || got[0].Name != "a.example.com" || !strings.HasPrefix(got[0].Reference, "caché del ") {
		t.Fatalf("stale finding not returned or not marked: %+v", got)
	}
	if got, _ := wrap(flaky{err: errors.New("HTTP 502")}).Find(ctx, "other.com"); len(got) != 0 {
		t.Fatalf("cache must be per domain: %+v", got)
	}
	// an empty good answer must not wipe the cache
	_, _ = wrap(flaky{}).Find(ctx, "example.com")
	if got, _ := wrap(flaky{err: errors.New("x")}).Find(ctx, "example.com"); len(got) != 1 {
		t.Fatalf("empty answer erased the cache: %+v", got)
	}
}
