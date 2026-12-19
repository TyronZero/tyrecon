package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tyzero-security/tyrecon/internal/recon"
)

type pkgSpec struct {
	version, goos, goarch string
	binary                []byte
	declared              string // checksum written inside the package; "" = the real one
	extra                 map[string]string
	zip                   bool
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// buildPackage writes a package the way scripts/package.py lays it out and returns its path and SHA-256.
func buildPackage(t *testing.T, s pkgSpec) (string, string) {
	t.Helper()
	if s.version == "" {
		s.version = "0.2.0"
	}
	if s.goos == "" {
		s.goos, s.goarch = runtime.GOOS, runtime.GOARCH
	}
	if s.binary == nil {
		s.binary = []byte("#!/bin/sh\necho \"tyrecon " + s.version + " | Created by TyZero\"\n")
	}
	if s.declared == "" {
		s.declared = sum(s.binary)
	}
	stem := fmt.Sprintf("tyrecon_%s_%s_%s", s.version, s.goos, s.goarch)
	name := "tyrecon"
	if s.goos == "windows" {
		name = "tyrecon.exe"
	}
	files := map[string]string{
		stem + "/" + name:                      string(s.binary),
		stem + "/info/binary-checksums.sha256": s.declared + "  " + name + "\n",
		stem + "/info/build-info.json":         fmt.Sprintf(`{"version":%q,"goos":%q,"goarch":%q}`, s.version, s.goos, s.goarch),
		stem + "/README.md":                    "ignored",
	}
	for k, v := range s.extra {
		files[k] = v
	}
	dir := t.TempDir()
	var out string
	if s.zip {
		out = filepath.Join(dir, stem+".zip")
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for k, v := range files {
			w, _ := zw.Create(k)
			_, _ = w.Write([]byte(v))
		}
		zw.Close()
		_ = os.WriteFile(out, buf.Bytes(), 0o600)
	} else {
		out = filepath.Join(dir, stem+".tar.gz")
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for k, v := range files {
			_ = tw.WriteHeader(&tar.Header{Name: k, Mode: 0o755, Size: int64(len(v)), Typeflag: tar.TypeReg})
			_, _ = tw.Write([]byte(v))
		}
		tw.Close()
		gz.Close()
		_ = os.WriteFile(out, buf.Bytes(), 0o600)
	}
	b, _ := os.ReadFile(out)
	return out, sum(b)
}

func installed(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tyrecon")
	if err := os.WriteFile(p, []byte("old binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func opts(archive, hash, target string) updateOpts {
	return updateOpts{Archive: archive, SHA256: hash, Target: target, Current: "0.1.0", GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		Smoke: func(b string) (string, error) { // stand-in for running the binary, so tests run on any system
			data, _ := os.ReadFile(b)
			return strings.TrimPrefix(strings.TrimSpace(strings.SplitN(string(data), "echo ", 2)[1]), "\""), nil
		}}
}

func content(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestUpdateInstallsVerifiedPackageAndKeepsABackup(t *testing.T) {
	for _, z := range []bool{false, true} {
		archive, hash := buildPackage(t, pkgSpec{zip: z})
		target := installed(t)
		res, err := runUpdate(opts(archive, hash, target))
		if err != nil || !res.Replaced || res.From != "0.1.0" || res.To != "0.2.0" {
			t.Fatalf("zip=%v res=%+v err=%v", z, res, err)
		}
		if !strings.Contains(content(t, target), "0.2.0") || content(t, target+".old") != "old binary" {
			t.Fatal("the new binary must be installed and the old one kept as .old")
		}
		if fi, _ := os.Stat(target); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
			t.Fatalf("mode=%v", fi.Mode())
		}
	}
}

func TestUpdateRefusesWithoutAnIndependentHashOrWithAWrongOne(t *testing.T) {
	archive, hash := buildPackage(t, pkgSpec{})
	target := installed(t)
	o := opts(archive, "", target)
	o.Provenance = func(string) error { return fmt.Errorf("atestación inválida") }
	if _, err := runUpdate(o); err == nil || !strings.Contains(err.Error(), "atestación inválida") {
		t.Fatalf("it must reject a package without trusted provenance, got %v", err)
	}
	wrong := strings.Repeat("a", 64)
	if _, err := runUpdate(opts(archive, wrong, target)); err == nil || !strings.Contains(err.Error(), "no coincide") {
		t.Fatalf("a wrong hash must be refused, got %v", err)
	}
	if _, err := runUpdate(opts(archive, "not-hex", target)); err == nil {
		t.Fatal("a malformed hash must be refused")
	}
	if content(t, target) != "old binary" {
		t.Fatal("a refused update must not touch the installed binary")
	}
	// A checksum shipped next to a substituted archive cannot establish its origin.
	dir := filepath.Dir(archive)
	_ = os.WriteFile(filepath.Join(dir, "checksums.sha256"), []byte(hash+"  "+filepath.Base(archive)+"\n"), 0o600)
	if _, err := runUpdate(o); err == nil {
		t.Fatal("an adjacent checksum alone must not authorize an update")
	}
	if content(t, target) != "old binary" {
		t.Fatal("an untrusted package changed the installed binary")
	}
}

func TestUpdateAcceptsAttestedPackageWithoutManualHash(t *testing.T) {
	archive, _ := buildPackage(t, pkgSpec{})
	target := installed(t)
	o := opts(archive, "", target)
	o.Provenance = func(string) error { return nil }
	res, err := runUpdate(o)
	if err != nil || !res.Replaced || content(t, target+".old") != "old binary" {
		t.Fatalf("attested update: %+v %v", res, err)
	}
}

func TestUpdateRefusesWrongChecksumEvenWithAttestation(t *testing.T) {
	archive, _ := buildPackage(t, pkgSpec{})
	target := installed(t)
	sums := filepath.Join(t.TempDir(), "checksums.sha256")
	if err := os.WriteFile(sums, []byte(strings.Repeat("a", 64)+"  "+filepath.Base(archive)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o := opts(archive, "", target)
	o.Checksums = sums
	o.Provenance = func(string) error { return nil }
	if _, err := runUpdate(o); err == nil || !strings.Contains(err.Error(), "no coincide") {
		t.Fatalf("wrong checksum: %v", err)
	}
	if content(t, target) != "old binary" {
		t.Fatal("failed integrity check changed installed binary")
	}
}

func TestAttestationPinsRepositoryWorkflowAndTag(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell executable to inspect the gh command")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "arguments")
	script := filepath.Join(dir, "gh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$TYRECON_TEST_GH_ARGS\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("TYRECON_TEST_GH_ARGS", log)
	archive := filepath.Join(dir, "tyrecon_0.2.0_linux_amd64.tar.gz")
	if err := verifyAttestation(archive); err != nil {
		t.Fatal(err)
	}
	want := "attestation\nverify\n" + archive + "\n--repo\ntyzero-security/tyrecon\n--signer-workflow\ntyzero-security/tyrecon/.github/workflows/release.yml\n--source-ref\nrefs/tags/v0.2.0\n"
	if got := content(t, log); got != want {
		t.Fatalf("unexpected provenance policy:\n%s", got)
	}
}

func TestUpdateUsesTheSameArchiveAfterProvenanceVerification(t *testing.T) {
	archive, _ := buildPackage(t, pkgSpec{})
	other, _ := buildPackage(t, pkgSpec{binary: []byte("#!/bin/sh\necho \"tyrecon 0.2.0 | Changed\"\n")})
	target := installed(t)
	o := opts(archive, "", target)
	o.Provenance = func(verified string) error {
		if verified == archive {
			t.Error("verification must use a private package snapshot")
		}
		data, err := os.ReadFile(other)
		if err != nil {
			return err
		}
		return os.WriteFile(archive, data, 0o600)
	}
	if _, err := runUpdate(o); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(content(t, target), "Changed") {
		t.Fatal("installed bytes differ from the archive authenticated by provenance")
	}
}

func TestUpdateRefusesTamperedWrongPlatformAndOldPackages(t *testing.T) {
	// binary changed after the checksum was declared inside the package
	archive, hash := buildPackage(t, pkgSpec{declared: strings.Repeat("b", 64)})
	target := installed(t)
	if _, err := runUpdate(opts(archive, hash, target)); err == nil || !strings.Contains(err.Error(), "checksum que declara") {
		t.Fatalf("tampered binary: %v", err)
	}
	other := "plan9"
	if runtime.GOOS == "plan9" {
		other = "linux"
	}
	archive, hash = buildPackage(t, pkgSpec{goos: other, goarch: "amd64"})
	if _, err := runUpdate(opts(archive, hash, target)); err == nil || !strings.Contains(err.Error(), "es para") {
		t.Fatalf("wrong platform: %v", err)
	}
	archive, hash = buildPackage(t, pkgSpec{version: "0.0.9"})
	if _, err := runUpdate(opts(archive, hash, target)); err == nil || !strings.Contains(err.Error(), "no es más nuevo") {
		t.Fatalf("downgrade: %v", err)
	}
	o := opts(archive, hash, target)
	o.Force = true
	if res, err := runUpdate(o); err != nil || !res.Replaced {
		t.Fatalf("--force must allow it: %+v %v", res, err)
	}
}

func TestUpdateRejectsUnsafeEntriesAndBadPackages(t *testing.T) {
	archive, hash := buildPackage(t, pkgSpec{extra: map[string]string{"tyrecon_0.2.0_x_y/../../evil": "x"}})
	if _, err := runUpdate(opts(archive, hash, installed(t))); err == nil || !strings.Contains(err.Error(), "insegura") {
		t.Fatalf("traversal: %v", err)
	}
	dir := t.TempDir()
	junk := filepath.Join(dir, "x.tar.gz")
	_ = os.WriteFile(junk, []byte("not an archive"), 0o600)
	if _, err := runUpdate(opts(junk, sum([]byte("not an archive")), installed(t))); err == nil {
		t.Fatal("a corrupt package must be refused")
	}
	txt := filepath.Join(dir, "x.txt")
	_ = os.WriteFile(txt, []byte("a"), 0o600)
	if _, err := runUpdate(opts(txt, sum([]byte("a")), installed(t))); err == nil {
		t.Fatal("an unknown package type must be refused")
	}
}

func TestUpdateDryRunAndFailedSmokeChangeNothing(t *testing.T) {
	archive, hash := buildPackage(t, pkgSpec{})
	target := installed(t)
	o := opts(archive, hash, target)
	o.DryRun = true
	if res, err := runUpdate(o); err != nil || res.Replaced {
		t.Fatalf("dry run: %+v %v", res, err)
	}
	if content(t, target) != "old binary" {
		t.Fatal("dry run changed the binary")
	}
	if _, err := os.Stat(target + ".old"); err == nil {
		t.Fatal("dry run created a backup")
	}
	o.DryRun = false
	o.Smoke = func(string) (string, error) { return "tyrecon 9.9.9", nil } // new binary claims another version
	if _, err := runUpdate(o); err == nil {
		t.Fatal("a binary that does not report the declared version must be refused")
	}
	entries, _ := os.ReadDir(filepath.Dir(target))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tyrecon-update-") {
			t.Fatalf("temporary file left behind: %s", e.Name())
		}
	}
	if content(t, target) != "old binary" {
		t.Fatal("a failed smoke test changed the binary")
	}
}

func TestRollbackSwapsBackAndForth(t *testing.T) {
	archive, hash := buildPackage(t, pkgSpec{})
	target := installed(t)
	if err := runRollback(target); err == nil {
		t.Fatal("rollback without a backup must say so")
	}
	if _, err := runUpdate(opts(archive, hash, target)); err != nil {
		t.Fatal(err)
	}
	if err := runRollback(target); err != nil || content(t, target) != "old binary" || !strings.Contains(content(t, target+".old"), "0.2.0") {
		t.Fatalf("rollback failed: %v", err)
	}
	if err := runRollback(target); err != nil || !strings.Contains(content(t, target), "0.2.0") {
		t.Fatal("a second rollback must undo the first")
	}
}

func TestUpdateRunsTheNewBinaryForRealOnUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in binary is a shell script")
	}
	archive, hash := buildPackage(t, pkgSpec{})
	target := installed(t)
	o := opts(archive, hash, target)
	o.Smoke = nil // the real thing: execute the extracted binary with `version`
	if res, err := runUpdate(o); err != nil || !res.Replaced {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestPackagerVersionMatchesTheProgramVersion(t *testing.T) {
	b, err := os.ReadFile("../../scripts/package.py")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "VERSION = '"+recon.Version+"'") {
		t.Fatalf("scripts/package.py VERSION must equal recon.Version (%s): update would reject or mislabel packages", recon.Version)
	}
}

func TestInstalledTargetPointsAtTheRunningBinary(t *testing.T) {
	p, err := installedTarget()
	if err != nil || !filepath.IsAbs(p) {
		t.Fatalf("target=%q err=%v", p, err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("the target must exist: %v", err)
	}
}
