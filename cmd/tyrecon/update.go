package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/tyzero-security/tyrecon/internal/i18n"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Manual update. There is no update server. The package is authenticated by a release
// attestation or a SHA-256 received independently of the download. The command then
// checks that it is for this system and newer, runs the new binary once, keeps the old one as
// `tyrecon.old` and swaps atomically. Configuration and history live elsewhere and are not touched.
const (
	maxBinary = 256 << 20
	maxInfo   = 64 << 10
)

var (
	hexRE     = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	versionRE = regexp.MustCompile(`^(\d{1,4})\.(\d{1,4})\.(\d{1,4})$`)
	stemRE    = regexp.MustCompile(`^tyrecon_\d+\.\d+\.\d+_[a-z0-9]+_[a-z0-9]+$`)
)

type updateOpts struct {
	Archive, SHA256, Checksums string
	Target, Current            string
	GOOS, GOARCH               string
	DryRun, Force              bool
	// Smoke runs the new binary and returns its `version` output. It is injectable for tests.
	Smoke func(binary string) (string, error)
	// Provenance verifies the release attestation. It is injectable for controlled tests.
	Provenance func(archive string) error
}

type updateResult struct {
	From, To, Hash, Backup string
	Replaced               bool
}

func parseSemver(s string) ([3]int, bool) {
	m := versionRE.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return [3]int{}, false
	}
	var v [3]int
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	return v, true
}

// isNewer reports whether version a is higher than b.
func isNewer(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// snapshotArchive keeps verification and extraction on the same private bytes.
func snapshotArchive(archive string) (string, func(), error) {
	dir, err := os.MkdirTemp("", "tyrecon-package-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	src, err := os.Open(archive)
	if err != nil {
		cleanup()
		return "", nil, err
	}
	defer src.Close()
	copyPath := filepath.Join(dir, filepath.Base(archive))
	dst, err := os.OpenFile(copyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		cleanup()
		return "", nil, err
	}
	_, err = io.Copy(dst, src)
	if closeErr := dst.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		cleanup()
		return "", nil, err
	}
	return copyPath, cleanup, nil
}

// expectedHash returns an independently supplied hash or an optional integrity checksum.
// A checksums file alone never authenticates a package.
func expectedHash(o updateOpts) (string, error) {
	if o.SHA256 != "" {
		if !hexRE.MatchString(o.SHA256) {
			return "", errors.New(i18n.T("--sha256 debe tener 64 caracteres hexadecimales"))
		}
		return strings.ToLower(o.SHA256), nil
	}
	sums := o.Checksums
	if sums == "" {
		return "", nil
	}
	f, err := os.Open(o.Checksums)
	if err != nil {
		return "", err
	}
	defer f.Close()
	name := filepath.Base(o.Archive)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == name && hexRE.MatchString(fields[0]) {
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf(i18n.T("el archivo de checksums no tiene una línea para %s"), name)
}

// verifyAttestation pins both the repository and the release workflow identity.
// The version in the archive name pins the expected tag as well.
func verifyAttestation(archive string) error {
	name := filepath.Base(archive)
	stem := strings.TrimSuffix(strings.TrimSuffix(name, ".tar.gz"), ".zip")
	if !stemRE.MatchString(stem) {
		return errors.New(i18n.T("nombre de paquete no reconocido para verificar su origen"))
	}
	version := strings.Split(stem, "_")[1]
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "gh", "attestation", "verify", archive,
		"--repo", "tyzero-security/tyrecon",
		"--signer-workflow", "tyzero-security/tyrecon/.github/workflows/release.yml",
		"--source-ref", "refs/tags/v"+version)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("no se pudo verificar la atestación de origen: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

type packageFiles struct {
	binary, checksums, buildInfo []byte
	binaryName                   string
}

// entryRole classifies an archive entry by its clean path inside the single top folder.
// Anything else (other files, traversal, absolute paths) is ignored or refused.
func entryRole(name string) (role string, ok bool, err error) {
	clean := path.Clean(strings.ReplaceAll(name, "\\", "/"))
	if strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return "", false, fmt.Errorf(i18n.T("entrada insegura en el paquete: %q"), name)
	}
	parts := strings.Split(clean, "/")
	if !stemRE.MatchString(parts[0]) {
		return "", false, nil
	}
	switch {
	case len(parts) == 2 && (parts[1] == "tyrecon" || parts[1] == "tyrecon.exe"):
		return "binary", true, nil
	case len(parts) == 3 && parts[1] == "info" && parts[2] == "binary-checksums.sha256":
		return "checksums", true, nil
	case len(parts) == 3 && parts[1] == "info" && parts[2] == "build-info.json":
		return "build-info", true, nil
	}
	return "", false, nil
}

func readCapped(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New(i18n.T("una entrada del paquete es demasiado grande"))
	}
	return b, nil
}

func (p *packageFiles) take(role, name string, r io.Reader) error {
	limit := int64(maxInfo)
	if role == "binary" {
		limit = maxBinary
	}
	b, err := readCapped(r, limit)
	if err != nil {
		return err
	}
	switch role {
	case "binary":
		p.binary, p.binaryName = b, path.Base(name)
	case "checksums":
		p.checksums = b
	case "build-info":
		p.buildInfo = b
	}
	return nil
}

// readPackage pulls only the three files it needs out of a .tar.gz or .zip.
func readPackage(archive string) (*packageFiles, error) {
	var p packageFiles
	switch {
	case strings.HasSuffix(archive, ".zip"):
		z, err := zip.OpenReader(archive)
		if err != nil {
			return nil, err
		}
		defer z.Close()
		for _, f := range z.File {
			role, ok, err := entryRole(f.Name)
			if err != nil {
				return nil, err
			}
			if !ok || !f.Mode().IsRegular() {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			err = p.take(role, f.Name, rc)
			rc.Close()
			if err != nil {
				return nil, err
			}
		}
	case strings.HasSuffix(archive, ".tar.gz"), strings.HasSuffix(archive, ".tgz"):
		f, err := os.Open(archive)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil, err
		}
		tr := tar.NewReader(gz)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			role, ok, err := entryRole(h.Name)
			if err != nil {
				return nil, err
			}
			if !ok || h.Typeflag != tar.TypeReg {
				continue
			}
			if err := p.take(role, h.Name, tr); err != nil {
				return nil, err
			}
		}
	default:
		return nil, errors.New(i18n.T("el paquete debe ser un .tar.gz o un .zip"))
	}
	if p.binary == nil || p.checksums == nil || p.buildInfo == nil {
		return nil, errors.New(i18n.T("el paquete no tiene el formato esperado de tyrecon (falta el binario o su información)"))
	}
	return &p, nil
}

func defaultSmoke(binary string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binary, "version").Output()
	return string(out), err
}

// runUpdate verifies the package and swaps the binary. Nothing at Target changes unless every check passes.
func runUpdate(o updateOpts) (updateResult, error) {
	var res updateResult
	if o.Smoke == nil {
		o.Smoke = defaultSmoke
	}
	if o.Provenance == nil {
		o.Provenance = verifyAttestation
	}
	cur, ok := parseSemver(o.Current)
	if !ok {
		return res, errors.New(i18n.T("versión actual no reconocida"))
	}
	archive, cleanup, err := snapshotArchive(o.Archive)
	if err != nil {
		return res, err
	}
	defer cleanup()
	want, err := expectedHash(o)
	if err != nil {
		return res, err
	}
	got, err := fileSHA256(archive)
	if err != nil {
		return res, err
	}
	res.Hash = got
	if want != "" && got != want {
		return res, fmt.Errorf("el SHA-256 del paquete no coincide: esperado %s, calculado %s", want, got)
	}
	if o.SHA256 == "" {
		if err := o.Provenance(archive); err != nil {
			return res, err
		}
	}
	pkg, err := readPackage(archive)
	if err != nil {
		return res, err
	}
	sum := sha256.Sum256(pkg.binary)
	var line string
	for _, l := range strings.Split(string(pkg.checksums), "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[1] == pkg.binaryName {
			line = f[0]
		}
	}
	if !strings.EqualFold(line, hex.EncodeToString(sum[:])) {
		return res, errors.New(i18n.T("el binario del paquete no coincide con el checksum que declara"))
	}
	var bi struct{ Version, Goos, Goarch string }
	if err := json.Unmarshal(pkg.buildInfo, &bi); err != nil {
		return res, errors.New(i18n.T("la información de compilación del paquete no es válida"))
	}
	if bi.Goos != o.GOOS || bi.Goarch != o.GOARCH {
		return res, fmt.Errorf(i18n.T("el paquete es para %s/%s y este equipo es %s/%s"), bi.Goos, bi.Goarch, o.GOOS, o.GOARCH)
	}
	next, ok := parseSemver(bi.Version)
	if !ok {
		return res, errors.New(i18n.T("versión del paquete no reconocida"))
	}
	res.From, res.To = o.Current, bi.Version
	if !isNewer(next, cur) && !o.Force {
		return res, fmt.Errorf(i18n.T("el paquete (%s) no es más nuevo que la versión instalada (%s); use --force para reinstalar o volver atrás"), bi.Version, o.Current)
	}
	dir := filepath.Dir(o.Target)
	tmp, err := os.CreateTemp(dir, ".tyrecon-update-*")
	if err != nil {
		return res, fmt.Errorf("no se puede escribir en %s: %w", dir, err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(pkg.binary); err != nil {
		tmp.Close()
		return res, err
	}
	if err := tmp.Close(); err != nil {
		return res, err
	}
	if err := os.Chmod(tmp.Name(), 0o700); err != nil {
		return res, err
	}
	out, err := o.Smoke(tmp.Name())
	if err != nil || !strings.HasPrefix(strings.TrimSpace(out), "tyrecon "+bi.Version) {
		return res, errors.New(i18n.T("el binario nuevo no se ejecutó correctamente; no se cambió nada"))
	}
	if o.DryRun {
		return res, nil
	}
	res.Backup = o.Target + ".old"
	_ = os.Remove(res.Backup)
	if err := os.Rename(o.Target, res.Backup); err != nil {
		return res, fmt.Errorf("no se pudo guardar la copia de respaldo: %w", err)
	}
	if err := os.Rename(tmp.Name(), o.Target); err != nil {
		_ = os.Rename(res.Backup, o.Target) // put the original back
		return res, fmt.Errorf("no se pudo instalar el binario nuevo, se restauró el anterior: %w", err)
	}
	res.Replaced = true
	return res, nil
}

// runRollback swaps the installed binary with tyrecon.old. Running it twice goes back and forth.
func runRollback(target string) error {
	backup, swap := target+".old", target+".swap"
	if _, err := os.Stat(backup); err != nil {
		return errors.New(i18n.T("no hay copia de respaldo (tyrecon.old) para restaurar"))
	}
	_ = os.Remove(swap)
	if err := os.Rename(target, swap); err != nil {
		return fmt.Errorf("no se pudo apartar el binario actual: %w", err)
	}
	if err := os.Rename(backup, target); err != nil {
		_ = os.Rename(swap, target) // put the current one back
		return fmt.Errorf("no se pudo restaurar la copia anterior: %w", err)
	}
	if err := os.Rename(swap, backup); err != nil {
		return fmt.Errorf("se restauró la versión anterior, pero no se pudo guardar la actual como respaldo: %w", err)
	}
	return nil
}

// installedTarget is the path of the running binary, with links resolved when that is possible.
func installedTarget() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	// Resolving a link is best effort: on Windows it fails for mapped drives and network paths,
	// and the executable path itself is then the right target.
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		return real, nil
	}
	return exe, nil
}

func updateOptsDefaults(o updateOpts, target string) updateOpts {
	o.Target, o.GOOS, o.GOARCH = target, runtime.GOOS, runtime.GOARCH
	return o
}
