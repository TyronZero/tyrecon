package recon

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// CheckpointSchema is bumped when the checkpoint layout changes incompatibly.
const CheckpointSchema = 1

// ResumeMaxAge is the age past which reused data is flagged as possibly stale.
const ResumeMaxAge = 24 * time.Hour

// CheckpointConfig is the effective configuration a checkpoint was taken with.
type CheckpointConfig struct {
	DNS    []string `json:"dns,omitempty"`
	Ranges []string `json:"ranges,omitempty"`
}

// Checkpoint is the state of a scan after its last fully clean phase.
type Checkpoint struct {
	Domain    string           `json:"domain"`
	Profile   string           `json:"profile"`
	Version   string           `json:"engine_version"`
	SavedAt   time.Time        `json:"saved_at"`
	Completed []string         `json:"completed"`
	Result    Result           `json:"result"`
	Config    CheckpointConfig `json:"config"`
	// DNS retry tally (unexported in Result), needed for the "DNS inestable" notice.
	DNSRetried int `json:"dns_retried,omitempty"`
	DNSQueries int `json:"dns_queries,omitempty"`
}

type checkpointFile struct {
	Schema   int             `json:"schema"`
	Checksum string          `json:"sha256"`
	Payload  json.RawMessage `json:"payload"`
}

var checkpointIDRE = regexp.MustCompile(`^[0-9a-f]{16}$`)

const newScanHint = "inicie un escaneo nuevo (sin --reanudar)"

// renameFile is os.Rename; a variable so tests can fail the step between the temp file and the rename.
var renameFile = os.Rename

// SaveCheckpoint writes dir/<result id>.json atomically (temp file in the same directory, fsync, rename; 0600),
// so a kill at any point leaves either the previous valid checkpoint or the new one.
func SaveCheckpoint(dir string, cp Checkpoint) error {
	if !checkpointIDRE.MatchString(cp.Result.ID) {
		return errors.New("identificador de escaneo no válido para el punto de control")
	}
	cp.Version = Version
	if cp.SavedAt.IsZero() { // tests may set an older time to exercise the age check
		cp.SavedAt = time.Now().UTC()
	}
	payload, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(payload)
	data, err := json.Marshal(checkpointFile{CheckpointSchema, hex.EncodeToString(sum[:]), payload})
	if err != nil {
		return err
	}
	if err := checkDir(dir, true); err != nil {
		return err
	}
	sweepStaleTemps(dir)
	tmp, err := os.CreateTemp(dir, ".cp-*.tmp") // created 0600
	if err != nil {
		return err
	}
	_, werr := tmp.Write(data)
	if werr == nil {
		werr = tmp.Sync()
	}
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = renameFile(tmp.Name(), filepath.Join(dir, cp.Result.ID+".json"))
	}
	if werr == nil { // make the rename itself durable; best effort (not supported everywhere)
		if d, err := os.Open(dir); err == nil {
			_ = d.Sync()
			_ = d.Close()
		}
	}
	if werr != nil {
		_ = os.Remove(tmp.Name())
	}
	return werr
}

// maxCheckpointBytes bounds what a checkpoint read may take (a real one is a few MiB at most).
const maxCheckpointBytes = 32 << 20

// checkDir requires the checkpoint directory to be a real directory owned by the user and closed to others;
// with create it is made with 0700 when missing.
func checkDir(dir string, create bool) error {
	fi, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) && create {
		if err = os.MkdirAll(dir, 0700); err == nil {
			fi, err = os.Lstat(dir)
		}
	}
	if err != nil {
		return err
	}
	return dirSafe(dir, fi)
}

// sweepStaleTemps removes temp files a killed writer left behind (older than an hour).
func sweepStaleTemps(dir string) {
	old, _ := filepath.Glob(filepath.Join(dir, ".cp-*.tmp"))
	for _, f := range old {
		if fi, err := os.Lstat(f); err == nil && time.Since(fi.ModTime()) > time.Hour {
			_ = os.Remove(f)
		}
	}
}

// LoadCheckpoint reads and verifies one checkpoint file (regular file of the user, size, schema, checksum,
// engine version, and a file name equal to its scan ID).
func LoadCheckpoint(path string) (Checkpoint, error) {
	var cp Checkpoint
	f, err := openCheckpoint(path)
	if err != nil {
		return cp, fmt.Errorf("no se pudo leer el punto de control %s: %w; %s", path, err, newScanHint)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !ownedByMe(fi) || fi.Size() > maxCheckpointBytes {
		return cp, fmt.Errorf("el punto de control %s no es un archivo normal propio o es demasiado grande; %s", path, newScanHint)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxCheckpointBytes+1))
	if err != nil || len(b) > maxCheckpointBytes {
		return cp, fmt.Errorf("no se pudo leer el punto de control %s; %s", path, newScanHint)
	}
	var cf checkpointFile
	if err := json.Unmarshal(b, &cf); err != nil || len(cf.Payload) == 0 {
		return cp, fmt.Errorf("el punto de control %s está dañado; %s", path, newScanHint)
	}
	if cf.Schema != CheckpointSchema {
		return cp, fmt.Errorf("el punto de control usa el esquema %d y esta versión espera el %d; %s", cf.Schema, CheckpointSchema, newScanHint)
	}
	sum := sha256.Sum256(cf.Payload)
	if hex.EncodeToString(sum[:]) != cf.Checksum {
		return cp, fmt.Errorf("el punto de control %s está dañado (la suma de verificación no coincide); %s", path, newScanHint)
	}
	if err := json.Unmarshal(cf.Payload, &cp); err != nil {
		return cp, fmt.Errorf("el punto de control %s está dañado; %s", path, newScanHint)
	}
	if cp.Version != Version {
		return cp, fmt.Errorf("el punto de control es de la versión %s y esta es la %s; %s", cp.Version, Version, newScanHint)
	}
	if !checkpointIDRE.MatchString(cp.Result.ID) || filepath.Base(path) != cp.Result.ID+".json" {
		return cp, fmt.Errorf("el punto de control %s no corresponde a su identificador; %s", path, newScanHint)
	}
	return cp, nil
}

// checkpointPhases are the only phase names a checkpoint may list as completed.
var checkpointPhases = []string{"fuentes", "dns", "web", "expansion", "ip", "cierre"}

const maxCheckpointAssets = 100000

// Validate checks that the checkpoint belongs to this domain and profile and that its content is sane:
// it is trusted input only after the checksum, which does not protect against a file made on purpose.
func (cp Checkpoint) Validate(domain, profile string) error {
	if cp.Domain != domain || cp.Result.Domain != domain {
		return fmt.Errorf("el punto de control es de %s, no de %s; %s", cp.Domain, domain, newScanHint)
	}
	if cp.Profile != profile || cp.Result.Profile != profile {
		return fmt.Errorf("el punto de control es del perfil %s, no de %s; %s", cp.Profile, profile, newScanHint)
	}
	bad := func(why string) error {
		return fmt.Errorf("el punto de control no es válido (%s); %s", why, newScanHint)
	}
	seen := map[string]bool{}
	for _, ph := range cp.Completed {
		if !slices.Contains(checkpointPhases, ph) || seen[ph] {
			return bad("fases completadas no válidas")
		}
		seen[ph] = true
	}
	if rank, ok := statusRank[cp.Result.Status]; !ok || rank > 1 {
		return bad("estado no válido")
	}
	if len(cp.Result.Assets) > maxCheckpointAssets {
		return bad("demasiados activos")
	}
	for _, a := range cp.Result.Assets {
		if n, err := NormalizeAsset(a.Name, domain); err != nil || n != a.Name {
			return bad("activo fuera del alcance: " + clean(a.Name, 80))
		}
		for _, ip := range a.IPs {
			if _, err := netip.ParseAddr(ip); err != nil {
				return bad("dirección IP no válida")
			}
		}
	}
	for _, in := range cp.Result.IPInfo {
		if _, err := netip.ParseAddr(in.IP); err != nil {
			return bad("dirección IP no válida")
		}
	}
	return nil
}

// FindCheckpoint returns the path of checkpoint id, or, with an empty id, the most recent valid one for
// domain and profile (unreadable files are skipped when searching).
func FindCheckpoint(dir, domain, profile, id string) (string, error) {
	if id != "" {
		if !checkpointIDRE.MatchString(id) {
			return "", fmt.Errorf("identificador de punto de control no válido: %q", id)
		}
		if err := checkDir(dir, false); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		p := filepath.Join(dir, id+".json")
		if _, err := os.Lstat(p); err != nil {
			return "", fmt.Errorf("no existe el punto de control %s; %s", id, newScanHint)
		}
		return p, nil
	}
	if err := checkDir(dir, false); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("no hay un punto de control válido de %s (perfil %s); %s", domain, profile, newScanHint)
		}
		return "", err
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	var best string
	var bestAt time.Time
	for _, f := range files {
		if cp, err := LoadCheckpoint(f); err == nil && cp.Validate(domain, profile) == nil && cp.SavedAt.After(bestAt) && cp.SavedAt.Before(time.Now().Add(5*time.Minute)) {
			best, bestAt = f, cp.SavedAt
		}
	}
	if best == "" {
		return "", fmt.Errorf("no hay un punto de control válido de %s (perfil %s); %s", domain, profile, newScanHint)
	}
	return best, nil
}

// RemoveCheckpoint deletes a finished scan's checkpoint; a missing file is fine.
func RemoveCheckpoint(dir, id string) {
	if checkpointIDRE.MatchString(id) {
		_ = os.Remove(filepath.Join(dir, strings.TrimSpace(id)+".json"))
	}
}

// StaleNote is the informative limitation for a checkpoint older than ResumeMaxAge.
func StaleNote(age time.Duration) string {
	return fmt.Sprintf("Escaneo reanudado desde un punto de control de hace %s: los datos reutilizados de las fases ya completadas pueden estar desactualizados.", age.Round(time.Minute))
}
