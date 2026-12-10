//go:build !windows

package recon

import (
	"fmt"
	"os"
	"syscall"
)

// openCheckpoint opens a file without following symlinks and without blocking on FIFOs or devices.
func openCheckpoint(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

func ownedByMe(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return !ok || int(st.Uid) == os.Getuid()
}

// dirSafe requires a real directory (not a symlink) owned by the user and closed to group and others.
func dirSafe(dir string, fi os.FileInfo) error {
	switch {
	case !fi.IsDir():
		return fmt.Errorf("%s no es un directorio (o es un enlace simbólico): no se usa para puntos de control", dir)
	case !ownedByMe(fi):
		return fmt.Errorf("%s no pertenece a su usuario: no se usa para puntos de control", dir)
	case fi.Mode().Perm()&0077 != 0:
		return fmt.Errorf("%s es accesible a otros usuarios (permisos %v): ejecute chmod 700 %s", dir, fi.Mode().Perm(), dir)
	}
	return nil
}
