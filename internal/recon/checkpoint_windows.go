//go:build windows

package recon

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

func openCheckpoint(path string) (*os.File, error) { return os.Open(path) }

// Known limit: files are not owner-checked on Windows (ownedByMe has no path to query); the directory is.
func ownedByMe(os.FileInfo) bool { return true }

// dirOwnedByMe compares the directory owner with the current user's SID (or Administrators, which owns
// what an elevated process creates).
func dirOwnedByMe(dir string) bool {
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return false
	}
	tok := windows.GetCurrentProcessToken()
	if u, err := tok.GetTokenUser(); err == nil && windows.EqualSid(owner, u.User.Sid) {
		return true
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil || !windows.EqualSid(owner, admins) {
		return false
	}
	// CheckTokenMembership needs an impersonation token and fails on the primary one; the NULL token makes
	// Windows duplicate the thread's primary token itself. An error means "not a member": reject.
	ok, err := windows.Token(0).IsMember(admins)
	return err == nil && ok
}

// dirSafe on Windows requires a real directory owned by the current user. Known limit: the DACL is not
// inspected (the default one under %LOCALAPPDATA% already excludes other users); audit it if the data
// directory is moved to a shared location.
func dirSafe(dir string, fi os.FileInfo) error {
	switch {
	case !fi.IsDir():
		return fmt.Errorf("%s no es un directorio: no se usa para puntos de control", dir)
	case !dirOwnedByMe(dir):
		return fmt.Errorf("%s no pertenece a su usuario: no se usa para puntos de control", dir)
	}
	return nil
}
