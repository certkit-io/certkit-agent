//go:build windows

package utils

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// dataDirSecurity is the owner and permissions RestrictDataDir gives a folder,
// written in SDDL:
//
//	O:BA                 owner: Administrators
//	D:P                  nothing is inherited from the parent folder
//	(A;OICI;FA;;;SY)     SYSTEM: full control of the folder and everything in it
//	(A;OICI;FA;;;BA)     Administrators: the same
//	(A;;0x1200a9;;;BU)   Users: list the folder itself; nothing in it is readable
//
// Users can still list the folder because the MSI wizard, which runs without
// elevation, looks for config.json there to decide whether to ask for a
// registration key. Without that entry it would ask again on every upgrade.
const dataDirSecurity = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)"

// RestrictDataDir limits the folder that holds configPath to SYSTEM and
// Administrators. A folder under %ProgramData% inherits permissions that let
// every user of the machine read its files and add new ones, and config.json
// holds the agent's signing key.
//
// Only a folder directly inside %ProgramData%\CertKit is changed (certkit-agent
// by default): a custom --config elsewhere may share its folder with unrelated
// files. A folder that already has its own permissions instead of inherited
// ones is left as it is, whether an earlier run or an administrator set them.
//
// It runs when the config is first created and each time the service starts.
// Installs made before this existed never re-run an installer (self-update
// only swaps the exe), so the running service restricts its own folder.
//
// The CertKit Keystore has the same function for its own folder.
func RestrictDataDir(configPath string) error {
	programData := os.Getenv("ProgramData")
	if programData == "" {
		return nil
	}
	certkitDir := filepath.Join(programData, "CertKit")

	// Clean first: older script installs baked doubled backslashes into the
	// path, and filepath.Dir keeps them.
	dir := filepath.Dir(filepath.Clean(configPath))
	if !strings.EqualFold(filepath.Dir(dir), certkitDir) {
		return nil
	}

	current, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read permissions of %s: %w", dir, err)
	}
	control, _, err := current.Control()
	if err != nil {
		return fmt.Errorf("read permissions of %s: %w", dir, err)
	}
	if control&windows.SE_DACL_PROTECTED != 0 {
		return nil
	}

	wanted, err := windows.SecurityDescriptorFromString(dataDirSecurity)
	if err != nil {
		return fmt.Errorf("parse permissions %s: %w", dataDirSecurity, err)
	}
	owner, _, err := wanted.Owner()
	if err != nil {
		return fmt.Errorf("parse permissions %s: %w", dataDirSecurity, err)
	}
	dacl, _, err := wanted.DACL()
	if err != nil {
		return fmt.Errorf("parse permissions %s: %w", dataDirSecurity, err)
	}

	// One call sets both, or neither if it fails. It also replaces the
	// inherited permissions of everything already in the folder.
	err = windows.SetNamedSecurityInfo(
		dir,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner,
		nil,
		dacl,
		nil,
	)
	if err != nil {
		return fmt.Errorf("set permissions of %s: %w", dir, err)
	}

	log.Printf("Restricted %s to SYSTEM and Administrators", dir)
	return nil
}
