//go:build windows

package utils

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// newDataDir points %ProgramData% at a temp folder and creates
// <temp>\<parent>\certkit-agent\config.json in it.
func newDataDir(t *testing.T, parent string) (dir string, configPath string) {
	t.Helper()
	programData := t.TempDir()
	t.Setenv("ProgramData", programData)

	dir = filepath.Join(programData, parent, "certkit-agent")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	configPath = filepath.Join(dir, "config.json")
	if err := os.WriteFile(configPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, configPath
}

func securityOf(t *testing.T, path string, info windows.SECURITY_INFORMATION) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info)
	if err != nil {
		t.Fatalf("read permissions of %s: %v", path, err)
	}
	return sd.String()
}

func TestRestrictDataDir(t *testing.T) {
	// Making Administrators the owner needs an elevated process, which the
	// service and the installers are. CI runs elevated.
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated process")
	}
	dir, configPath := newDataDir(t, "CertKit")

	if err := RestrictDataDir(configPath); err != nil {
		t.Fatal(err)
	}

	got := securityOf(t, dir, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	want := "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)"
	if got != want {
		t.Errorf("folder: got %s, want %s", got, want)
	}

	// The config that was already there is left with only what it inherits.
	got = securityOf(t, configPath, windows.DACL_SECURITY_INFORMATION)
	want = "D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)"
	if got != want {
		t.Errorf("config.json: got %s, want %s", got, want)
	}
}

func TestRestrictDataDirOnlyInsideCertKit(t *testing.T) {
	dir, configPath := newDataDir(t, "SomewhereElse")
	info := windows.SECURITY_INFORMATION(windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION)
	before := securityOf(t, dir, info)

	if err := RestrictDataDir(configPath); err != nil {
		t.Fatal(err)
	}

	if after := securityOf(t, dir, info); after != before {
		t.Errorf("folder outside CertKit was changed: got %s, want %s", after, before)
	}
}

func TestRestrictDataDirKeepsExistingPermissions(t *testing.T) {
	dir, configPath := newDataDir(t, "CertKit")

	// Permissions of its own, as an administrator might have set by hand.
	own, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := own.DACL()
	if err != nil {
		t.Fatal(err)
	}
	err = windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	if err != nil {
		t.Fatal(err)
	}
	info := windows.SECURITY_INFORMATION(windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION)
	before := securityOf(t, dir, info)

	if err := RestrictDataDir(configPath); err != nil {
		t.Fatal(err)
	}

	if after := securityOf(t, dir, info); after != before {
		t.Errorf("folder with its own permissions was changed: got %s, want %s", after, before)
	}
}
