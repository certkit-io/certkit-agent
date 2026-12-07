//go:build !windows

package selfupdate

import (
	"fmt"
	"log"
	"os"
)

// replaceBinary replaces the currently running binary with the new binary at newPath.
// On Linux and macOS this is an atomic rename. The running process keeps its
// open file descriptor to the old inode, which is safe. The rename also gives
// the new binary its own inode, which macOS needs: it remembers a file's code
// signature, and kills a binary whose contents were overwritten in place.
func replaceBinary(newPath string) error {
	current, err := resolveExecutablePath()
	if err != nil {
		return err
	}

	if err := os.Chmod(newPath, 0o755); err != nil {
		return fmt.Errorf("chmod new binary: %w", err)
	}

	if err := os.Rename(newPath, current); err != nil {
		return fmt.Errorf("rename new binary into place: %w", err)
	}
	return nil
}

// TriggerRestart exits the process so the service manager starts it again with
// the new binary: systemd through Restart=always, launchd through KeepAlive.
func TriggerRestart() {
	log.Printf("Self-update applied. Exiting for service manager restart...")
	os.Exit(0)
}
