//go:build !windows

package utils

// RestrictDataDir does nothing here. The config, lock file and machine ID are
// written with mode 0600 as root, which already keeps other users out, and
// only root can add files to /etc/certkit-agent.
func RestrictDataDir(configPath string) error {
	return nil
}
