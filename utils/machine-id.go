//go:build !windows

package utils

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

const (
	// Change this to namespace identities per app
	identityNamespace = "certkit-agent"
)

// GetStableMachineID returns a stable, unique identifier regardless of environment.
func GetStableMachineID() (string, error) {
	// 1. Persistent ID (best)
	if id, err := loadPersistentID(); err == nil {
		return id, nil
	}

	// 2. Linux machine-id (host-level)
	if id, err := readAndHash("/etc/machine-id"); err == nil {
		return id, nil
	}

	// 3. macOS hardware UUID (host-level)
	if runtime.GOOS == "darwin" {
		if id, err := macHardwareID(); err == nil {
			return id, nil
		}
	}

	// 4. Container cgroup ID (container-level)
	if id, err := containerID(); err == nil {
		return id, nil
	}

	// 5. Absolute fallback: generate & persist
	return generateAndPersistID()
}

//
// ---- helpers ------------------------------------------------------------
//

func loadPersistentID() (string, error) {
	path := persistentIDPath()
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(b))
	if id == "" {
		return "", errors.New("empty persisted id")
	}
	return id, nil
}

func generateAndPersistID() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}

	id := hashWithNamespace(hex.EncodeToString(b))

	path := persistentIDPath()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return "", err
	}

	if err := os.WriteFile(path, []byte(id), 0600); err != nil {
		return "", err
	}

	return id, nil
}

func readAndHash(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", errors.New("empty id source")
	}
	return hashWithNamespace(s), nil
}

// The hardware UUID is read once and kept. It cannot change while the agent
// runs, reading it means starting a process, and GetStableMachineID is called
// for every API request.
var (
	macHardwareIDOnce  sync.Once
	macHardwareIDValue string
	macHardwareIDError error
)

// macHardwareID returns an ID made from the hardware UUID of a Mac: the
// "Hardware UUID" shown in System Information. It survives reinstalling macOS.
func macHardwareID() (string, error) {
	macHardwareIDOnce.Do(func() {
		out, err := exec.Command("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
		if err != nil {
			macHardwareIDError = err
			return
		}
		uuid, err := parseIOPlatformUUID(string(out))
		if err != nil {
			macHardwareIDError = err
			return
		}
		macHardwareIDValue = hashWithNamespace(uuid)
	})
	return macHardwareIDValue, macHardwareIDError
}

// parseIOPlatformUUID picks the hardware UUID out of the output of ioreg, where
// it is on a line like:
//
//	"IOPlatformUUID" = "9C1A2B3C-4D5E-6F70-8192-A3B4C5D6E7F8"
func parseIOPlatformUUID(ioregOutput string) (string, error) {
	for _, line := range strings.Split(ioregOutput, "\n") {
		if !strings.Contains(line, `"IOPlatformUUID"`) {
			continue
		}
		_, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		uuid := strings.Trim(strings.TrimSpace(value), `"`)
		if uuid != "" {
			return uuid, nil
		}
	}
	return "", errors.New("IOPlatformUUID not found in ioreg output")
}

func containerID() (string, error) {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", err
	}

	lines := strings.Split(string(b), "\n")
	for _, line := range lines {
		if strings.Contains(line, "/docker/") ||
			strings.Contains(line, "/kubepods/") ||
			strings.Contains(line, "/containerd/") {

			parts := strings.Split(line, "/")
			id := parts[len(parts)-1]
			if len(id) >= 12 {
				return hashWithNamespace(id), nil
			}
		}
	}
	return "", errors.New("no container id found")
}

func hashWithNamespace(value string) string {
	sum := sha256.Sum256([]byte(value + ":" + identityNamespace))
	return hex.EncodeToString(sum[:])
}

func persistentIDPath() string {
	// Override with env if desired
	if p := os.Getenv("AGENT_ID_PATH"); p != "" {
		return p
	}

	// Linux / containers
	if os.Geteuid() == 0 {
		return "/var/lib/certkit/agent-id"
	}

	// User mode fallback
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".certkit", "agent-id")
}
