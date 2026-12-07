//go:build darwin

package install

import (
	"flag"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/certkit-io/certkit-agent/config"
	"github.com/certkit-io/certkit-agent/utils"
)

// InstallDarwin installs the agent as a launchd daemon: a property list in
// /Library/LaunchDaemons, which launchd runs as root at boot.
func InstallDarwin(args []string, defaultServiceName string) {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	serviceName := fs.String("service-name", defaultServiceName, "launchd service label")
	configPath := fs.String("config", DefaultDarwinConfigPath, "path to config.json")
	key := fs.String("key", "", "registration key used when creating a new config")
	fs.Parse(args)

	mustBeRoot()

	if err := validateLaunchdLabel(*serviceName); err != nil {
		log.Fatalf("invalid --service-name: %v", err)
	}

	exe, err := os.Executable()
	if err != nil {
		log.Fatalf("failed to determine executable path: %v", err)
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		log.Fatalf("failed to resolve executable symlinks: %v", err)
	}

	if _, err := os.Stat(exe); err != nil {
		log.Fatalf("binary path does not exist: %s (%v)", exe, err)
	}
	if !strings.HasPrefix(*configPath, "/") {
		log.Fatalf("--config must be an absolute path: %s", *configPath)
	}

	if err := os.MkdirAll(filepath.Dir(*configPath), 0o755); err != nil {
		log.Fatalf("failed to create config dir: %v", err)
	}

	if _, err := os.Stat(*configPath); os.IsNotExist(err) {
		log.Printf("Config not found, creating %s", *configPath)
		if err := config.CreateInitialConfig(*configPath, *key, *serviceName); err != nil {
			log.Fatalf("failed to create config: %v", err)
		}
	} else {
		log.Printf("Config already exists at %s", *configPath)
	}

	if err := config.SetBootstrapServiceName(*configPath, *serviceName); err != nil {
		log.Fatalf("failed to persist service name in config: %v", err)
	}

	plistPath := darwinPlistPath(*serviceName)
	logPath := darwinLogPath(*serviceName)
	plist := renderLaunchdPlist(*serviceName, exe, *configPath, logPath)

	// launchd only accepts a property list that is owned by root and that
	// nobody else can write to.
	if err := utils.WriteFileAtomic(plistPath, []byte(plist), 0o644); err != nil {
		log.Fatalf("failed to write launchd property list %s: %v", plistPath, err)
	}

	target := launchdTarget(*serviceName)

	// launchd reads a property list only when the service is loaded. A service
	// that is already loaded (a reinstall or an upgrade) is therefore unloaded
	// first. That also stops the old agent, so the new binary is the one that
	// runs.
	if launchdServiceLoaded(target) {
		if err := runCmdLogged("launchctl", "bootout", target); err != nil {
			log.Printf("launchctl bootout failed for %s: %v", target, err)
		}
		waitForLaunchdUnload(target)
	}

	// launchd refuses to load a service that was switched off with
	// "launchctl disable", and remembers that across reboots.
	if err := runCmdLogged("launchctl", "enable", target); err != nil {
		log.Fatalf("launchctl enable failed: %v", err)
	}
	if err := runCmdLogged("launchctl", "bootstrap", "system", plistPath); err != nil {
		log.Fatalf("launchctl bootstrap failed: %v\nIf the agent was switched off under Login Items in System Settings, switch it back on and run the install again.", err)
	}

	machineId, _ := utils.GetStableMachineID()
	log.Printf("Installed and started %s (launchd property list: %s) on machine: %s", *serviceName, plistPath, machineId)
	log.Printf("   sudo launchctl print %s", target)
	log.Printf("   sudo tail -f %s", logPath)
}

func UninstallDarwin(args []string, defaultServiceName string) {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	serviceName := fs.String("service-name", defaultServiceName, "launchd service label")
	configPath := fs.String("config", DefaultDarwinConfigPath, "path to config.json")
	fs.Parse(args)
	configPathExplicit := isFlagExplicitlySet(fs, "config")

	mustBeRoot()

	if err := validateLaunchdLabel(*serviceName); err != nil {
		log.Fatalf("invalid --service-name: %v", err)
	}
	if !strings.HasPrefix(*configPath, "/") {
		log.Fatalf("--config must be an absolute path: %s", *configPath)
	}

	plistPath := darwinPlistPath(*serviceName)
	target := launchdTarget(*serviceName)

	// The property list records how the service was installed: which binary it
	// runs, and with which config and log file.
	plistExists := false
	binaryPath := ""
	logPath := ""
	plistData, err := os.ReadFile(plistPath)
	if err == nil {
		plistExists = true
		arguments, err := launchdProgramArguments(plistData)
		if err != nil {
			log.Printf("failed to read the service command line from %s: %v", plistPath, err)
		} else {
			if len(arguments) > 0 {
				binaryPath = arguments[0]
			}
			logPath = argumentAfter(arguments, "--log-file")
			if !configPathExplicit {
				if path := argumentAfter(arguments, "--config"); path != "" {
					*configPath = path
				}
			}
		}
	} else if !os.IsNotExist(err) {
		log.Fatalf("failed to read launchd property list %s: %v", plistPath, err)
	}

	if launchdServiceLoaded(target) {
		log.Printf("Stopping launchd service %s", *serviceName)
		if err := runCmdLogged("launchctl", "bootout", target); err != nil {
			log.Printf("launchctl bootout failed for %s: %v", target, err)
		}
		waitForLaunchdUnload(target)
	}

	if plistExists {
		if err := os.Remove(plistPath); err != nil && !os.IsNotExist(err) {
			log.Fatalf("failed to remove launchd property list %s: %v", plistPath, err)
		}
		log.Printf("Removed launchd property list %s", plistPath)
	} else {
		log.Printf("No launchd property list found at %s; nothing to remove", plistPath)
	}

	unregisterAgent(*configPath)

	if err := os.Remove(*configPath); err != nil && !os.IsNotExist(err) {
		log.Fatalf("failed to remove config file %s: %v", *configPath, err)
	}
	log.Printf("Removed config file %s", *configPath)

	if logPath != "" {
		if err := os.Remove(logPath); err != nil && !os.IsNotExist(err) {
			log.Printf("failed to remove log file %s: %v", logPath, err)
		} else {
			log.Printf("Removed log file %s", logPath)
		}
	}

	if binaryPath == "" {
		exe, err := os.Executable()
		if err == nil {
			exe, err = filepath.EvalSymlinks(exe)
			if err == nil {
				binaryPath = exe
			}
		}
	}
	if binaryPath != "" {
		if err := os.Remove(binaryPath); err != nil && !os.IsNotExist(err) {
			log.Fatalf("failed to remove binary %s: %v", binaryPath, err)
		}
		log.Printf("Removed binary %s", binaryPath)
	}

	log.Printf("Uninstall completed for service %s", *serviceName)
}

// launchdTarget names a service the way launchctl expects it. Daemons that run
// as root for the whole machine live in launchd's "system" domain.
func launchdTarget(serviceName string) string {
	return "system/" + serviceName
}

// launchdServiceLoaded reports whether launchd currently knows the service.
// "launchctl print" fails for a service that is not loaded.
func launchdServiceLoaded(target string) bool {
	return exec.Command("launchctl", "print", target).Run() == nil
}

// waitForLaunchdUnload waits until launchd has let go of a service after a
// bootout. launchd can still be stopping the old process when bootout returns,
// and loading the service again at that moment fails. launchd kills a process
// that has not exited 20 seconds after it was asked to stop.
func waitForLaunchdUnload(target string) {
	const timeout = 30 * time.Second

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !launchdServiceLoaded(target) {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	log.Printf("%s is still loaded %s after launchctl bootout", target, timeout)
}
