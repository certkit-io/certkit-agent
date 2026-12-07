//go:build linux || darwin

package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

// Commands shared by Linux and macOS. Installing and removing the service is
// different on each (systemd, launchd) and lives in main_linux.go and
// main_darwin.go, along with the default service name and config path.

func usageAndExit() {
	fmt.Fprintf(os.Stderr, `Certkit Agent %s

Usage:
  certkit-agent install    [--service-name NAME] [--config PATH] [--key REGISTRATION_KEY]
  certkit-agent uninstall  [--service-name NAME] [--config PATH]
  certkit-agent run        [--config PATH] [--once] [--key REGISTRATION_KEY] [--log-file PATH]
  certkit-agent register   REGISTRATION_KEY [--config PATH]
  certkit-agent validate   [--config PATH]
  certkit-agent lock       [--config PATH]
  certkit-agent unlock     [--config PATH]
  certkit-agent version
`, version)
	os.Exit(2)
}

func bootstrapConfigCmd(_ []string) {
	log.Fatal("bootstrap-config is only supported on Windows (used by the MSI installer)")
}

func msiCleanupCmd(_ []string) {
	log.Fatal("msi-cleanup is only supported on Windows (used by the MSI installer)")
}

func runCmd(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	configPath := fs.String("config", defaultConfigPath, "path to config.json")
	runOnce := fs.Bool("once", false, "run register/poll/sync once and exit")
	key := fs.String("key", "", "registration key used when creating a new config")
	logFile := fs.String("log-file", "", "write logs to this file instead of stdout, and keep the file from growing without bound")
	fs.Parse(args)

	// systemd keeps what the agent prints in its journal. launchd has no such
	// thing, so the macOS service is started with --log-file.
	if *logFile != "" {
		if err := logToFile(*logFile); err != nil {
			log.Fatal(err)
		}
	}

	if *runOnce {
		runAgent(runOptions{
			configPath:  *configPath,
			stopCh:      nil,
			runOnce:     true,
			key:         *key,
			serviceName: defaultServiceName,
		})
		return
	}

	stopCh := make(chan struct{})
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		log.Printf("received signal %s, shutting down", sig)
		close(stopCh)
	}()

	runAgent(runOptions{
		configPath:  *configPath,
		stopCh:      stopCh,
		runOnce:     false,
		key:         *key,
		serviceName: defaultServiceName,
	})
}

func registerCmd(args []string) {
	fs := flag.NewFlagSet("register", flag.ExitOnError)
	configPath := fs.String("config", defaultConfigPath, "path to config.json")
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(os.Stderr, "Usage: certkit-agent register REGISTRATION_KEY [--config PATH]")
		os.Exit(1)
	}
	key := strings.TrimSpace(args[0])
	if key == "" {
		fmt.Fprintln(os.Stderr, "Usage: certkit-agent register REGISTRATION_KEY [--config PATH]")
		os.Exit(1)
	}
	fs.Parse(args[1:])
	if len(fs.Args()) > 0 {
		fmt.Fprintln(os.Stderr, "Usage: certkit-agent register REGISTRATION_KEY [--config PATH]")
		os.Exit(1)
	}

	if err := doRegister(*configPath, key); err != nil {
		log.Fatal(err)
	}
}

func validateCmd(args []string) {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	configPath := fs.String("config", defaultConfigPath, "path to config.json")
	fs.Parse(args)

	if err := doValidate(*configPath); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func lockCmd(args []string) {
	fs := flag.NewFlagSet("lock", flag.ExitOnError)
	configPath := fs.String("config", defaultConfigPath, "path to config.json")
	fs.Parse(args)

	if err := doLock(*configPath); err != nil {
		log.Fatal(err)
	}
}

func unlockCmd(args []string) {
	fs := flag.NewFlagSet("unlock", flag.ExitOnError)
	configPath := fs.String("config", defaultConfigPath, "path to config.json")
	fs.Parse(args)

	if err := doUnlock(*configPath); err != nil {
		log.Fatal(err)
	}
}
