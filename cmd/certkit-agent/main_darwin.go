//go:build darwin

package main

import (
	agentinstall "github.com/certkit-io/certkit-agent/install"
)

const (
	// On macOS the service name is the launchd label.
	defaultServiceName = agentinstall.DefaultDarwinServiceName
	defaultConfigPath  = agentinstall.DefaultDarwinConfigPath
)

func installCmd(args []string) {
	agentinstall.InstallDarwin(args, defaultServiceName)
}

func uninstallCmd(args []string) {
	agentinstall.UninstallDarwin(args, defaultServiceName)
}
