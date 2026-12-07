//go:build linux

package main

import (
	agentinstall "github.com/certkit-io/certkit-agent/install"
)

const (
	defaultServiceName = "certkit-agent"
	defaultConfigPath  = agentinstall.DefaultLinuxConfigPath
)

func installCmd(args []string) {
	agentinstall.InstallLinux(args, defaultServiceName)
}

func uninstallCmd(args []string) {
	agentinstall.UninstallLinux(args, defaultServiceName)
}
