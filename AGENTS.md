# CertKit Agent Codebase Guide

This repository contains the CertKit Agent, a small daemon that registers a host with CertKit, polls for certificate configuration, fetches certificates, deploys them to the local system, and reports inventory.

The goal is a codebase that is approachable and reliable. **Simple, procedural, explicit code is always better than clever, abstract, or implicit code.** Prefer straightforward control flow, clear names, and minimal magic.

## High-Level Flow

1. **Startup & config load**
   - `cmd/certkit-agent/main.go` (and OS-specific entrypoints) parse CLI args and call `run`.
   - `config.LoadConfig` reads the JSON config and ensures key material exists.
2. **Registration**
   - `agent.NeedsRegistration` decides if registration is required.
   - `api.RegisterAgent` registers and stores the agent ID.
3. **Polling & sync**
   - `api.PollForConfiguration` returns certificate config updates.
   - `agent.SynchronizeCertificates` fetches new certs and writes them to the configured destinations.
4. **Deployment**
   - `runUpdateCommand` executes a command to reload/restart services after cert updates.
5. **Inventory**
   - `inventory.Collect` discovers local software + certificate locations.
   - `api.UpdateInventory` reports inventory to the server.

## Repository Layout

- `cmd/certkit-agent/`
  - CLI entrypoints (`main.go`) and OS-specific implementations (`main_windows.go`, `main_linux.go`, `main_darwin.go`).
  - `main_unix.go` holds the commands Linux and macOS share; `logfile_unix.go` the `--log-file` handling.
  - `run_common.go` holds shared run loop logic.
- `agent/`
  - Core orchestration (registration, polling, synchronization, inventory).
  - `synchronize*.go` implements certificate sync paths; Windows IIS logic lives in `synchronize_iis_windows.go`.
- `api/`
  - HTTP client calls for registration, config polling, fetching certificates/PFX, inventory, and error reporting.
- `config/`
  - Config schema and persistence; `config.json` is the durable state for the agent.
- `inventory/`
  - Auto-discovery of web servers and certificate locations (Nginx, Apache, HAProxy, LiteSpeed, IIS).
  - Windows-specific providers/paths are included where needed.
  - The provider list per OS is in `providers_linux.go`, `providers_darwin.go` and `providers_windows.go`.
- `crypto/`
  - Keypair creation and helpers.
- `utils/`
  - Small helpers: file IO, cert hashing, Windows machine ID, PowerShell runner (Windows-only), etc.
- `install/`
  - Service install/uninstall per OS: `linux.go` (systemd), `darwin.go` and `launchd_darwin.go` (launchd), `windows.go` and `msi_windows.go`.
- `scripts/`
  - Install scripts used by releases (`install.sh` for Linux and macOS, `install.ps1` for Windows).
- `dev/`
  - Local dev stacks for validating behavior in containers (Linux and Windows).

## Platform Notes

- **Windows**
  - Uses `main_windows.go` for service installation and service execution.
  - IIS inventory enumerates HTTPS bindings from `IIS:\Sites` (capturing each binding's `sslFlags`). SNI bindings (sslFlags bit `0x1`) are recorded as `site:port:host` destinations, non-SNI as `site:port` — the three-part shape is the agent's only SNI signal on deploy (config_path/domains are not sent back from the app). On deploy a three-part destination makes the binding lookup host-scoped (`-HostHeader`); sslFlags are never modified.
  - PowerShell execution is centralized in `utils/powershell_windows.go`.
- **Linux**
  - Uses systemd installer in `main_linux.go` and `scripts/install.sh`.
  - Inventory and sync paths use filesystem PEM locations.
- **macOS**
  - Builds for `darwin/arm64` and `darwin/amd64`. The `macos-latest` CI job is what runs the macOS code and its tests.
  - Installs as a launchd daemon: `install/darwin.go` writes `/Library/LaunchDaemons/<service name>.plist` and loads it with `launchctl bootstrap`. The service name is the launchd label (default `io.certkit.agent`).
  - Uses the same paths as Linux (`/etc/certkit-agent/config.json`, binary in `/usr/local/bin`) and the same `scripts/install.sh`.
  - launchd keeps no logs, so the service runs with `--log-file /var/log/certkit-agent.log`, and gets only a minimal `PATH`, so the plist sets one that includes Homebrew.
  - Deploys are file based, as on Linux. Private CA roots cannot be installed: macOS does not let a background service change trust settings (`agent/truststore_darwin.go`).
  - The binaries are not signed with a Developer ID. That is fine for `install.sh` and self-update, which do not set the quarantine flag macOS checks. A `.pkg` installer would need signing and notarization.

## Style & Contribution Guidelines

- Prefer **simple, procedural, explicit** logic.
- Avoid abstraction layers that hide behavior or introduce implicit control flow.
- Keep functions small but not over-factored.
- Use clear error messages that describe the operation that failed.
- When adding OS-specific behavior, isolate it cleanly and keep the logic obvious.

## Temporary Workflow Note

- Do **not** run `go test` commands for now unless explicitly requested.

## Adding New Inventory Providers

1. Add a new provider type that satisfies `inventory.Provider`.
2. Add it to the provider list in `inventory.getProviders`.
3. Keep parsing logic tolerant of partial/invalid configs; log and continue.

