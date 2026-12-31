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
   - A configuration in the poll response can carry a run request (`run_requested_date`, `run_ignore_window`): a user asked in the app for the deployment to run again. A date the agent has not seen before runs it once, on a locked agent too (with the configuration the host already has), and `run_ignore_window` skips the deploy window for that run only. The agent keeps the date and sends it back with every poll.
4. **Deployment**
   - `runUpdateCommand` executes a command to reload/restart services after cert updates.
5. **Inventory**
   - `inventory.Collect` discovers local software + certificate locations.
   - `api.UpdateInventory` reports inventory to the server.

## Repository Layout

- `cmd/certkit-agent/`
  - CLI entrypoints (`main.go`) and OS-specific implementations (`main_windows.go`, `main_linux.go`).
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
- `crypto/`
  - Keypair creation and helpers. `release.go` holds the release signature format and the public keys releases are checked against.
- `selfupdate/`
  - Self-update: downloads the release the server names, verifies its signature and checksum, replaces the binary and exits so the service manager restarts it.
- `cmd/sign-release/`
  - Run by the release workflow to sign a release's checksum file. Not part of the agent.
- `utils/`
  - Small helpers: file IO, cert hashing, Windows machine ID, PowerShell runner (Windows-only), etc.
- `scripts/`
  - Install scripts used by releases (Linux `install.sh`, Windows `install.ps1`).
- `dev/`
  - Local dev stacks for validating behavior in containers (Linux and Windows).

## Platform Notes

- **Windows**
  - Uses `main_windows.go` for service installation and service execution.
  - IIS inventory enumerates HTTPS bindings from `IIS:\Sites` (capturing each binding's `sslFlags`). SNI bindings (sslFlags bit `0x1`) are recorded as `site:port:host` destinations, non-SNI as `site:port` — the three-part shape is the agent's only SNI signal on deploy (config_path/domains are not sent back from the app). On deploy a three-part destination makes the binding lookup host-scoped (`-HostHeader`); sslFlags are never modified.
  - PowerShell execution is centralized in `utils/powershell_windows.go`.
  - The data folder (`%ProgramData%\CertKit\certkit-agent`: config with the signing key, log, lock file, machine ID) is limited to SYSTEM and Administrators by `utils.RestrictDataDir`, called when the config is first created and at every service start (existing installs only ever get the new exe, so the service fixes its own folder). Users keep "list folder" on the folder itself because the MSI wizard runs unelevated and looks for `config.json` to decide whether to ask for a registration key. Only a folder directly inside `%ProgramData%\CertKit` is changed, and one that already has non-inherited permissions is left alone. On Linux the same files are mode 0600 owned by root, so there is nothing to do.
- **Linux**
  - Uses systemd installer in `main_linux.go` and `scripts/install.sh`.
  - Inventory and sync paths use filesystem PEM locations.

## Release Signing

- The release workflow signs each release (`cmd/sign-release`): Ed25519 over the release tag, a line feed, and the bytes of `certkit-agent_SHA256SUMS.txt`, written to `certkit-agent_SHA256SUMS.sig`. The CertKit app verifies it before offering an update (`Agents/AgentReleaseVerifier.cs` there), and the agent verifies it again before replacing its executable (`selfupdate.downloadSignedRelease`). 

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

