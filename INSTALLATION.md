# Installation Guide

This document describes supported installation and deployment patterns for `certkit-agent` on Linux, macOS, Windows, and Docker.

For full command syntax and flags, see [CLI-REFERENCE.md](CLI-REFERENCE.md).

## Table of Contents
- [Linux](#linux)
  - [Systemd Install (Recommended)](#systemd-install-recommended)
  - [CLI Install Patterns](#cli-install-patterns)
  - [Verification](#verification)
  - [Uninstall](#uninstall)
- [Windows](#windows)
  - [Service Install (Recommended)](#service-install-recommended)
  - [CLI Install Patterns](#cli-install-patterns-1)
  - [Verification](#verification-1)
  - [Uninstall](#uninstall-1)
- [macOS](#macos)
  - [launchd Install (Recommended)](#launchd-install-recommended)
  - [What to Expect on macOS](#what-to-expect-on-macos)
  - [CLI Install Patterns](#cli-install-patterns-2)
  - [Verification](#verification-2)
  - [Uninstall](#uninstall-2)
- [Docker Sidecar](#docker-sidecar)
  - [Mode 1: Socket Exec](#mode-1-socket-exec)
  - [Mode 2: Watch and Reload](#mode-2-watch-and-reload)
  - [Mode 3: PID Namespace](#mode-3-pid-namespace)
- [Support](#support)

## Linux

### Systemd Install (Recommended)

Use the hosted installer to download the latest release, verify checksum, install the binary, create/update the systemd service, and start it.

```bash
sudo env REGISTRATION_KEY="your.registration_key_here" \
bash -c 'curl -fsSL https://app.certkit.io/agent/latest/install.sh | bash'
```

Default paths and service name:
- Service: `certkit-agent`
- Config: `/etc/certkit-agent/config.json`

### CLI Install Patterns

Use these patterns when you manage the binary yourself.

Install with defaults:

```bash
sudo certkit-agent install --key YOUR_REGISTRATION_KEY
```

Install with custom service name and config path:

```bash
sudo certkit-agent install \
  --service-name edge-agent \
  --config /opt/certkit/edge-agent/config.json \
  --key YOUR_REGISTRATION_KEY
```

Install first, register later:

```bash
sudo certkit-agent install --service-name edge-agent --config /opt/certkit/edge-agent/config.json
sudo certkit-agent register YOUR_REGISTRATION_KEY --config /opt/certkit/edge-agent/config.json
```

Register first, install second:

```bash
sudo certkit-agent register YOUR_REGISTRATION_KEY --config /opt/certkit/edge-agent/config.json
sudo certkit-agent install --service-name edge-agent --config /opt/certkit/edge-agent/config.json
```

Run directly without systemd:

```bash
certkit-agent run --config /etc/certkit-agent/config.json
```

### Verification

```bash
systemctl status certkit-agent
journalctl -u certkit-agent -f
certkit-agent validate --config /etc/certkit-agent/config.json
```

### Uninstall

Remove service registration, agent files, and config for the target install:

```bash
sudo certkit-agent uninstall
```

If installed with non-default values, pass matching flags:

```bash
sudo certkit-agent uninstall --service-name edge-agent --config /opt/certkit/edge-agent/config.json
```


## Windows

### Service Install (Recommended)

Run from an elevated PowerShell session.

```powershell
$env:REGISTRATION_KEY="your.registration_key_here"
powershell -NoProfile -ExecutionPolicy Bypass -Command "iwr -useb https://app.certkit.io/agent/latest/install.ps1 | iex"
```

The script downloads and installs the CertKit Agent MSI.  To use the legacy
raw-binary install path instead, download the script and run it with `-Binary`.

Default paths and service name:
- Service: `certkit-agent`
- Binary: `C:\Program Files\CertKit\bin\certkit-agent.exe`
- Config: `C:\ProgramData\CertKit\certkit-agent\config.json`
- Event log: `Application` with source `CertKit`
- Log file: `C:\ProgramData\CertKit\certkit-agent\certkit-agent.log`

The installer also registers an Add/Remove Programs entry (`CertKit Agent`).

### MSI Install (GPO / Intune / SCCM)

The MSI can also be deployed directly, for example fleet-wide via GPO or Intune:

```powershell
msiexec /i certkit-agent_windows_amd64.msi /qn /norestart REGISTRATIONKEY="your.registration_key_here"
```

`REGISTRATIONKEY` is only required on first install; upgrades and reinstalls over an
existing configuration do not need it. Any version of the MSI replaces the installed one in
place while preserving configuration, so installing an older MSI downgrades the agent. The
agent self-updates to the version the CertKit server advertises, so a downgrade only holds
while the server is not offering a different version.

### CLI Install Patterns

Use these patterns when managing install/update directly.

Install with defaults:

```powershell
certkit-agent.exe install --key YOUR_REGISTRATION_KEY
```

Install with custom service name and config path:

```powershell
certkit-agent.exe install --service-name edge-agent --config "C:\ProgramData\CertKit\edge-agent\config.json" --key YOUR_REGISTRATION_KEY
```

Install first, register later:

```powershell
certkit-agent.exe install --service-name edge-agent --config "C:\ProgramData\CertKit\edge-agent\config.json"
certkit-agent.exe register YOUR_REGISTRATION_KEY --config "C:\ProgramData\CertKit\edge-agent\config.json"
```

Register first, install second:

```powershell
certkit-agent.exe register YOUR_REGISTRATION_KEY --config "C:\ProgramData\CertKit\edge-agent\config.json"
certkit-agent.exe install --service-name edge-agent --config "C:\ProgramData\CertKit\edge-agent\config.json"
```

### Verification

```powershell
Get-Service certkit-agent
Get-WinEvent -LogName Application -MaxEvents 50 | Where-Object { $_.ProviderName -eq "CertKit" }
Get-Content "C:\ProgramData\CertKit\certkit-agent\certkit-agent.log" -Tail 200
certkit-agent.exe validate --config "C:\ProgramData\CertKit\certkit-agent\config.json"
```

### Uninstall

Preferred: use Add/Remove Programs (`Settings -> Apps -> Installed apps -> CertKit Agent -> Uninstall`).

Silent uninstall of an MSI-based install:

```powershell
$app = Get-CimInstance Win32_Product -Filter "Name = 'CertKit Agent'"
msiexec /x $app.IdentifyingNumber /qn /norestart
```

Uninstalling removes the service, the event log source, the agent's configuration and
identity (`%ProgramData%\CertKit\certkit-agent`), and
performs a best-effort unregister call to CertKit. `%ProgramData%\CertKit` itself is removed
only when nothing else is left in it, so other CertKit products installed on the same machine
(such as the CertKit Keystore) keep their data.
Deployed certificates and imported CA roots are intentionally left in place.

CLI fallback (legacy script-based installs):

```powershell
& "C:\Program Files\CertKit\bin\certkit-agent.exe" uninstall
```

## macOS

Supported on macOS 12 and later, on Apple silicon and Intel Macs.

### launchd Install (Recommended)

Use the hosted installer, with the same command as on Linux. It downloads the latest release for your Mac, verifies the checksum, installs the binary, creates the launchd service, and starts it.

```bash
sudo env REGISTRATION_KEY="your.registration_key_here" \
bash -c 'curl -fsSL https://app.certkit.io/agent/latest/install.sh | bash'
```

Default paths and service name:
- Service (launchd label): `io.certkit.agent`
- Service definition: `/Library/LaunchDaemons/io.certkit.agent.plist`
- Binary: `/usr/local/bin/certkit-agent`
- Config: `/etc/certkit-agent/config.json`
- Log file: `/var/log/certkit-agent.log`

The agent runs as root, starts at boot, and is restarted by launchd whenever it exits.

### What to Expect on macOS

- **Background item notice.** macOS 13 and later shows a "Background Items Added" notification when the service is installed, and lists the agent under Login Items in System Settings. Switching it off there stops the agent from starting. On managed Macs, an MDM profile with a Managed Login Items rule for the label prefix `io.certkit.` approves it in advance.
- **Update commands** run as root through `/bin/bash`, which is bash 3.2 on macOS. The service runs with this `PATH`, so tools installed by Homebrew are found, after the ones macOS ships:
  `/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin:/opt/homebrew/bin:/opt/homebrew/sbin`
- **Protected locations.** macOS privacy protection applies to root services too. Writing certificates under `/etc`, `/usr/local`, `/opt/homebrew` or `/Library` works. Writing into a user's Desktop, Documents or Downloads folder, or onto a removable or network volume, can fail with "Operation not permitted" until `/usr/local/bin/certkit-agent` is given Full Disk Access in System Settings > Privacy & Security.
- **File ownership.** When a configuration sets file ownership or permissions without naming a group, the group defaults to `wheel`, the macOS counterpart of the Linux `root` group.
- **Code signing.** The macOS binaries are not signed with an Apple Developer ID. Installing with the script above works regardless, because macOS only checks downloads that carry its quarantine flag and `curl` does not set it. A binary downloaded with a browser does carry the flag and is blocked; use the installer script, or clear the flag with `xattr -d com.apple.quarantine <file>`.
- **Private CA roots.** macOS does not let a background service change certificate trust settings, so the agent cannot install a private CA root into the trust store and reports it as unsupported. Install the root with an MDM configuration profile, or trust it by hand with `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain <root-ca.pem>`.
- **Log file.** launchd keeps no log of its own, so the agent writes `/var/log/certkit-agent.log` and trims it to its newest half once it grows past 5 MB.

### CLI Install Patterns

Use these patterns when you manage the binary yourself. Put the binary outside your home folder first, for example in `/usr/local/bin`: the service runs it from wherever `install` was run, and macOS does not let a service run a program from Downloads, Documents or Desktop.

Install with defaults:

```bash
sudo certkit-agent install --key YOUR_REGISTRATION_KEY
```

Install with custom service name and config path. On macOS the service name is the launchd label, and a service other than the default logs to `/var/log/<service-name>.log`:

```bash
sudo certkit-agent install \
  --service-name io.certkit.edge-agent \
  --config /etc/certkit-edge-agent/config.json \
  --key YOUR_REGISTRATION_KEY
```

Run directly without launchd:

```bash
sudo certkit-agent run --config /etc/certkit-agent/config.json
```

### Verification

```bash
sudo launchctl print system/io.certkit.agent
sudo tail -f /var/log/certkit-agent.log
sudo certkit-agent validate
```

Restart the agent:

```bash
sudo launchctl kickstart -k system/io.certkit.agent
```

### Uninstall

Remove the launchd service, config, log file, and binary for the target install, with a best-effort unregister call to CertKit:

```bash
sudo certkit-agent uninstall
```

If installed with non-default values, pass matching flags:

```bash
sudo certkit-agent uninstall --service-name io.certkit.edge-agent
```

Deployed certificates are left in place.

## Docker Sidecar

Use the public image:
- `ghcr.io/certkit-io/certkit-agent:latest`

Sidecar assumptions:
- Agent and web server share a cert volume (for example `/certs`).
- Cert destinations point into that shared volume.
- Reload behavior depends on selected mode.

Reference implementation:
- [dev/docker-sidecar](dev/docker-sidecar/README.md)

### Mode 1: Socket Exec

Mechanism:
- Agent uses Docker socket and runs `docker exec <web> <reload-command>`.

Requirements:
- Mount `/var/run/docker.sock` into the agent container.

Security profile:
- Highest operational access (socket grants broad Docker host control).

Operational profile:
- Simplest integration; no custom watcher required.

Example update command:

```text
docker exec web nginx -s reload
```

### Mode 2: Watch and Reload

Mechanism:
- Web container watches cert files and reloads itself on change.

Requirements:
- File watcher in web container.
- Agent update command can be empty.

Security profile:
- No Docker socket required.

Operational profile:
- Requires maintaining watcher logic in web image/entrypoint.

### Mode 3: PID Namespace

Mechanism:
- Agent shares PID namespace with web container and sends a signal.

Requirements:
- Configure shared PID namespace in compose.

Security profile:
- More isolated than Docker socket; less isolated than separate PID namespaces.

Operational profile:
- Lightweight; requires web PID 1 to handle `HUP` correctly.

Example update command:

```text
kill -HUP 1
```

## Support

For additional software support or deployment issues, open an issue or submit a PR.
