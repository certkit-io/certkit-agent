#!/usr/bin/env bash
set -euo pipefail

# TEMPORARY local version of scripts/install.sh, for testing builds. Same logic, except
# it installs the certkit-agent binary next to this script instead of downloading a release.
#
# Copy this folder to the machine, then from inside it:
#   sudo env REGISTRATION_KEY="your.registration_key" bash ./install-local.sh

# Installs or upgrades the CertKit Agent on Linux (systemd) and macOS (launchd).

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root (sudo ...)" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

BIN_NAME="certkit-agent"
INSTALL_DIR="/usr/local/bin"

FIRST_INSTALL=0
if [[ ! -f "${INSTALL_DIR}/${BIN_NAME}" ]]; then
  FIRST_INSTALL=1
fi

echo ""
echo "Installing CertkitAgent..."
echo ""

# Detect operating system
os="$(uname -s)"
case "$os" in
  Linux)  os="linux" ;;
  Darwin) os="darwin" ;;
  *)
    echo "Unsupported operating system: $os" >&2
    exit 1
    ;;
esac

# Detect architecture
arch="$(uname -m)"
case "$arch" in
  x86_64|amd64)  arch="amd64" ;;
  aarch64|arm64) arch="arm64" ;;
  *)
    echo "Unsupported architecture: $arch" >&2
    exit 1
    ;;
esac

# On an Apple silicon Mac, a shell running under Rosetta reports x86_64.
# hw.optional.arm64 is 1 on Apple silicon hardware either way.
if [[ "$os" == "darwin" && "$(sysctl -n hw.optional.arm64 2>/dev/null || true)" == "1" ]]; then
  arch="arm64"
fi

ASSET_BIN="${BIN_NAME}_${os}_${arch}"

if [[ ! -f "${SCRIPT_DIR}/${ASSET_BIN}" ]]; then
  echo "Binary not found: ${SCRIPT_DIR}/${ASSET_BIN}" >&2
  exit 1
fi

echo "Installing binary to ${INSTALL_DIR}/${BIN_NAME}"
# A new Mac has no /usr/local/bin
mkdir -p "${INSTALL_DIR}"
install -m 0755 "${SCRIPT_DIR}/${ASSET_BIN}" "${INSTALL_DIR}/${BIN_NAME}"

echo "Running certkit-agent install..."
echo "Installation output:"
"${INSTALL_DIR}/${BIN_NAME}" install

# On an upgrade, restart the agent so it runs the new binary. On macOS
# "certkit-agent install" has already done that by reloading the launchd service.
if [[ $FIRST_INSTALL -eq 0 && "$os" == "linux" ]]; then
  if command -v systemctl >/dev/null 2>&1; then
    echo "Restarting certkit-agent.service"
    systemctl restart certkit-agent.service
  else
    echo "Skipping systemd restart (systemctl not available)"
  fi
fi

echo "Installation complete."
if [[ -n "${REGISTRATION_KEY:-}" ]]; then
  app_id="${REGISTRATION_KEY%%.*}"
  echo ""
  echo "Finish configuring this agent: https://app.certkit.io/app/${app_id}/agents/"
  echo ""
else
  echo ""
  echo "Finish configuring this agent in the CertKit UI: https://app.certkit.io"
  echo ""
fi
