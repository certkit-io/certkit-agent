#!/usr/bin/env bash
set -euo pipefail

# Installs or upgrades the CertKit Agent on Linux (systemd) and macOS (launchd).

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root (sudo ...)" >&2
  exit 1
fi

OWNER="certkit-io"
REPO="certkit-agent"

# Github is blocked on many customer networks, so downloads go through the CertKit github proxy
GITHUB_PROXY_BASE="${GITHUB_PROXY_BASE:-https://app.certkit.io}"

BIN_NAME="certkit-agent"
INSTALL_DIR="/usr/local/bin"

FIRST_INSTALL=0
if [[ ! -f "${INSTALL_DIR}/${BIN_NAME}" ]]; then
  FIRST_INSTALL=1
fi

echo ""
echo "Installing CertkitAgent..."
echo ""

# Resolve release tag (latest unless VERSION set)
if [[ -n "${VERSION:-}" ]]; then
  TAG="$VERSION"
else
  TAG="$(curl -fsSLI -o /dev/null -w '%{url_effective}' \
    "${GITHUB_PROXY_BASE}/github-proxy/${OWNER}/${REPO}/releases/latest" | sed -n 's#.*/tag/##p')"
  if [[ -z "$TAG" ]]; then
    echo "Failed to determine latest release tag" >&2
    exit 1
  fi
fi

echo "Using release tag: ${TAG}"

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
ASSET_SHA="${BIN_NAME}_SHA256SUMS.txt"
BASE_URL="${GITHUB_PROXY_BASE}/github-proxy/${OWNER}/${REPO}/releases/download/${TAG}"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "Downloading ${ASSET_BIN}"
curl -fsSL "${BASE_URL}/${ASSET_BIN}" -o "$tmp/${ASSET_BIN}"

echo "Downloading ${ASSET_SHA}"
curl -fsSL "${BASE_URL}/${ASSET_SHA}" -o "$tmp/${ASSET_SHA}"

# macOS has shasum instead of sha256sum
if command -v sha256sum >/dev/null 2>&1; then
  sha256_check=(sha256sum -c -)
else
  sha256_check=(shasum -a 256 -c -)
fi

echo "Verifying checksum"
(
  cd "$tmp"
  grep -E "^[a-f0-9]{64}[[:space:]]+${ASSET_BIN}\$" "${ASSET_SHA}" | "${sha256_check[@]}"
)

echo "Installing binary to ${INSTALL_DIR}/${BIN_NAME}"
# A new Mac has no /usr/local/bin
mkdir -p "${INSTALL_DIR}"
install -m 0755 "$tmp/${ASSET_BIN}" "${INSTALL_DIR}/${BIN_NAME}"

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
