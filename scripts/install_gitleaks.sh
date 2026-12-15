#!/usr/bin/env bash
# Install a pinned, checksum-verified gitleaks binary into <repo>/bin/.
#
# For Render's native Python runtime, which cannot apt-get. Set the
# service's Build Command (Render dashboard → Settings → Build & Deploy) to:
#
#   pip install -r requirements.txt && bash scripts/install_gitleaks.sh
#
# secrets_scan.py picks up <repo>/bin/gitleaks automatically. Any failure
# (download, checksum) fails the build rather than shipping an unverified
# binary. Safe to re-run.
set -euo pipefail

VERSION="8.30.1"
case "$(uname -m)" in
  x86_64|amd64)  ARCH="x64";   SHA256="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb" ;;
  aarch64|arm64) ARCH="arm64"; SHA256="e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080" ;;
  *) echo "install_gitleaks: unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST_DIR="${GITLEAKS_INSTALL_DIR:-$ROOT/bin}"
DEST="$DEST_DIR/gitleaks"

if [ -x "$DEST" ] && "$DEST" version 2>/dev/null | grep -q "$VERSION"; then
  echo "install_gitleaks: gitleaks $VERSION already installed at $DEST"
  exit 0
fi

TARBALL="gitleaks_${VERSION}_linux_${ARCH}.tar.gz"
URL="https://github.com/gitleaks/gitleaks/releases/download/v${VERSION}/${TARBALL}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
     --retry 3 --output "$TMP/$TARBALL" "$URL"
echo "$SHA256  $TMP/$TARBALL" | sha256sum --check --status \
  || { echo "install_gitleaks: checksum mismatch for $TARBALL" >&2; exit 1; }

tar -xzf "$TMP/$TARBALL" -C "$TMP" gitleaks
mkdir -p "$DEST_DIR"
install -m 0755 "$TMP/gitleaks" "$DEST"
"$DEST" version
echo "install_gitleaks: installed gitleaks $VERSION at $DEST"
