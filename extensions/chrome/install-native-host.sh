#!/usr/bin/env bash
# Install the LibrePass WebAuthn native-messaging host manifest for
# Chrome / Chromium / Edge / Brave on macOS or Linux.
#
# Usage:
#   ./install-native-host.sh [/path/to/librepass-bridge]
#
# The bridge binary defaults to <repo>/target/release/librepass-bridge.
# Build it first with: cargo build --release -p librepass-bridge

set -euo pipefail

HOST_NAME="com.librepas.webauthn_bridge"
EXTENSION_ID="fohgmgfafmljgljflabfglmjihfkedbc"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

BIN="${1:-${LIBREPASS_BRIDGE_BIN:-$SCRIPT_DIR/../../target/release/librepass-bridge}}"

if [ ! -x "$BIN" ]; then
  echo "error: bridge binary not found or not executable: $BIN" >&2
  echo "       build it with: cargo build --release -p librepass-bridge" >&2
  exit 1
fi

BIN_ABS="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
BIN_JSON="$(printf '%s' "$BIN_ABS" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')"

case "$(uname -s)" in
  Darwin)
    ROOTS=(
      "$HOME/Library/Application Support/Google/Chrome"
      "$HOME/Library/Application Support/Microsoft Edge"
      "$HOME/Library/Application Support/Chromium"
      "$HOME/Library/Application Support/BraveSoftware/Brave-Browser"
    )
    ;;
  Linux)
    ROOTS=(
      "$HOME/.config/google-chrome"
      "$HOME/.config/microsoft-edge"
      "$HOME/.config/chromium"
      "$HOME/.config/BraveSoftware/Brave-Browser"
    )
    ;;
  *)
    echo "error: this script supports macOS and Linux; on Windows run install-native-host.ps1" >&2
    exit 1
    ;;
esac

install_manifest() {
  local dest_dir="$1/NativeMessagingHosts"
  mkdir -p "$dest_dir"
  local manifest="$dest_dir/$HOST_NAME.json"
  cat > "$manifest" <<JSON
{
  "name": "$HOST_NAME",
  "description": "LibrePass WebAuthn native messaging bridge",
  "path": "$BIN_JSON",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://$EXTENSION_ID/"
  ]
}
JSON
  echo "installed: $manifest"
}

installed=0
for root in "${ROOTS[@]}"; do
  if [ -d "$root" ]; then
    install_manifest "$root"
    installed=$((installed + 1))
  fi
done

if [ "$installed" -eq 0 ]; then
  echo "note: no Chromium-family profile directory found; installing for the default Chrome path"
  install_manifest "${ROOTS[0]}"
fi

cat <<MSG

Done. Next steps:
  1. Open chrome://extensions (or edge://extensions), enable Developer mode,
     choose "Load unpacked", and select: $SCRIPT_DIR
  2. Start LibrePass with the TCP bridge:
       librepass run --transport tcp --listen 127.0.0.1:3210
     or the desktop app with:
       librepass-desktop --tcp 127.0.0.1:3210
  3. Open the extension popup and click "重新检查" — it should report 桥接就绪.

Bridge binary: $BIN_ABS
Extension ID:  $EXTENSION_ID
MSG
