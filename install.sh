#!/usr/bin/env bash
# Installs the native host, registers it with Zen/Firefox, and packages the extension.
# Usage: ./install.sh                    build the host, install and register it, package the extension
#        ./install.sh --host-only        build, install and register the host only (when the
#                                        extension comes from addons.mozilla.org)
#        ./install.sh --binary FILE      install a prebuilt host (from a release) instead of building
#        ./install.sh --uninstall        remove the installed host and its registration
set -euo pipefail

HOST_ONLY=0
UNINSTALL=0
BINARY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --host-only) HOST_ONLY=1 ;;
    --binary) shift; BINARY="${1:?--binary needs a file}" ;;
    --binary=*) BINARY="${1#--binary=}" ;;
    --uninstall) UNINSTALL=1 ;;
    -h|--help) sed -n '2,7p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOST_NAME="phone_passkeys_host"
EXT_ID="phone-passkeys@zen-extensions.local"
# The host is copied out of the build tree so that `cargo clean` or moving the
# checkout does not break the browser registration.
INSTALL_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/phone-passkeys"
INSTALLED_BIN="$INSTALL_DIR/phone-passkeys-host"
MANIFEST_DIR="$HOME/.mozilla/native-messaging-hosts"
MANIFEST="$MANIFEST_DIR/$HOST_NAME.json"
XPI="$ROOT/dist/phone-passkeys.xpi"

if [ "$UNINSTALL" = 1 ]; then
  rm -f "$MANIFEST" "$INSTALLED_BIN"
  rmdir "$INSTALL_DIR" 2>/dev/null || true
  echo "Removed $MANIFEST and $INSTALLED_BIN."
  exit 0
fi

# Flatpak/Snap browsers can only start the host through a native messaging
# portal or proxy, which not every desktop provides.
for sandboxed in "$HOME/.var/app/app.zen_browser.zen" "$HOME/.var/app/org.mozilla.firefox" "$HOME/snap/firefox"; do
  if [ -d "$sandboxed" ]; then
    echo "warning: found a sandboxed browser profile in $sandboxed." >&2
    echo "         Flatpak/Snap browsers may be unable to start the native host. If the setup page" >&2
    echo "         does not find it, use a distro or tarball build." >&2
  fi
done

if [ -n "$BINARY" ]; then
  [ -f "$BINARY" ] || { echo "no such file: $BINARY" >&2; exit 1; }
  SOURCE_BIN="$BINARY"
else
  command -v cargo >/dev/null 2>&1 || {
    echo "cargo not found. Install Rust, or pass a prebuilt host with --binary FILE." >&2
    exit 1
  }
  echo "==> Building the native host (release)"
  cargo build --release --manifest-path "$ROOT/host/Cargo.toml"
  SOURCE_BIN="$ROOT/host/target/release/phone-passkeys-host"
fi

echo "==> Installing the native host"
mkdir -p "$INSTALL_DIR"
install -m 755 "$SOURCE_BIN" "$INSTALLED_BIN.new"
mv -f "$INSTALLED_BIN.new" "$INSTALLED_BIN"
echo "    $INSTALLED_BIN"

echo "==> Registering the native messaging host"
# Zen (like Firefox) reads user-level native messaging manifests from ~/.mozilla.
mkdir -p "$MANIFEST_DIR"
python3 - "$MANIFEST" "$HOST_NAME" "$INSTALLED_BIN" "$EXT_ID" <<'PY'
import json, sys
path, name, binary, ext_id = sys.argv[1:]
manifest = {
    "name": name,
    "description": "Phone Passkeys: WebAuthn hybrid (phone QR) ceremonies for the browser extension",
    "path": binary,
    "type": "stdio",
    "allowed_extensions": [ext_id],
}
with open(path, "w") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")
PY
echo "    wrote $MANIFEST"

if [ "$HOST_ONLY" = 1 ]; then
  cat <<MSG

Done. The native host is registered. Open the extension's setup page (toolbar icon ->
Setup instructions, or the add-on's Preferences) and click "Check again".
MSG
  exit 0
fi

if [ ! -f "$ROOT/extension/manifest.json" ]; then
  echo "No extension/ next to this script; pass --host-only to install just the host." >&2
  exit 1
fi

echo "==> Packaging the extension"
python3 "$ROOT/tools/build-xpi.py" "$ROOT/extension" "$XPI"

cat <<MSG

Done.

Next steps in Zen:
  1. Open about:config and set  xpinstall.signatures.required  to  false
     (Zen is built without the signing requirement, so this pref is honoured).
  2. Open  file://$XPI  (or drag the file onto the browser) and confirm the install.
     For development you can instead use about:debugging > This Zen > Load Temporary Add-on
     and pick  $ROOT/extension/manifest.json
  3. Click the toolbar icon: it should report that the native host is installed and Bluetooth is available.
  4. Try it: https://webauthn.io  -> Register / Authenticate.

Browser-free check of the host (shows the QR code in the terminal):
  $ROOT/tools/host-smoke-test.py --wait 120
MSG
