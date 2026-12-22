#!/usr/bin/env bash
# One-shot installer for the Pi hub. Run as the user the service will run under.
#
# Steps:
#   1. Create a venv at ~/.local/share/securechat/venv (keeps the package out
#      of the system Python on Debian/Raspberry Pi OS Bookworm's PEP 668 setup).
#   2. Install this project into the venv.
#   3. Link the entry point onto the user PATH so the systemd unit finds it.
#   4. Install and enable the systemd unit under --user. You'll need linger
#      enabled so the service survives logout.
#
# Re-run safely: every step is idempotent.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="$HOME/.local/share/securechat"
VENV="$STATE/venv"
BIN="$HOME/.local/bin"
UNIT_DIR="$HOME/.config/systemd/user"
UNIT_NAME="securechat-hub.service"

echo "SecureHomeChat hub installer"
echo "  project:    $HERE"
echo "  venv:       $VENV"
echo "  entry link: $BIN/securechat-hub"
echo

mkdir -p "$STATE" "$BIN" "$UNIT_DIR"

if [[ ! -x "$VENV/bin/python" ]]; then
  echo "Creating venv..."
  python3 -m venv "$VENV"
fi

echo "Installing package..."
"$VENV/bin/pip" install --upgrade pip >/dev/null
"$VENV/bin/pip" install "$HERE"

echo "Linking entry point..."
ln -sf "$VENV/bin/securechat-hub" "$BIN/securechat-hub"
ln -sf "$VENV/bin/securechat" "$BIN/securechat"

echo "Installing systemd unit..."
cp "$HERE/systemd/$UNIT_NAME" "$UNIT_DIR/$UNIT_NAME"
systemctl --user daemon-reload
systemctl --user enable --now "$UNIT_NAME"

if ! loginctl show-user "$USER" --property=Linger | grep -q '=yes'; then
  echo
  echo "Enable linger so the hub keeps running after logout:"
  echo "    sudo loginctl enable-linger $USER"
fi

echo
echo "Hub status:"
systemctl --user --no-pager status "$UNIT_NAME" || true

echo
echo "Done. Clients can reach you at $(hostname).local:55555"
