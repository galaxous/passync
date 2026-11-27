#!/usr/bin/env bash
set -euo pipefail

REPO="galaxous/passync"
ARCH="$(uname -m)"
if [[ "$ARCH" == "arm64" || "$ARCH" == "aarch64" ]]; then
  ASSET_SUFFIX="arm64.dmg"
else
  ASSET_SUFFIX="x86_64.dmg"
fi

echo "==> Querying latest GitHub Release for $REPO ($ARCH)..."
RELEASE_JSON="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest")"
TAG_NAME="$(echo "$RELEASE_JSON" | grep -m1 '"tag_name":' | sed -E 's/.*"tag_name": *"([^"]+)".*/\1/')"
DOWNLOAD_URL="$(echo "$RELEASE_JSON" | grep '"browser_download_url":' | grep "$ASSET_SUFFIX" | head -n1 | sed -E 's/.*"browser_download_url": *"([^"]+)".*/\1/')"

if [[ -z "$DOWNLOAD_URL" ]]; then
  # Fallback to first .dmg in release if arch suffix differs
  DOWNLOAD_URL="$(echo "$RELEASE_JSON" | grep '"browser_download_url":' | grep '\.dmg"' | head -n1 | sed -E 's/.*"browser_download_url": *"([^"]+)".*/\1/')"
fi

if [[ -z "$DOWNLOAD_URL" ]]; then
  echo "Error: Could not find a .dmg asset in latest release ($TAG_NAME)." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
MOUNT_DIR="$TMP_DIR/mnt"
DMG_FILE="$TMP_DIR/passync_latest.dmg"
mkdir -p "$MOUNT_DIR"
trap 'hdiutil detach -force "$MOUNT_DIR" >/dev/null 2>&1 || true; rm -rf "$TMP_DIR"' EXIT

echo "==> Downloading $TAG_NAME from $DOWNLOAD_URL..."
curl -fL --progress-bar "$DOWNLOAD_URL" -o "$DMG_FILE"

echo "==> Stripping browser quarantine attributes (xattr -cr)..."
xattr -cr "$DMG_FILE"

echo "==> Mounting $DMG_FILE..."
hdiutil attach "$DMG_FILE" -mountpoint "$MOUNT_DIR" -nobrowse -quiet

echo "==> Installing passync.app to /Applications/passync.app (preserving TCC & Keychain identity)..."
killall passync-app 2>/dev/null || true
rm -rf /Applications/passync.app
cp -R "$MOUNT_DIR/passync.app" /Applications/passync.app
xattr -cr /Applications/passync.app

echo "==> Relaunching /Applications/passync.app..."
open /Applications/passync.app
echo "✓ Successfully updated passync to $TAG_NAME!"
