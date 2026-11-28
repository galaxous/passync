#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> [1/4] Building Frontend UI (ui/dist)..."
npm --prefix ui install
npm --prefix ui run build

echo "==> [2/4] Building Release macOS App Bundle (passync.app)..."
cargo build --release -p passync-app

APP_NAME="passync"
# Priority: 1. APP_VERSION env var, 2. GITHUB_REF_NAME (strip leading 'v'), 3. git describe tag, 4. Cargo.toml version
if [[ -n "${APP_VERSION:-}" ]]; then
  VERSION="${APP_VERSION#v}"
elif [[ -n "${GITHUB_REF_NAME:-}" && "${GITHUB_REF_NAME}" == v* ]]; then
  VERSION="${GITHUB_REF_NAME#v}"
elif git describe --tags --exact-match >/dev/null 2>&1; then
  RAW_TAG="$(git describe --tags --exact-match)"
  VERSION="${RAW_TAG#v}"
else
  VERSION="$(grep -m1 '^version = ' "$ROOT_DIR/Cargo.toml" | sed -E 's/version = "(.*)"/\1/')"
fi
ARCH="$(uname -m)"
STAGE_DIR="$ROOT_DIR/target/release/bundle/osx"
DMG_DIR="$ROOT_DIR/target/release/bundle/dmg"
APP_BUNDLE="$STAGE_DIR/${APP_NAME}.app"
DMG_PATH="$DMG_DIR/${APP_NAME}_${VERSION}_${ARCH}.dmg"

rm -rf "$APP_BUNDLE" "$DMG_PATH"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources" "$DMG_DIR"

cp "$ROOT_DIR/target/release/passync-app" "$APP_BUNDLE/Contents/MacOS/passync-app"
cp "$ROOT_DIR/crates/passync-app/icons/icon.icns" "$APP_BUNDLE/Contents/Resources/icon.icns"

cat > "$APP_BUNDLE/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>passync</string>
    <key>CFBundleExecutable</key>
    <string>passync-app</string>
    <key>CFBundleIconFile</key>
    <string>icon.icns</string>
    <key>CFBundleIdentifier</key>
    <string>com.galaxous.passync</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>passync</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSAppleEventsUsageDescription</key>
    <string>passync uses Apple Events to open Apple Passwords import dialogs and send macOS desktop notifications when Chrome passwords change.</string>
</dict>
</plist>
EOF

echo "==> [3/4] Code Signing (${APP_NAME}.app)..."
if [[ -n "${CODESIGN_IDENTITY:-}" ]]; then
  SIGN_IDENTITY="$CODESIGN_IDENTITY"
elif security find-identity -v -p codesigning 2>/dev/null | grep -q '"Passync Developer"'; then
  SIGN_IDENTITY="Passync Developer"
else
  SIGN_IDENTITY="-"
fi
echo "    Using signing identity: $SIGN_IDENTITY"

# Strip any macOS FinderInfo / provenance xattrs before codesign (required for X.509 certificates)
xattr -cr "$APP_BUNDLE"

codesign --force --deep \
  --options runtime \
  --entitlements "$ROOT_DIR/crates/passync-app/Entitlements.plist" \
  --identifier "com.galaxous.passync" \
  --sign "$SIGN_IDENTITY" \
  "$APP_BUNDLE"

codesign --verify --deep --strict --verbose=2 "$APP_BUNDLE"

echo "==> [4/4] Creating Drag-and-Drop .dmg Installer ($DMG_PATH)..."
DMG_STAGING="$(mktemp -d)"
trap 'rm -rf "$DMG_STAGING"' EXIT

cp -R "$APP_BUNDLE" "$DMG_STAGING/"
ln -s /Applications "$DMG_STAGING/Applications"

hdiutil create \
  -volname "passync" \
  -srcfolder "$DMG_STAGING" \
  -ov \
  -format UDZO \
  "$DMG_PATH"

codesign --force --sign "$SIGN_IDENTITY" "$DMG_PATH"

if [[ -n "${APPLE_ID:-}" && -n "${APPLE_APP_SPECIFIC_PASSWORD:-}" && -n "${APPLE_TEAM_ID:-}" ]]; then
  echo "==> [5/5] Submitting DMG to Apple Notary Service (Notarization & Stapling)..."
  xcrun notarytool submit "$DMG_PATH" \
    --apple-id "$APPLE_ID" \
    --password "$APPLE_APP_SPECIFIC_PASSWORD" \
    --team-id "$APPLE_TEAM_ID" \
    --wait
  xcrun stapler staple "$DMG_PATH"
  xcrun stapler validate "$DMG_PATH"
  echo "✓ Apple Notarization & Stapling complete!"
fi

echo ""
echo "✓ Built and signed macOS App Bundle : $APP_BUNDLE"
echo "✓ Built Drag-and-Drop DMG Installer : $DMG_PATH"
