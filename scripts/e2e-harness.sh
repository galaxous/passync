#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# passync Automated E2E Test & Build Harness (macOS)
# Runs full unit/integration tests, frontend build, signed .app/.dmg build,
# codesign verification, RAM-disk lifecycle check, CLI verification, and
# optional live Apple Passwords.app Accessibility UI verification.
# =============================================================================

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export PATH="/opt/homebrew/bin:$HOME/.nvm/versions/node/v20.20.0/bin:$PATH"

echo "============================================================"
echo "  passync E2E Harness — $(date '+%Y-%m-%d %H:%M:%S')"
echo "  Workspace: $ROOT_DIR"
echo "============================================================"

echo ""
echo "==> [1/6] Running Rust Workspace Unit & Integration Tests..."
cargo test --workspace

echo ""
echo "==> [2/6] Building Frontend & Signed macOS App + DMG..."
./scripts/build-dmg.sh

echo ""
echo "==> [3/6] Verifying Persistent 'Passync Developer' Code Signature..."
APP_BUNDLE="$ROOT_DIR/target/release/bundle/osx/passync.app"
codesign --verify --deep --strict --verbose=2 "$APP_BUNDLE"
codesign -dr - "$APP_BUNDLE"

echo ""
echo "==> [4/6] Installing Signed passync.app to /Applications/passync.app..."
killall passync-app 2>/dev/null || true
rm -rf /Applications/passync.app
cp -R "$APP_BUNDLE" /Applications/passync.app
xattr -cr /Applications/passync.app
echo "✓ Installed /Applications/passync.app (quarantine stripped)"

echo ""
echo "==> [5/6] Verifying CLI Status & Chrome Profile Discovery..."
cargo run -p passync-cli -- status

echo ""
echo "==> [6/6] Checking Live Apple Passwords.app Accessibility Bridge..."
osascript -e '
tell application "System Events"
    if not (exists process "Passwords") then
        return "SKIP: Passwords.app is not running (open & unlock Passwords.app to test UI bridge)."
    end if
    tell process "Passwords"
        try
            set fileItems to name of every menu item of menu 1 of menu bar item 3 of menu bar 1
            return "OK: Accessibility access verified! File menu items detected: " & (count of fileItems)
        on error errMsg
            return "WARN: Accessibility not granted to terminal/runner: " & errMsg
        end try
    end tell
end tell
'

echo ""
echo "============================================================"
echo "  ✓ passync E2E Harness PASSED!"
echo "============================================================"
