<p align="center">
  <img src="assets/brand/passync-logo-master.png" width="112" height="112" alt="passync Dual-Vault Bridge Logo" />
</p>

# passync

**Zero-Disk-Plaintext, 3-Way Password Manager Synchronizer for macOS (`iCloud Passwords` ↔ `Google Password Manager`).**

`passync` is a lightweight native **Rust + Tauri v2 macOS Menu Bar application** (and companion CLI) that keeps **Apple Passwords (iCloud Keychain)** and **Google Password Manager (Chrome)** in sync with full **3-way merge detection** (additions, password updates, and deletions) while ensuring **not a single byte of plaintext password ever touches your SSD**.

---

## Architecture

1. **`crates/passync-core`**:
   - `model`: Canonical credential normalization (`(host, port, username)`), `Zeroizing<String>` memory guards, and round-trip `OTPAuth` preservation.
   - `state`: Zero-knowledge SQLite state database using a 256-bit HMAC key stored in the macOS login Keychain (`com.galaxous.passync.state-key`) and keyed `BLAKE3` hashes.
   - `merge`: Deterministic 12-case 3-way merge engine handling additions, single-sided password/metadata updates, single-sided deletions, and true modify-modify / modify-delete conflicts.
   - `chrome`: Direct discovery and in-memory AES-128-CBC (`v10`) decryption for the entire **Chromium Family** (`Google Chrome`, `Brave`, `Arc`, `Microsoft Edge`, `Vivaldi`) via per-browser macOS Keychain `Safe Storage`, plus direct SQLite deletion when closed and cross-platform user-data path resolution.
   - `apple`, `bitwarden`, `proton`, `onepassword`, `keepassxc`, `firefox`: 7 built-in `PasswordProvider` implementations with native `OTPAuth` preservation (`passync providers`).
   - `audit`: Strictly in-memory **Password Hygiene Auditor** using ephemeral keyed `BLAKE3` hashes to flag reused and weak passwords without ever logging plaintext.
   - `ramdisk`: Ephemeral `hdiutil` + `diskutil` HFS+ RAM disk at `/Volumes/PassyncRAM` on macOS (and `/dev/shm` `tmpfs` on Linux) with `chmod 700` and automatic file zeroization on drop.
   - `watcher`: Real-time `notify` (`FSEvents`) watcher monitoring Chrome SQLite databases without polling or cron jobs.
2. **`crates/passync-cli`**:
   - Command-line interface for `status`, `providers`, `diff`, and `sync`.
3. **`crates/passync-app` & `ui/`**:
   - Native macOS Menu Bar app built with **Tauri v2**, **React + TypeScript + Tailwind CSS**, and an in-process Objective-C **`AXUIElement` bridge** (`macos/apple_passwords_bridge.m`) for 1-click Touch ID iCloud Passwords export, import, in-place password update, and automatic baseline commit.

---

## Quick Start

### Option 1: Homebrew Cask or One-Line Install & Update (Recommended — Zero Quarantine / Preserves macOS Permissions)
Install via Homebrew Cask:
```bash
brew install --cask galaxous/tap/passync
```
Or install/update the latest GitHub Release (`passync.app`) directly into `/Applications/passync.app`, stripping browser quarantine flags and preserving all your macOS Full Disk Access / Accessibility / Keychain permissions across updates:
```bash
curl -fsSL https://raw.githubusercontent.com/galaxous/passync/main/scripts/update.sh | bash
```
*(Once installed, you can also update anytime with 1 click directly from the Menu Bar icon: **`Check & Install Latest GitHub Release... (⌘U)`**)*

### Option 2: First-Time macOS Permission Setup (For 0-Click Direct Chrome SQLite Reading)
`passync` supports **two modes** for reading Google Chrome passwords:
1. **Zero-Permission RAM Disk CSV Mode:** Click **`Mount Ephemeral RAM Disk`** in `passync` and export your Apple Passwords and Chrome CSVs into `/Volumes/PassyncRAM`. `passync` auto-detects both files in RAM without needing any macOS privacy toggles.
2. **0-Click Direct Chrome SQLite Mode:** To let `passync` read `~/Library/Application Support/Google/Chrome/Default/Login Data` directly in the background without exporting CSVs:
   - Make sure you run `passync` from **`/Applications/passync.app`** (do **not** launch it directly from inside the mounted `.dmg` window).
   - Open **System Settings → Privacy & Security → Full Disk Access**, click **`+`**, and add **`/Applications/passync.app`**.
   - Click **`Analyze 3-Way Diff`** in `passync`. When macOS prompts *"passync would like to access data from other apps"*, click **"Allow"**, and when Keychain prompts for `"Chrome Safe Storage"`, click **"Always Allow"**.
   - Because all releases (`v0.4.0+`) are signed with a persistent **`Passync Developer`** X.509 certificate in GitHub Actions, your permissions are permanently preserved across future version updates!
   - *(Troubleshooting: If you accidentally clicked "Don't Allow" on the macOS App Data prompt, reset the prompt with: `tccutil reset SystemPolicyAppData com.galaxous.passync && tccutil reset SystemPolicyAppDataDetailed com.galaxous.passync`)*

### Prerequisites (Building from Source)
- macOS 13+ (Ventura, Sonoma, Sequoia, or newer)
- Rust toolchain (`cargo`, `rustc`)
- Node.js 20+ (for building the Tauri frontend in `ui/`)

### Run Tests
```bash
cargo test --workspace
```

### Run CLI
```bash
# Inspect Chrome profiles & live diff status
cargo run -p passync-cli -- status

# Run interactive 3-way diff with ephemeral RAM disk
cargo run -p passync-cli -- sync
```

### Run Menu Bar App
```bash
cd ui && npm install && npm run build
cargo run -p passync-app
```

### Build Signed Drag-and-Drop macOS `.dmg` Installer
```bash
# 1. Default (Ad-Hoc / Self-Signed Hardened Runtime):
# Builds release passync.app, signs with com.galaxous.passync identifier,
# and creates target/release/bundle/dmg/passync_0.1.0_arm64.dmg (with /Applications symlink)
./scripts/build-dmg.sh

# 2. When you open an Apple Developer Account (Code Signing Only):
# List your installed certificates first:
security find-identity -v -p codesigning

# Build & sign with your Developer ID Application certificate:
CODESIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" ./scripts/build-dmg.sh

# 3. Full Apple Developer Signing + Gatekeeper Notarization & Stapling:
CODESIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" \
APPLE_ID="your-apple-id@example.com" \
APPLE_TEAM_ID="YOURTEAMID" \
APPLE_APP_SPECIFIC_PASSWORD="xxxx-xxxx-xxxx-xxxx" \
./scripts/build-dmg.sh
```

> **Note for External Users Downloading from GitHub Releases (Ad-Hoc Signed Builds):**
> If installing a build downloaded from the internet that is not notarized with a paid Apple Developer account, remove the browser download quarantine flag once after dragging `passync.app` to `/Applications`:
> ```bash
> xattr -cr /Applications/passync.app
> ```

---

## Roadmap & Future Providers
`passync` **v1.0.0** focuses on making **iCloud Passwords ↔ Google Chrome** synchronization rock-solid. For upcoming providers (**Bitwarden/Vaultwarden, Firefox, 1Password, KeePassXC, Proton Pass**) and contributor guidelines using the [`PasswordProvider`](crates/passync-core/src/provider.rs) trait, see [ROADMAP.md](ROADMAP.md).

## License
MIT
