<p align="center">
  <img src="assets/brand/passync-logo-master.png" width="116" height="116" alt="passync Dual-Vault Bridge Logo" />
</p>

<h1 align="center">passync</h1>

<p align="center">
  <strong>Zero-Disk-Plaintext, 3-Way Password Manager Synchronizer, Migrator &amp; Hygiene Auditor for macOS</strong><br/>
  <code>iCloud Passwords</code> ↔ <code>Chrome / Brave / Arc / Edge / Vivaldi</code> • <code>Bitwarden</code> • <code>Proton Pass</code> • <code>1Password</code> • <code>KeePassXC</code> • <code>Firefox</code>
</p>

<p align="center">
  <a href="https://github.com/galaxous/passync/releases/latest"><img src="https://img.shields.io/github/v/release/galaxous/passync?style=flat-square&color=10B981" alt="Latest Release" /></a>
  <img src="https://img.shields.io/badge/platform-macOS%2013%2B-1D4ED8?style=flat-square" alt="macOS 13+" />
  <img src="https://img.shields.io/badge/built%20with-Rust%20%2B%20Tauri%20v2-0E7490?style=flat-square" alt="Rust + Tauri v2" />
  <img src="https://img.shields.io/badge/license-MIT-64748B?style=flat-square" alt="MIT License" />
</p>

---

## Highlights (`v2.1.0`)

| Feature | How `passync` Does It |
| :--- | :--- |
| **Zero-Disk-Plaintext** | Ephemeral 16 MB HFS+ RAM disk (`/Volumes/PassyncRAM` on macOS, `/dev/shm` `tmpfs` on Linux) with `chmod 700` and automatic zeroization on drop. |
| **Zero-Knowledge Baseline** | `state.sqlite` stores **only keyed BLAKE3 hashes** (256-bit key in macOS Keychain) + zero-knowledge `sync_history` counts — zero domains, usernames, or passwords on SSD. |
| **1-Click Native Touch ID Bridge** | In-process Objective-C `AXUIElement` bridge (`macos/apple_passwords_bridge.m`) for 1-click Touch ID iCloud Passwords export, import, in-place update, and Menu Bar sync. |
| **Full Chromium Family** | Direct read-only SQLite + per-browser Keychain `Safe Storage` decryption for **Google Chrome, Brave, Arc, Microsoft Edge, and Vivaldi** (plus Linux `v11` / Windows DPAPI support). |
| **7-Provider Vault Migrator** | Lossless conversion (preserving `OTPAuth` 2FA/TOTP) between **Apple Passwords, Chrome, Bitwarden/Vaultwarden, Proton Pass, 1Password, KeePassXC, and Firefox**. |
| **Password Hygiene & HIBP Audit** | Strictly in-memory reused/weak password scoring + **Have I Been Pwned k-Anonymity** breach check (only the first 5 SHA-1 hash chars leave your Mac). |
| **Authenticated Cold Backups** | Single-file `.passync.enc` cold backups encrypted with **AES-256-CBC + PBKDF2 (210k iters) + keyed BLAKE3 MAC** (`passync backup` / `passync restore`). |

---

## Quick Install (macOS)

### Option 1: Homebrew Cask (Installs `passync.app` + `passync` CLI)
```bash
brew install --cask galaxous/tap/passync
```

### Option 2: One-Line Installer & Updater (Zero Quarantine, Preserves macOS Permissions)
```bash
curl -fsSL https://raw.githubusercontent.com/galaxous/passync/main/scripts/update.sh | bash
```
*(Once installed, update anytime in 1 click from the Menu Bar: **`Check & Install Latest GitHub Release... (⌘U)`**.)*

---

## Terminal CLI (`passync`)

Installing `passync` automatically exposes the signed `passync` binary in your `PATH`:

```bash
# Check macOS permissions (Full Disk Access, Baseline DB, Browsers)
passync doctor

# List all 7 built-in providers & discovered local browsers
passync providers

# Inspect zero-knowledge baseline status & Chrome profiles
passync status

# Run in-memory Password Hygiene Audit + HIBP k-Anonymity breach check
passync audit --browser chrome --profile Default --breach-check
passync audit --csv /Volumes/PassyncRAM/apple_export.csv --breach-check

# Convert between ANY of the 7 supported providers (lossless TOTP)
passync convert --from bitwarden --to apple -i /Volumes/PassyncRAM/bw.json -o /Volumes/PassyncRAM/apple.csv

# Create & restore authenticated AES-256 + BLAKE3 cold backups (.passync.enc)
passync backup --from apple -i /Volumes/PassyncRAM/apple.csv -o ~/Desktop/vault.passync.enc --passphrase "your-passphrase"
passync restore -i ~/Desktop/vault.passync.enc --to apple -o /Volumes/PassyncRAM/restored.csv --passphrase "your-passphrase"

# View zero-knowledge sync history timeline
passync history

# Interactive 3-way sync session inside /Volumes/PassyncRAM
passync sync
```

---

## Building from Source

### Prerequisites
- macOS 13+ (Ventura, Sonoma, Sequoia, or newer)
- Rust toolchain (`cargo`, `rustc`) & Node.js 20+

```bash
# Run all 18 unit & integration tests
cargo test --workspace

# Build signed passync.app (with embedded passync CLI) + drag-and-drop .dmg
./scripts/build-dmg.sh
```

---

## Brand & Design Assets
Official Figma-ready layered vector SVGs (`Dual-Vault Bridge`), monochrome Menu Bar template SVGs, and color tokens live in [`assets/brand/`](assets/brand/BRAND.md).

## Roadmap & License
See [ROADMAP.md](ROADMAP.md) for the full delivery history. Licensed under **MIT**.
