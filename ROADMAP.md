# `passync` Roadmap & Contributor Reference

`passync` **v1.0.0** is intentionally focused on making **Apple Passwords (iCloud Keychain) ↔ Google Password Manager (Chrome)** synchronization rock-solid, zero-disk-plaintext, and effortless on macOS.

This document serves as a reference and TODO list for both maintainers and open-source contributors looking to extend `passync` with additional password managers, platforms, and distribution channels.

---

## v1.0.0 — iCloud Passwords ↔ Google Chrome (Current Focus)
- [x] Zero-Disk-Plaintext ephemeral macOS RAM disk (`/Volumes/PassyncRAM` via `hdiutil ram://`, `chmod 700`, zeroized on drop)
- [x] Zero-Knowledge `state.sqlite` storing only keyed `BLAKE3` hashes (`key_hash`, `password_hash`, `metadata_hash`) with key in macOS Keychain
- [x] Full 12-case 3-Way Merge Engine (additions, one-sided updates, one-sided deletions, and 4 conflict types)
- [x] Lossless `OTPAuth` (TOTP 2FA) & Notes preservation across round-trips (`[passync-otp:...]`)
- [x] Dual Chrome read mode: Zero-permission RAM-disk CSV auto-detection + Direct SQLite (`Login Data` / `Login Data For Account`) & `Chrome Safe Storage` Keychain decryption
- [x] P0 Safety Hardening:
  - [x] Two-Phase Baseline Commit (`Stage Delta CSVs → Import → Confirm & Commit Baseline`)
  - [x] Empty-Side Safeguard (prevents accidental mass deletion when one side loads 0 entries)
  - [x] Duplicate `(host, port, username)` detection & inspection banner
  - [x] RAM-only / immutable read-only Chrome SQLite snapshot reading (zero SSD temp copies)
  - [x] Automatic mode-`0600` Chrome SQLite backup before Direct SQLite Deletion (rotates last 5 backups)
- [x] P1 Guided 4-Step UX & Live Automation:
  - [x] 4-step guided progress bar with live `RamDiskWatcher` (`FSEvents`) CSV auto-detection
  - [x] Per-row approve/skip checkboxes, instant search, and bulk conflict resolution (`Prefer All iCloud` / `Prefer All Chrome`)
  - [x] Human-readable Chrome profile display names parsed from `Local State`
  - [x] Tailscale-style macOS Menu Bar tray icon, dropdown, background GitHub Release update checker, and 1-click updater (`⌘U`)
- [x] Extensible `PasswordProvider` trait (`crates/passync-core/src/provider.rs`)

---

## v1.1 — Additional Browser & Open-Source Vault Providers (TODO)

Contributors can implement `passync_core::PasswordProvider` in `crates/passync-core/src/<provider>.rs`:

- [x] **Bitwarden / Vaultwarden (`BitwardenProvider`)**
  - Implemented `BitwardenProvider` in `crates/passync-core/src/bitwarden.rs` supporting both Bitwarden/Vaultwarden JSON & CSV exports with native TOTP (`login.totp` / `login_totp`) preservation (`v1.3.0`).
- [x] **Mozilla Firefox (`FirefoxProvider`)**
  - Implemented `FirefoxProvider` in `crates/passync-core/src/firefox.rs` with Firefox CSV round-trip and macOS profile directory discovery (`v1.4.0`).
- [x] **Brave / Arc / Edge / Vivaldi (Chromium Family)**
  - Parameterized `ChromeProvider` with `ChromiumBrowser` (`Chrome`, `Brave`, `Arc`, `Edge`, `Vivaldi`) including automatic installed browser discovery, per-browser `Safe Storage` Keychain decryption, and UI browser switcher (`v1.2.0`).

---

## v1.2 — Commercial & Offline Vault Providers (TODO)

- [x] **1Password (`OnePasswordProvider`)**
  - Implemented `OnePasswordProvider` in `crates/passync-core/src/onepassword.rs` supporting 1Password CSV format with native TOTP preservation (`v1.4.0`).
- [x] **KeePassXC (`KeePassXCProvider`)**
  - Implemented `KeePassXCProvider` in `crates/passync-core/src/keepassxc.rs` supporting KeePassXC CSV format with native TOTP & group preservation (`v1.5.0`).
- [x] **Proton Pass (`ProtonPassProvider`)**
  - Implemented `ProtonPassProvider` in `crates/passync-core/src/proton.rs` supporting Proton Pass CSV format with native TOTP & email/username preservation (`v1.4.0`).

---

## v1.3 — Official Apple Notarization, Homebrew Tap & Auditing (TODO)

- [ ] **Apple Developer ID Notarization (`xcrun notarytool`)**
  - Once an Apple Developer Program account is active, add `APPLE_ID`, `APPLE_TEAM_ID`, and `APPLE_APP_SPECIFIC_PASSWORD` to GitHub Secrets (`scripts/build-dmg.sh` already supports automated notarization & stapling!).
- [x] **Homebrew Cask Formula (`packaging/homebrew/passync.rb`)**
  - Added ready-to-publish Homebrew Cask formula in `packaging/homebrew/passync.rb` for `brew install --cask galaxous/tap/passync` (`v1.5.0`).
- [x] **Passkey & Password Hygiene Audit View**
  - Implemented in-memory `PasswordHygieneAuditor` (ephemeral keyed BLAKE3 reuse detection + weak password scoring, never logging plaintext) and live **Hygiene Audit** tab in the UI (`v1.3.0`).
- [x] **Cross-Platform Foundation (Linux `tmpfs` & Multi-OS Chromium Paths)**
  - Added Linux `/dev/shm` `tmpfs` ephemeral RAM workspace (`chmod 700`, zeroized on drop) and Linux/Windows Chromium user-data path resolution (`v1.6.0`).

---

## Contributing a New Provider

1. Implement the [`PasswordProvider`](crates/passync-core/src/provider.rs) trait in `crates/passync-core/src/<your_provider>.rs`.
2. Ensure all sensitive strings (`password`, `notes`, `otp_auth`) are wrapped in `zeroize::Zeroizing` or `CredentialEntry`.
3. Never write unencrypted credentials to physical disk; use `/Volumes/PassyncRAM` (`EphemeralRamDisk`) or in-memory streams.
4. Add unit + round-trip integration tests in `crates/passync-core/tests/integration_tests.rs`.
