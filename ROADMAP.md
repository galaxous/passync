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

- [ ] **Bitwarden / Vaultwarden (`BitwardenProvider`)**
  - Support both `bw` CLI (`bw export --format json` / `bw sync`) and Bitwarden JSON/CSV exports on `/Volumes/PassyncRAM`.
  - Native `supports_native_totp: true` (maps Bitwarden `login.totp` directly to `CredentialEntry::otp_auth`).
  - Supports self-hosted Vaultwarden instances seamlessly.
- [ ] **Mozilla Firefox (`FirefoxProvider`)**
  - Read `~/Library/Application Support/Firefox/Profiles/*/logins.json` and decrypt via NSS `key4.db` (or RAM-disk CSV export).
- [x] **Brave / Arc / Edge / Vivaldi (Chromium Family)**
  - Parameterized `ChromeProvider` with `ChromiumBrowser` (`Chrome`, `Brave`, `Arc`, `Edge`, `Vivaldi`) including automatic installed browser discovery, per-browser `Safe Storage` Keychain decryption, and UI browser switcher (`v1.2.0`).

---

## v1.2 — Commercial & Offline Vault Providers (TODO)

- [ ] **1Password (`OnePasswordProvider`)**
  - Integrate via official `op` CLI (`op item list` / `op item get`) or `.1pux` export format.
- [ ] **KeePassXC (`KeePassXCProvider`)**
  - Direct encrypted `.kdbx` vault read/write using the Rust `keepass` crate (zero CSV needed, native TOTP & group/folder mapping).
- [ ] **Proton Pass (`ProtonPassProvider`)**
  - Support Proton Pass JSON / CSV export/import formats with native TOTP preservation.

---

## v1.3 — Official Apple Notarization, Homebrew Tap & Auditing (TODO)

- [ ] **Apple Developer ID Notarization (`xcrun notarytool`)**
  - Once an Apple Developer Program account is active, add `APPLE_ID`, `APPLE_TEAM_ID`, and `APPLE_APP_SPECIFIC_PASSWORD` to GitHub Secrets (`scripts/build-dmg.sh` already supports automated notarization & stapling!).
- [ ] **Homebrew Cask Tap (`galaxous/homebrew-tap`)**
  - Publish a Homebrew Cask formula so users can install via `brew install --cask galaxous/tap/passync`.
- [ ] **Passkey & Password Hygiene Audit View**
  - Flag reused passwords across different domains and weak passwords strictly in memory (using keyed hashes, never logging plaintext).
- [ ] **Cross-Platform Support (Linux / Windows)**
  - Linux `tmpfs` (`/dev/shm`) + Secret Service (`libsecret`) and Windows DPAPI + Chrome `Login Data` support.

---

## Contributing a New Provider

1. Implement the [`PasswordProvider`](crates/passync-core/src/provider.rs) trait in `crates/passync-core/src/<your_provider>.rs`.
2. Ensure all sensitive strings (`password`, `notes`, `otp_auth`) are wrapped in `zeroize::Zeroizing` or `CredentialEntry`.
3. Never write unencrypted credentials to physical disk; use `/Volumes/PassyncRAM` (`EphemeralRamDisk`) or in-memory streams.
4. Add unit + round-trip integration tests in `crates/passync-core/tests/integration_tests.rs`.
