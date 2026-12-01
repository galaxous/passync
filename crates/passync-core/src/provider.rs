use crate::model::{CredentialEntry, ProviderSource};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Declares the capabilities of a password manager adapter.
///
/// Used by `passync` to decide which operations (direct DB reading, direct deletion,
/// native TOTP preservation, deep-link guidance) are supported by each provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderCapabilities {
    /// Can read credentials directly without a manual CSV export (e.g., Chrome SQLite + Keychain).
    pub supports_direct_read: bool,
    /// Can delete credentials directly without manual UI steps.
    pub supports_direct_delete: bool,
    /// Natively stores `otpauth://` TOTP secrets in its export/import schema.
    pub supports_native_totp: bool,
    /// Supports opening a deep-link URL directly to a search query for a domain.
    pub supports_deep_link: bool,
}

/// Extensible adapter trait for password manager backends.
///
/// ## Implemented in v1.0.0
/// - [`crate::ApplePasswordsProvider`] (Apple Passwords / iCloud Keychain)
/// - [`crate::ChromeProvider`] (Google Password Manager / Chrome)
///
/// ## Roadmap / Contributor TODOs (v1.1+)
/// See `ROADMAP.md` for implementation notes on upcoming adapters:
/// - TODO(v1.1): `BitwardenProvider` (`bw` CLI JSON export/import + Vaultwarden self-hosted)
/// - TODO(v1.1): `FirefoxProvider` (`logins.json` + NSS `key4.db` decryption)
/// - TODO(v1.2): `OnePasswordProvider` (`op` CLI / `.1pux` archive)
/// - TODO(v1.2): `KeePassXCProvider` (`.kdbx` vault via `keepass` crate)
/// - TODO(v1.2): `ProtonPassProvider` (Proton Pass encrypted JSON / CSV)
pub trait PasswordProvider {
    fn id(&self) -> &'static str;
    fn display_name(&self) -> &'static str;
    fn source(&self) -> ProviderSource;
    fn capabilities(&self) -> ProviderCapabilities;

    /// Reads credentials from a CSV export file (ideally hosted on `/Volumes/PassyncRAM`).
    fn read_csv(&self, path: &Path) -> Result<Vec<CredentialEntry>>;

    /// Writes a delta import CSV file (ideally hosted on `/Volumes/PassyncRAM`).
    fn write_csv(&self, path: &Path, entries: &[CredentialEntry]) -> Result<()>;

    /// Returns a deep-link URL to inspect or manually remove a domain in the target app.
    fn deep_link(&self, domain: Option<&str>) -> String;
}

/// Resolves a provider ID string (`apple`, `chrome`, `bitwarden`, `proton`, `1password`, `keepassxc`, `firefox`)
/// into a boxed `PasswordProvider` instance.
pub fn resolve_provider(id: &str) -> anyhow::Result<Box<dyn PasswordProvider>> {
    match id.trim().to_ascii_lowercase().as_str() {
        "apple" | "apple-passwords" | "icloud" => Ok(Box::new(crate::ApplePasswordsProvider)),
        "chrome" | "google-chrome" | "brave" | "arc" | "edge" | "vivaldi" => {
            Ok(Box::new(crate::ChromeProvider))
        }
        "bitwarden" | "vaultwarden" => Ok(Box::new(crate::BitwardenProvider)),
        "proton" | "proton-pass" | "protonpass" => Ok(Box::new(crate::ProtonPassProvider)),
        "1password" | "onepassword" => Ok(Box::new(crate::OnePasswordProvider)),
        "keepassxc" | "keepass" => Ok(Box::new(crate::KeePassXCProvider)),
        "firefox" | "mozilla-firefox" => Ok(Box::new(crate::FirefoxProvider)),
        other => anyhow::bail!(
            "Unknown provider '{}'. Supported: apple, chrome, bitwarden, proton, 1password, keepassxc, firefox",
            other
        ),
    }
}

/// Converts a vault export file between ANY two of the 7 supported providers in memory
/// (losslessly preserving `OTPAuth` TOTP secrets and notes).
pub fn convert_vault_file(
    from_id: &str,
    to_id: &str,
    input_path: &Path,
    output_path: &Path,
) -> Result<usize> {
    let source = resolve_provider(from_id)?;
    let target = resolve_provider(to_id)?;
    let entries = source.read_csv(input_path)?;
    let count = entries.len();
    target.write_csv(output_path, &entries)?;
    Ok(count)
}
