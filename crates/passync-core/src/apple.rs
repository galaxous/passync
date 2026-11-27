use crate::model::{CredentialEntry, ProviderSource};
use crate::provider::{PasswordProvider, ProviderCapabilities};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

/// Apple Passwords CSV Row Format (macOS Sonoma / Sequoia / Passwords.app):
/// `Title,URL,Username,Password,Notes,OTPAuth`
#[derive(Debug, Serialize, Deserialize)]
struct AppleCsvRow {
    #[serde(rename = "Title", default)]
    title: String,
    #[serde(rename = "URL", default)]
    url: String,
    #[serde(rename = "Username", default)]
    username: String,
    #[serde(rename = "Password", default)]
    password: String,
    #[serde(rename = "Notes", default)]
    notes: String,
    #[serde(rename = "OTPAuth", default)]
    otp_auth: Option<String>,
}

pub struct ApplePasswordsProvider;

impl ApplePasswordsProvider {
    /// Parses Apple Passwords CSV content from a reader in memory.
    pub fn read_csv_from_reader<R: Read>(reader: R) -> Result<Vec<CredentialEntry>> {
        let mut csv_reader = csv::ReaderBuilder::new()
            .flexible(true)
            .trim(csv::Trim::None)
            .from_reader(reader);

        let mut entries = Vec::new();
        for result in csv_reader.deserialize::<AppleCsvRow>() {
            let row = result.context("Failed to deserialize Apple Passwords CSV row")?;
            if row.url.trim().is_empty() && row.username.trim().is_empty() {
                continue;
            }
            let entry = CredentialEntry::new(
                row.title,
                row.url,
                row.username,
                row.password,
                row.notes,
                row.otp_auth,
            );
            entries.push(entry);
        }
        Ok(entries)
    }

    /// Reads an Apple Passwords CSV file (preferably located on `/Volumes/PassyncRAM`).
    pub fn read_csv_file(path: &Path) -> Result<Vec<CredentialEntry>> {
        let raw_bytes = Zeroizing::new(
            std::fs::read(path)
                .with_context(|| format!("Failed to read Apple CSV at {:?}", path))?,
        );
        Self::read_csv_from_reader(raw_bytes.as_slice())
    }

    /// Serializes `CredentialEntry` items into Apple Passwords CSV format (`Title,URL,Username,Password,Notes,OTPAuth`).
    pub fn write_csv_to_writer<W: Write>(
        writer: W,
        entries: &[CredentialEntry],
    ) -> Result<()> {
        let mut csv_writer = csv::WriterBuilder::new().from_writer(writer);
        for entry in entries {
            let row = AppleCsvRow {
                title: entry.title.clone(),
                url: entry.url.clone(),
                username: entry.username.clone(),
                password: entry.password().to_string(),
                notes: entry.notes().to_string(),
                otp_auth: entry.otp_auth().map(|s| s.to_string()),
            };
            csv_writer
                .serialize(row)
                .context("Failed to serialize Apple Passwords CSV row")?;
        }
        csv_writer.flush()?;
        Ok(())
    }

    /// Writes an Apple Passwords import CSV file onto the ephemeral RAM disk.
    pub fn write_csv_file(path: &Path, entries: &[CredentialEntry]) -> Result<()> {
        let mut buf = Zeroizing::new(Vec::with_capacity(entries.len() * 128));
        Self::write_csv_to_writer(&mut *buf, entries)?;
        std::fs::write(path, buf.as_slice())
            .with_context(|| format!("Failed to write Apple import CSV to {:?}", path))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    /// Returns the macOS command / deep-link URI to open Apple Passwords.app.
    pub fn deep_link_url(_search_domain: Option<&str>) -> String {
        "x-apple.systempreferences:com.apple.Passwords-Settings.extension".to_string()
    }

    /// Launches Apple Passwords.app on macOS without requiring any Accessibility permissions.
    #[cfg(target_os = "macos")]
    pub fn open_passwords_app() -> Result<()> {
        // On macOS Sequoia (15+), Passwords.app is a standalone app; fallback to System Settings extension.
        let status = std::process::Command::new("open")
            .args(["-a", "Passwords"])
            .status();
        if status.map(|s| s.success()).unwrap_or(false) {
            return Ok(());
        }
        std::process::Command::new("open")
            .arg(Self::deep_link_url(None))
            .status()
            .context("Failed to launch Apple Passwords settings")?;
        Ok(())
    }
}

impl PasswordProvider for ApplePasswordsProvider {
    fn id(&self) -> &'static str {
        "apple-passwords"
    }

    fn display_name(&self) -> &'static str {
        "Apple Passwords (iCloud Keychain)"
    }

    fn source(&self) -> ProviderSource {
        ProviderSource::Apple
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            supports_direct_read: false,
            supports_direct_delete: false,
            supports_native_totp: true,
            supports_deep_link: true,
        }
    }

    fn read_csv(&self, path: &Path) -> Result<Vec<CredentialEntry>> {
        Self::read_csv_file(path)
    }

    fn write_csv(&self, path: &Path, entries: &[CredentialEntry]) -> Result<()> {
        Self::write_csv_file(path, entries)
    }

    fn deep_link(&self, domain: Option<&str>) -> String {
        Self::deep_link_url(domain)
    }
}
