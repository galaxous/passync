use crate::model::{CredentialEntry, ProviderSource};
use crate::provider::{PasswordProvider, ProviderCapabilities};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Mozilla Firefox CSV Row Format:
/// `url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged`
#[derive(Debug, Serialize, Deserialize)]
struct FirefoxCsvRow {
    #[serde(default)]
    url: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(rename = "httpRealm", default)]
    http_realm: String,
    #[serde(rename = "formActionOrigin", default)]
    form_action_origin: String,
    #[serde(default)]
    guid: String,
    #[serde(rename = "timeCreated", default)]
    time_created: String,
    #[serde(rename = "timeLastUsed", default)]
    time_last_used: String,
    #[serde(rename = "timePasswordChanged", default)]
    time_password_changed: String,
}

/// Mozilla Firefox Password Manager provider (CSV + macOS profile discovery).
pub struct FirefoxProvider;

impl FirefoxProvider {
    /// Discovers Firefox profile directories under `~/Library/Application Support/Firefox/Profiles/`.
    pub fn discover_profile_dirs() -> Vec<PathBuf> {
        let Some(home) = dirs::home_dir() else {
            return Vec::new();
        };
        let base = home
            .join("Library")
            .join("Application Support")
            .join("Firefox")
            .join("Profiles");
        let Ok(entries) = std::fs::read_dir(&base) else {
            return Vec::new();
        };
        let mut profiles: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir() && p.join("logins.json").exists())
            .collect();
        profiles.sort();
        profiles
    }

    pub fn read_csv_from_reader<R: Read>(reader: R) -> Result<Vec<CredentialEntry>> {
        let mut csv_reader = csv::ReaderBuilder::new()
            .flexible(true)
            .trim(csv::Trim::None)
            .from_reader(reader);

        let mut entries = Vec::new();
        for result in csv_reader.deserialize::<FirefoxCsvRow>() {
            let row = result.context("Failed to deserialize Firefox CSV row")?;
            if row.url.trim().is_empty() && row.username.trim().is_empty() {
                continue;
            }
            entries.push(CredentialEntry::new(
                "",
                row.url,
                row.username,
                row.password,
                "",
                None,
            ));
        }
        Ok(entries)
    }

    pub fn write_csv_to_writer<W: Write>(
        writer: W,
        entries: &[CredentialEntry],
    ) -> Result<()> {
        let mut csv_writer = csv::WriterBuilder::new().from_writer(writer);
        for entry in entries {
            let row = FirefoxCsvRow {
                url: entry.url.clone(),
                username: entry.username.clone(),
                password: entry.password().to_string(),
                http_realm: String::new(),
                form_action_origin: entry.url.clone(),
                guid: String::new(),
                time_created: String::new(),
                time_last_used: String::new(),
                time_password_changed: String::new(),
            };
            csv_writer
                .serialize(row)
                .context("Failed to serialize Firefox CSV row")?;
        }
        csv_writer.flush()?;
        Ok(())
    }

    pub fn read_csv_file(path: &Path) -> Result<Vec<CredentialEntry>> {
        let raw_bytes = Zeroizing::new(
            std::fs::read(path)
                .with_context(|| format!("Failed to read Firefox CSV at {:?}", path))?,
        );
        Self::read_csv_from_reader(raw_bytes.as_slice())
    }

    pub fn write_csv_file(path: &Path, entries: &[CredentialEntry]) -> Result<()> {
        let mut buf = Zeroizing::new(Vec::with_capacity(entries.len() * 128));
        Self::write_csv_to_writer(&mut *buf, entries)?;
        std::fs::write(path, buf.as_slice())
            .with_context(|| format!("Failed to write Firefox CSV to {:?}", path))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

impl PasswordProvider for FirefoxProvider {
    fn id(&self) -> &'static str {
        "firefox"
    }

    fn display_name(&self) -> &'static str {
        "Mozilla Firefox"
    }

    fn source(&self) -> ProviderSource {
        ProviderSource::Chrome
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            supports_direct_read: false,
            supports_direct_delete: false,
            supports_native_totp: false,
            supports_deep_link: true,
        }
    }

    fn read_csv(&self, path: &Path) -> Result<Vec<CredentialEntry>> {
        Self::read_csv_file(path)
    }

    fn write_csv(&self, path: &Path, entries: &[CredentialEntry]) -> Result<()> {
        Self::write_csv_file(path, entries)
    }

    fn deep_link(&self, _domain: Option<&str>) -> String {
        "about:logins".to_string()
    }
}
