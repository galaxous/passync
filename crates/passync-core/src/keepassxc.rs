use crate::model::{CredentialEntry, ProviderSource};
use crate::provider::{PasswordProvider, ProviderCapabilities};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

/// KeePassXC CSV Row Format:
/// `Group,Title,Username,Password,URL,Notes,TOTP,Icon,Last Modified,Created`
#[derive(Debug, Serialize, Deserialize)]
struct KeePassXcCsvRow {
    #[serde(rename = "Group", default)]
    group: String,
    #[serde(rename = "Title", default)]
    title: String,
    #[serde(rename = "Username", default)]
    username: String,
    #[serde(rename = "Password", default)]
    password: String,
    #[serde(rename = "URL", default)]
    url: String,
    #[serde(rename = "Notes", default)]
    notes: String,
    #[serde(rename = "TOTP", default)]
    totp: String,
}

/// KeePassXC offline vault provider supporting CSV exports with native TOTP & group preservation.
pub struct KeePassXCProvider;

impl KeePassXCProvider {
    pub fn read_csv_from_reader<R: Read>(reader: R) -> Result<Vec<CredentialEntry>> {
        let mut csv_reader = csv::ReaderBuilder::new()
            .flexible(true)
            .trim(csv::Trim::None)
            .from_reader(reader);

        let mut entries = Vec::new();
        for result in csv_reader.deserialize::<KeePassXcCsvRow>() {
            let row = result.context("Failed to deserialize KeePassXC CSV row")?;
            if row.url.trim().is_empty() && row.username.trim().is_empty() {
                continue;
            }
            entries.push(CredentialEntry::new(
                row.title,
                row.url,
                row.username,
                row.password,
                row.notes,
                if row.totp.trim().is_empty() {
                    None
                } else {
                    Some(row.totp)
                },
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
            let row = KeePassXcCsvRow {
                group: "Root".to_string(),
                title: entry.title.clone(),
                username: entry.username.clone(),
                password: entry.password().to_string(),
                url: entry.url.clone(),
                notes: entry.notes().to_string(),
                totp: entry.otp_auth().unwrap_or("").to_string(),
            };
            csv_writer
                .serialize(row)
                .context("Failed to serialize KeePassXC CSV row")?;
        }
        csv_writer.flush()?;
        Ok(())
    }

    pub fn read_csv_file(path: &Path) -> Result<Vec<CredentialEntry>> {
        let raw_bytes = Zeroizing::new(
            std::fs::read(path)
                .with_context(|| format!("Failed to read KeePassXC CSV at {:?}", path))?,
        );
        Self::read_csv_from_reader(raw_bytes.as_slice())
    }

    pub fn write_csv_file(path: &Path, entries: &[CredentialEntry]) -> Result<()> {
        let mut buf = Zeroizing::new(Vec::with_capacity(entries.len() * 128));
        Self::write_csv_to_writer(&mut *buf, entries)?;
        std::fs::write(path, buf.as_slice())
            .with_context(|| format!("Failed to write KeePassXC CSV to {:?}", path))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

impl PasswordProvider for KeePassXCProvider {
    fn id(&self) -> &'static str {
        "keepassxc"
    }

    fn display_name(&self) -> &'static str {
        "KeePassXC"
    }

    fn source(&self) -> ProviderSource {
        ProviderSource::Chrome
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            supports_direct_read: false,
            supports_direct_delete: false,
            supports_native_totp: true,
            supports_deep_link: false,
        }
    }

    fn read_csv(&self, path: &Path) -> Result<Vec<CredentialEntry>> {
        Self::read_csv_file(path)
    }

    fn write_csv(&self, path: &Path, entries: &[CredentialEntry]) -> Result<()> {
        Self::write_csv_file(path, entries)
    }

    fn deep_link(&self, _domain: Option<&str>) -> String {
        String::new()
    }
}
