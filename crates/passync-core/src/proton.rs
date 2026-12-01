use crate::model::{CredentialEntry, ProviderSource};
use crate::provider::{PasswordProvider, ProviderCapabilities};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

/// Proton Pass CSV Row Format:
/// `name,url,email,username,password,note,totp,vault`
#[derive(Debug, Serialize, Deserialize)]
struct ProtonPassCsvRow {
    #[serde(default)]
    name: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    totp: String,
    #[serde(default)]
    vault: String,
}

/// Proton Pass vault provider supporting CSV exports with native TOTP preservation.
pub struct ProtonPassProvider;

impl ProtonPassProvider {
    pub fn read_csv_from_reader<R: Read>(reader: R) -> Result<Vec<CredentialEntry>> {
        let mut csv_reader = csv::ReaderBuilder::new()
            .flexible(true)
            .trim(csv::Trim::None)
            .from_reader(reader);

        let mut entries = Vec::new();
        for result in csv_reader.deserialize::<ProtonPassCsvRow>() {
            let row = result.context("Failed to deserialize Proton Pass CSV row")?;
            let effective_user = if !row.username.trim().is_empty() {
                row.username
            } else {
                row.email
            };
            if row.url.trim().is_empty() && effective_user.trim().is_empty() {
                continue;
            }
            entries.push(CredentialEntry::new(
                row.name,
                row.url,
                effective_user,
                row.password,
                row.note,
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
            let is_email = entry.username.contains('@');
            let row = ProtonPassCsvRow {
                name: entry.title.clone(),
                url: entry.url.clone(),
                email: if is_email {
                    entry.username.clone()
                } else {
                    String::new()
                },
                username: entry.username.clone(),
                password: entry.password().to_string(),
                note: entry.notes().to_string(),
                totp: entry.otp_auth().unwrap_or("").to_string(),
                vault: "Personal".to_string(),
            };
            csv_writer
                .serialize(row)
                .context("Failed to serialize Proton Pass CSV row")?;
        }
        csv_writer.flush()?;
        Ok(())
    }

    pub fn read_csv_file(path: &Path) -> Result<Vec<CredentialEntry>> {
        let raw_bytes = Zeroizing::new(
            std::fs::read(path)
                .with_context(|| format!("Failed to read Proton Pass CSV at {:?}", path))?,
        );
        Self::read_csv_from_reader(raw_bytes.as_slice())
    }

    pub fn write_csv_file(path: &Path, entries: &[CredentialEntry]) -> Result<()> {
        let mut buf = Zeroizing::new(Vec::with_capacity(entries.len() * 128));
        Self::write_csv_to_writer(&mut *buf, entries)?;
        std::fs::write(path, buf.as_slice())
            .with_context(|| format!("Failed to write Proton Pass CSV to {:?}", path))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

impl PasswordProvider for ProtonPassProvider {
    fn id(&self) -> &'static str {
        "proton-pass"
    }

    fn display_name(&self) -> &'static str {
        "Proton Pass"
    }

    fn source(&self) -> ProviderSource {
        ProviderSource::Chrome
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

    fn deep_link(&self, _domain: Option<&str>) -> String {
        "https://pass.proton.me/".to_string()
    }
}
