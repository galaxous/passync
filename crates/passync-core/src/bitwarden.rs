use crate::model::{CredentialEntry, ProviderSource};
use crate::provider::{PasswordProvider, ProviderCapabilities};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

/// Bitwarden / Vaultwarden CSV Row Format:
/// `folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp`
#[derive(Debug, Serialize, Deserialize)]
struct BitwardenCsvRow {
    #[serde(default)]
    folder: String,
    #[serde(default)]
    favorite: String,
    #[serde(rename = "type", default = "default_login_type")]
    item_type: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    notes: String,
    #[serde(default)]
    fields: String,
    #[serde(default)]
    reprompt: String,
    #[serde(default)]
    login_uri: String,
    #[serde(default)]
    login_username: String,
    #[serde(default)]
    login_password: String,
    #[serde(default)]
    login_totp: String,
}

fn default_login_type() -> String {
    "login".to_string()
}

#[derive(Debug, Serialize, Deserialize)]
struct BitwardenJsonExport {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    items: Vec<BitwardenJsonItem>,
}

#[derive(Debug, Serialize, Deserialize)]
struct BitwardenJsonItem {
    #[serde(rename = "type", default)]
    item_type: u8, // 1 = Login
    #[serde(default)]
    name: String,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    login: Option<BitwardenJsonLogin>,
}

#[derive(Debug, Serialize, Deserialize)]
struct BitwardenJsonLogin {
    #[serde(default)]
    uris: Vec<BitwardenJsonUri>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    totp: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct BitwardenJsonUri {
    #[serde(default)]
    uri: String,
}

/// Bitwarden / Vaultwarden vault provider supporting both unencrypted JSON and CSV exports
/// with native TOTP (`login.totp` / `login_totp`) preservation.
pub struct BitwardenProvider;

impl BitwardenProvider {
    /// Reads Bitwarden / Vaultwarden JSON export from a reader in memory.
    pub fn read_json_from_reader<R: Read>(reader: R) -> Result<Vec<CredentialEntry>> {
        let export: BitwardenJsonExport =
            serde_json::from_reader(reader).context("Failed to parse Bitwarden JSON export")?;
        if export.encrypted {
            anyhow::bail!(
                "Bitwarden JSON export is encrypted. Export an unencrypted JSON/CSV strictly onto /Volumes/PassyncRAM."
            );
        }

        let mut entries = Vec::new();
        for item in export.items {
            if item.item_type != 1 {
                continue;
            }
            let Some(login) = item.login else { continue };
            let url = login
                .uris
                .into_iter()
                .map(|u| u.uri)
                .find(|u| !u.trim().is_empty())
                .unwrap_or_default();
            let username = login.username.unwrap_or_default();
            let password = login.password.unwrap_or_default();
            if url.trim().is_empty() && username.trim().is_empty() {
                continue;
            }
            entries.push(CredentialEntry::new(
                item.name,
                url,
                username,
                password,
                item.notes.unwrap_or_default(),
                login.totp.filter(|s| !s.trim().is_empty()),
            ));
        }
        Ok(entries)
    }

    /// Writes entries into Bitwarden / Vaultwarden unencrypted JSON format with native TOTP.
    pub fn write_json_to_writer<W: Write>(
        writer: W,
        entries: &[CredentialEntry],
    ) -> Result<()> {
        let items: Vec<BitwardenJsonItem> = entries
            .iter()
            .map(|e| BitwardenJsonItem {
                item_type: 1,
                name: e.title.clone(),
                notes: if e.notes().is_empty() {
                    None
                } else {
                    Some(e.notes().to_string())
                },
                login: Some(BitwardenJsonLogin {
                    uris: if e.url.is_empty() {
                        Vec::new()
                    } else {
                        vec![BitwardenJsonUri { uri: e.url.clone() }]
                    },
                    username: Some(e.username.clone()),
                    password: Some(e.password().to_string()),
                    totp: e.otp_auth().map(|s| s.to_string()),
                }),
            })
            .collect();

        let export = BitwardenJsonExport {
            encrypted: false,
            items,
        };
        serde_json::to_writer_pretty(writer, &export)
            .context("Failed to serialize Bitwarden JSON export")?;
        Ok(())
    }

    /// Reads Bitwarden / Vaultwarden CSV export from a reader in memory.
    pub fn read_csv_from_reader<R: Read>(reader: R) -> Result<Vec<CredentialEntry>> {
        let mut csv_reader = csv::ReaderBuilder::new()
            .flexible(true)
            .trim(csv::Trim::None)
            .from_reader(reader);

        let mut entries = Vec::new();
        for result in csv_reader.deserialize::<BitwardenCsvRow>() {
            let row = result.context("Failed to deserialize Bitwarden CSV row")?;
            if !row.item_type.eq_ignore_ascii_case("login") && !row.item_type.is_empty() {
                continue;
            }
            if row.login_uri.trim().is_empty() && row.login_username.trim().is_empty() {
                continue;
            }
            entries.push(CredentialEntry::new(
                row.name,
                row.login_uri,
                row.login_username,
                row.login_password,
                row.notes,
                if row.login_totp.trim().is_empty() {
                    None
                } else {
                    Some(row.login_totp)
                },
            ));
        }
        Ok(entries)
    }

    /// Writes entries into Bitwarden / Vaultwarden CSV format with native TOTP.
    pub fn write_csv_to_writer<W: Write>(
        writer: W,
        entries: &[CredentialEntry],
    ) -> Result<()> {
        let mut csv_writer = csv::WriterBuilder::new().from_writer(writer);
        for entry in entries {
            let row = BitwardenCsvRow {
                folder: String::new(),
                favorite: String::new(),
                item_type: "login".to_string(),
                name: entry.title.clone(),
                notes: entry.notes().to_string(),
                fields: String::new(),
                reprompt: String::new(),
                login_uri: entry.url.clone(),
                login_username: entry.username.clone(),
                login_password: entry.password().to_string(),
                login_totp: entry.otp_auth().unwrap_or("").to_string(),
            };
            csv_writer
                .serialize(row)
                .context("Failed to serialize Bitwarden CSV row")?;
        }
        csv_writer.flush()?;
        Ok(())
    }

    /// Auto-detects JSON vs CSV based on file extension or leading `{` byte.
    pub fn read_file(path: &Path) -> Result<Vec<CredentialEntry>> {
        let raw_bytes = Zeroizing::new(
            std::fs::read(path)
                .with_context(|| format!("Failed to read Bitwarden export at {:?}", path))?,
        );
        let trimmed = raw_bytes
            .iter()
            .copied()
            .find(|b| !b.is_ascii_whitespace());
        if trimmed == Some(b'{') {
            Self::read_json_from_reader(raw_bytes.as_slice())
        } else {
            Self::read_csv_from_reader(raw_bytes.as_slice())
        }
    }

    pub fn write_csv_file(path: &Path, entries: &[CredentialEntry]) -> Result<()> {
        let mut buf = Zeroizing::new(Vec::with_capacity(entries.len() * 128));
        Self::write_csv_to_writer(&mut *buf, entries)?;
        std::fs::write(path, buf.as_slice())
            .with_context(|| format!("Failed to write Bitwarden CSV to {:?}", path))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

impl PasswordProvider for BitwardenProvider {
    fn id(&self) -> &'static str {
        "bitwarden"
    }

    fn display_name(&self) -> &'static str {
        "Bitwarden / Vaultwarden"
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
        Self::read_file(path)
    }

    fn write_csv(&self, path: &Path, entries: &[CredentialEntry]) -> Result<()> {
        Self::write_csv_file(path, entries)
    }

    fn deep_link(&self, _domain: Option<&str>) -> String {
        "https://vault.bitwarden.com/#/vault".to_string()
    }
}
