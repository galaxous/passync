use serde::{Deserialize, Serialize};
use std::fmt;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Marker tag embedded inside Chrome notes so Apple Passwords OTPAuth URIs survive
/// an Apple -> Chrome -> Apple round-trip without being lost by Google Password Manager.
pub const PASSYNC_OTP_TAG_PREFIX: &str = "[passync-otp:";
pub const PASSYNC_OTP_TAG_SUFFIX: &str = "]";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderSource {
    Apple,
    Chrome,
}

/// Canonical normalized identifier for matching an account across Apple Passwords and Chrome.
/// Preserves host (stripping leading `www.`), optional non-default port, and username.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EntryKey {
    pub host: String,
    pub port: Option<u16>,
    pub username: String,
}

impl EntryKey {
    pub fn from_url_and_username(raw_url: &str, username: &str) -> Self {
        let trimmed_url = raw_url.trim();
        let normalized_username = username.trim().to_string();

        let candidate = if trimmed_url.contains("://") {
            trimmed_url.to_string()
        } else {
            format!("https://{}", trimmed_url)
        };

        if let Ok(parsed) = Url::parse(&candidate) {
            let raw_host = parsed.host_str().unwrap_or(trimmed_url).to_ascii_lowercase();
            let host = raw_host
                .strip_prefix("www.")
                .unwrap_or(&raw_host)
                .to_string();
            let port = parsed.port();
            Self {
                host,
                port,
                username: normalized_username,
            }
        } else {
            let lowered = trimmed_url.to_ascii_lowercase();
            let host = lowered
                .strip_prefix("www.")
                .unwrap_or(&lowered)
                .split('/')
                .next()
                .unwrap_or(&lowered)
                .to_string();
            Self {
                host,
                port: None,
                username: normalized_username,
            }
        }
    }

    /// Canonical string representation used purely for keyed BLAKE3 hashing.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let port_str = self
            .port
            .map(|p| format!(":{}", p))
            .unwrap_or_default();
        format!("{}{}\0{}", self.host, port_str, self.username).into_bytes()
    }

    pub fn display_domain(&self) -> String {
        match self.port {
            Some(p) => format!("{}:{}", self.host, p),
            None => self.host.clone(),
        }
    }
}

impl fmt::Display for EntryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.display_domain(), self.username)
    }
}

/// An in-memory credential record whose sensitive secret fields are automatically
/// overwritten with zeroes in RAM when dropped.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CredentialEntry {
    #[zeroize(skip)]
    pub key: EntryKey,
    pub title: String,
    pub url: String,
    pub username: String,
    password: String,
    notes: String,
    otp_auth: Option<String>,
}

impl CredentialEntry {
    pub fn new(
        title: impl Into<String>,
        url: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
        notes: impl Into<String>,
        otp_auth: Option<String>,
    ) -> Self {
        let url_str = url.into();
        let username_str = username.into();
        let raw_notes = notes.into();

        let (cleaned_notes, extracted_otp) = Self::extract_embedded_otp(&raw_notes);
        let final_otp = otp_auth
            .filter(|s| !s.trim().is_empty())
            .or(extracted_otp);

        let key = EntryKey::from_url_and_username(&url_str, &username_str);
        let title_str = {
            let t = title.into();
            if t.trim().is_empty() {
                key.display_domain()
            } else {
                t
            }
        };

        Self {
            key,
            title: title_str,
            url: if url_str.contains("://") {
                url_str
            } else {
                format!("https://{}", url_str)
            },
            username: username_str,
            password: password.into(),
            notes: cleaned_notes,
            otp_auth: final_otp,
        }
    }

    pub fn password(&self) -> &str {
        &self.password
    }

    pub fn notes(&self) -> &str {
        &self.notes
    }

    pub fn otp_auth(&self) -> Option<&str> {
        self.otp_auth.as_deref()
    }

    /// Formats the note for Chrome export/storage so any TOTP URI is preserved idempotently
    /// without duplicating notes across sync cycles.
    pub fn chrome_formatted_notes(&self) -> Zeroizing<String> {
        let base_note = self.notes.trim();
        match &self.otp_auth {
            Some(otp) if !otp.trim().is_empty() => {
                let tag = format!("{}{}{}", PASSYNC_OTP_TAG_PREFIX, otp.trim(), PASSYNC_OTP_TAG_SUFFIX);
                if base_note.is_empty() {
                    Zeroizing::new(tag)
                } else {
                    Zeroizing::new(format!("{}\n{}", base_note, tag))
                }
            }
            _ => Zeroizing::new(base_note.to_string()),
        }
    }

    /// Extracts an embedded `[passync-otp:otpauth://...]` tag from a Chrome note if present,
    /// returning `(clean_note, Option<otp_auth>)`.
    pub fn extract_embedded_otp(raw_note: &str) -> (String, Option<String>) {
        if let Some(start_idx) = raw_note.find(PASSYNC_OTP_TAG_PREFIX) {
            let after_prefix = &raw_note[start_idx + PASSYNC_OTP_TAG_PREFIX.len()..];
            if let Some(end_offset) = after_prefix.find(PASSYNC_OTP_TAG_SUFFIX) {
                let otp_value = after_prefix[..end_offset].trim().to_string();
                let before = raw_note[..start_idx].trim_end();
                let after = after_prefix[end_offset + PASSYNC_OTP_TAG_SUFFIX.len()..].trim_start();
                let combined = match (before.is_empty(), after.is_empty()) {
                    (true, true) => String::new(),
                    (false, true) => before.to_string(),
                    (true, false) => after.to_string(),
                    (false, false) => format!("{}\n{}", before, after),
                };
                return (
                    combined,
                    if otp_value.is_empty() {
                        None
                    } else {
                        Some(otp_value)
                    },
                );
            }
        }
        (raw_note.trim().to_string(), None)
    }

    /// Semantic equality check between two entries (password, cleaned notes, and TOTP).
    pub fn content_equals(&self, other: &Self) -> bool {
        self.password == other.password
            && self.notes.trim() == other.notes.trim()
            && self.otp_auth.as_deref().map(str::trim) == other.otp_auth.as_deref().map(str::trim)
    }

    /// Checks whether the other entry matches everything except `otp_auth` (for example,
    /// when Chrome did not originally have the TOTP secret that Apple has, or when we merge them).
    pub fn merge_metadata_from(&self, fallback: &Self) -> Self {
        Self::new(
            if self.title.trim().is_empty() {
                &fallback.title
            } else {
                &self.title
            },
            &self.url,
            &self.username,
            &self.password,
            if self.notes.trim().is_empty() {
                &fallback.notes
            } else {
                &self.notes
            },
            self.otp_auth.clone().or_else(|| fallback.otp_auth.clone()),
        )
    }
}

impl fmt::Debug for CredentialEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialEntry")
            .field("key", &self.key)
            .field("title", &self.title)
            .field("url", &self.url)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("has_notes", &!self.notes.is_empty())
            .field("has_otp", &self.otp_auth.is_some())
            .finish()
    }
}

impl PartialEq for CredentialEntry {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && self.content_equals(other)
    }
}

impl Eq for CredentialEntry {}
