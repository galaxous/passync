use crate::model::{CredentialEntry, EntryKey, ProviderSource};
use crate::provider::{PasswordProvider, ProviderCapabilities};
use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use pbkdf2::pbkdf2_hmac;
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;

pub const CHROME_SAFE_STORAGE_SERVICE: &str = "Chrome Safe Storage";
pub const CHROME_SAFE_STORAGE_ACCOUNT: &str = "Chrome";
pub const CHROME_PBKDF2_SALT: &[u8] = b"saltysalt";
pub const CHROME_PBKDF2_ITERATIONS: u32 = 1003;
pub const CHROME_LINUX_PBKDF2_ITERATIONS: u32 = 1;
pub const CHROME_LINUX_DEFAULT_SECRET: &[u8] = b"peanuts";
pub const CHROME_AES_IV: [u8; 16] = [b' '; 16];
pub const CHROME_V10_PREFIX: &[u8] = b"v10";
pub const CHROME_V11_PREFIX: &[u8] = b"v11";

/// Supported Chromium-family browsers on macOS (all share `Login Data` SQLite + `v10` AES-128-CBC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChromiumBrowser {
    Chrome,
    Brave,
    Arc,
    Edge,
    Vivaldi,
}

impl ChromiumBrowser {
    pub const fn all() -> &'static [ChromiumBrowser] {
        &[
            ChromiumBrowser::Chrome,
            ChromiumBrowser::Brave,
            ChromiumBrowser::Arc,
            ChromiumBrowser::Edge,
            ChromiumBrowser::Vivaldi,
        ]
    }

    pub const fn id(&self) -> &'static str {
        match self {
            ChromiumBrowser::Chrome => "chrome",
            ChromiumBrowser::Brave => "brave",
            ChromiumBrowser::Arc => "arc",
            ChromiumBrowser::Edge => "edge",
            ChromiumBrowser::Vivaldi => "vivaldi",
        }
    }

    pub fn from_id(id: &str) -> ChromiumBrowser {
        match id.trim().to_ascii_lowercase().as_str() {
            "brave" => ChromiumBrowser::Brave,
            "arc" => ChromiumBrowser::Arc,
            "edge" | "microsoft-edge" => ChromiumBrowser::Edge,
            "vivaldi" => ChromiumBrowser::Vivaldi,
            _ => ChromiumBrowser::Chrome,
        }
    }

    pub const fn display_name(&self) -> &'static str {
        match self {
            ChromiumBrowser::Chrome => "Google Chrome",
            ChromiumBrowser::Brave => "Brave",
            ChromiumBrowser::Arc => "Arc",
            ChromiumBrowser::Edge => "Microsoft Edge",
            ChromiumBrowser::Vivaldi => "Vivaldi",
        }
    }

    pub const fn macos_app_name(&self) -> &'static str {
        match self {
            ChromiumBrowser::Chrome => "Google Chrome",
            ChromiumBrowser::Brave => "Brave Browser",
            ChromiumBrowser::Arc => "Arc",
            ChromiumBrowser::Edge => "Microsoft Edge",
            ChromiumBrowser::Vivaldi => "Vivaldi",
        }
    }

    pub const fn keychain_service(&self) -> &'static str {
        match self {
            ChromiumBrowser::Chrome => "Chrome Safe Storage",
            ChromiumBrowser::Brave => "Brave Safe Storage",
            ChromiumBrowser::Arc => "Arc Safe Storage",
            ChromiumBrowser::Edge => "Microsoft Edge Safe Storage",
            ChromiumBrowser::Vivaldi => "Vivaldi Safe Storage",
        }
    }

    pub const fn keychain_account(&self) -> &'static str {
        match self {
            ChromiumBrowser::Chrome => "Chrome",
            ChromiumBrowser::Brave => "Brave",
            ChromiumBrowser::Arc => "Arc",
            ChromiumBrowser::Edge => "Microsoft Edge",
            ChromiumBrowser::Vivaldi => "Vivaldi",
        }
    }

    pub fn macos_user_data_dir(&self) -> Option<PathBuf> {
        let home = dirs::home_dir()?;
        #[cfg(target_os = "macos")]
        {
            let base = home.join("Library").join("Application Support");
            return Some(match self {
                ChromiumBrowser::Chrome => base.join("Google").join("Chrome"),
                ChromiumBrowser::Brave => base.join("BraveSoftware").join("Brave-Browser"),
                ChromiumBrowser::Arc => base.join("Arc").join("User Data"),
                ChromiumBrowser::Edge => base.join("Microsoft Edge"),
                ChromiumBrowser::Vivaldi => base.join("Vivaldi"),
            });
        }
        #[cfg(target_os = "linux")]
        {
            let base = home.join(".config");
            return Some(match self {
                ChromiumBrowser::Chrome => base.join("google-chrome"),
                ChromiumBrowser::Brave => base.join("BraveSoftware").join("Brave-Browser"),
                ChromiumBrowser::Arc => base.join("arc"),
                ChromiumBrowser::Edge => base.join("microsoft-edge"),
                ChromiumBrowser::Vivaldi => base.join("vivaldi"),
            });
        }
        #[cfg(target_os = "windows")]
        {
            let base = dirs::data_local_dir().unwrap_or(home);
            return Some(match self {
                ChromiumBrowser::Chrome => base.join("Google").join("Chrome").join("User Data"),
                ChromiumBrowser::Brave => base
                    .join("BraveSoftware")
                    .join("Brave-Browser")
                    .join("User Data"),
                ChromiumBrowser::Arc => base.join("Arc").join("User Data"),
                ChromiumBrowser::Edge => base.join("Microsoft").join("Edge").join("User Data"),
                ChromiumBrowser::Vivaldi => base.join("Vivaldi").join("User Data"),
            });
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            let _ = home;
            None
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChromeProfileInfo {
    pub profile_name: String,
    pub display_name: String,
    pub profile_dir: PathBuf,
    pub login_data_path: Option<PathBuf>,
    pub account_login_data_path: Option<PathBuf>,
}

/// Google Password Manager (Chrome) CSV Row Format:
/// `name,url,username,password,note`
#[derive(Debug, Serialize, Deserialize)]
struct ChromeCsvRow {
    #[serde(rename = "name", default)]
    name: String,
    #[serde(rename = "url", default)]
    url: String,
    #[serde(rename = "username", default)]
    username: String,
    #[serde(rename = "password", default)]
    password: String,
    #[serde(rename = "note", default)]
    note: String,
}

pub struct ChromeProvider;

impl ChromeProvider {
    /// Discovers all Google Chrome profiles on macOS under
    /// `~/Library/Application Support/Google/Chrome/`.
    pub fn discover_profiles() -> Vec<ChromeProfileInfo> {
        Self::discover_profiles_for_browser(ChromiumBrowser::Chrome)
    }

    /// Discovers all profiles for a specific Chromium-family browser on macOS
    /// (Google Chrome, Brave, Arc, Microsoft Edge, Vivaldi).
    pub fn discover_profiles_for_browser(browser: ChromiumBrowser) -> Vec<ChromeProfileInfo> {
        let Some(base_dir) = browser.macos_user_data_dir() else {
            return Vec::new();
        };
        Self::discover_profiles_in_dir(&base_dir)
    }

    /// Returns all Chromium-family browsers that have at least one discovered profile on this Mac.
    pub fn discover_installed_browsers() -> Vec<ChromiumBrowser> {
        let mut found = Vec::new();
        for &b in ChromiumBrowser::all() {
            if !Self::discover_profiles_for_browser(b).is_empty() {
                found.push(b);
            }
        }
        if found.is_empty() {
            found.push(ChromiumBrowser::Chrome);
        }
        found
    }

    pub fn discover_profiles_in_dir(chrome_base: &Path) -> Vec<ChromeProfileInfo> {
        let mut candidate_names: Vec<String> = Vec::new();

        // 1. Try standard directory listing first (works in tests or when parent dir listing is allowed)
        if let Ok(entries) = std::fs::read_dir(chrome_base) {
            for entry in entries.flatten() {
                let dir_name = entry.file_name().to_string_lossy().to_string();
                if (dir_name == "Default" || dir_name.starts_with("Profile "))
                    && !candidate_names.contains(&dir_name)
                {
                    candidate_names.push(dir_name);
                }
            }
        }

        // 2. Direct candidate probing (bypasses macOS Sequoia `read_dir` restriction on
        //    `~/Library/Application Support/Google/Chrome` without needing Full Disk Access!)
        if !candidate_names.iter().any(|n| n == "Default") {
            candidate_names.push("Default".to_string());
        }
        for i in 1..=20 {
            let p_name = format!("Profile {}", i);
            if !candidate_names.contains(&p_name) {
                candidate_names.push(p_name);
            }
        }

        let local_state_labels = Self::parse_local_state_profile_names(&chrome_base.join("Local State"));

        let mut profiles = Vec::new();
        for dir_name in candidate_names {
            let path = chrome_base.join(&dir_name);
            let login_data = path.join("Login Data");
            let account_login_data = path.join("Login Data For Account");
            let has_login = login_data.exists();
            let has_account = account_login_data.exists();
            if has_login || has_account {
                let display_name = local_state_labels
                    .get(&dir_name)
                    .cloned()
                    .unwrap_or_else(|| dir_name.clone());
                profiles.push(ChromeProfileInfo {
                    profile_name: dir_name,
                    display_name,
                    profile_dir: path,
                    login_data_path: has_login.then_some(login_data),
                    account_login_data_path: has_account.then_some(account_login_data),
                });
            }
        }
        profiles.sort_by(|a, b| a.profile_name.cmp(&b.profile_name));
        profiles
    }

    /// Parses Chrome's `Local State` JSON (`profile.info_cache`) to map directory names
    /// (e.g., `Profile 3`) to human-readable labels (e.g., `Profile 3 — Work (alice@gmail.com)`).
    pub fn parse_local_state_profile_names(local_state_path: &Path) -> HashMap<String, String> {
        let mut labels = HashMap::new();
        let Ok(raw) = std::fs::read_to_string(local_state_path) else {
            return labels;
        };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) else {
            return labels;
        };
        let Some(info_cache) = json
            .get("profile")
            .and_then(|p| p.get("info_cache"))
            .and_then(|c| c.as_object())
        else {
            return labels;
        };

        for (dir_name, meta) in info_cache {
            let name = meta
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let user_name = meta
                .get("user_name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();

            let label = match (name.is_empty(), user_name.is_empty()) {
                (false, false) => format!("{} — {} ({})", dir_name, name, user_name),
                (false, true) => format!("{} — {}", dir_name, name),
                (true, false) => format!("{} ({})", dir_name, user_name),
                (true, true) => dir_name.clone(),
            };
            labels.insert(dir_name.clone(), label);
        }
        labels
    }

    /// Derives Chrome's 16-byte AES-128 key from the `"Chrome Safe Storage"` Keychain password
    /// using `PBKDF2-HMAC-SHA1(password, "saltysalt", 1003, 16)`.
    pub fn derive_aes128_key(safe_storage_password: &[u8]) -> Zeroizing<[u8; 16]> {
        let mut derived = Zeroizing::new([0u8; 16]);
        pbkdf2_hmac::<Sha1>(
            safe_storage_password,
            CHROME_PBKDF2_SALT,
            CHROME_PBKDF2_ITERATIONS,
            &mut *derived,
        );
        derived
    }

    /// Derives Chromium Linux's 16-byte AES-128 key (`PBKDF2-HMAC-SHA1(secret, "saltysalt", 1, 16)`).
    /// When GNOME Keyring / Secret Service is not used, Chromium Linux uses `"peanuts"`.
    pub fn derive_linux_aes128_key(secret: &[u8]) -> Zeroizing<[u8; 16]> {
        let effective = if secret.is_empty() {
            CHROME_LINUX_DEFAULT_SECRET
        } else {
            secret
        };
        let mut derived = Zeroizing::new([0u8; 16]);
        pbkdf2_hmac::<Sha1>(
            effective,
            CHROME_PBKDF2_SALT,
            CHROME_LINUX_PBKDF2_ITERATIONS,
            &mut *derived,
        );
        derived
    }

    /// Queries Linux Secret Service (`secret-tool`) for a Chromium browser's Safe Storage secret,
    /// falling back to Chromium's default `"peanuts"` key when no keyring entry is present.
    #[cfg(target_os = "linux")]
    pub fn get_linux_browser_key(browser: ChromiumBrowser) -> Result<Zeroizing<[u8; 16]>> {
        let app_attr = match browser {
            ChromiumBrowser::Chrome => "chrome",
            ChromiumBrowser::Brave => "brave",
            ChromiumBrowser::Arc => "arc",
            ChromiumBrowser::Edge => "edge",
            ChromiumBrowser::Vivaldi => "vivaldi",
        };
        if let Ok(out) = std::process::Command::new("secret-tool")
            .args(["lookup", "application", app_attr])
            .output()
        {
            if out.status.success() && !out.stdout.is_empty() {
                let raw = Zeroizing::new(out.stdout);
                return Ok(Self::derive_linux_aes128_key(&raw));
            }
        }
        Ok(Self::derive_linux_aes128_key(CHROME_LINUX_DEFAULT_SECRET))
    }

    /// Extracts the raw Windows DPAPI ciphertext from Chromium's `Local State` JSON
    /// (`os_crypt.encrypted_key`, base64-decoded with the leading 5-byte `"DPAPI"` header stripped).
    pub fn extract_windows_dpapi_key_from_local_state(local_state_json: &str) -> Result<Vec<u8>> {
        let json: serde_json::Value = serde_json::from_str(local_state_json)
            .context("Failed to parse Chromium Local State JSON")?;
        let b64 = json
            .get("os_crypt")
            .and_then(|o| o.get("encrypted_key"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("Missing os_crypt.encrypted_key in Local State"))?;

        let decoded = Self::decode_base64_simple(b64)?;
        if decoded.len() <= 5 || &decoded[..5] != b"DPAPI" {
            return Err(anyhow!(
                "os_crypt.encrypted_key does not start with 'DPAPI' header"
            ));
        }
        Ok(decoded[5..].to_vec())
    }

    fn decode_base64_simple(input: &str) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity((input.len() * 3) / 4);
        let mut buf: u32 = 0;
        let mut bits: u32 = 0;
        for b in input.bytes() {
            if b.is_ascii_whitespace() || b == b'=' {
                continue;
            }
            let val = match b {
                b'A'..=b'Z' => (b - b'A') as u32,
                b'a'..=b'z' => (b - b'a' + 26) as u32,
                b'0'..=b'9' => (b - b'0' + 52) as u32,
                b'+' => 62,
                b'/' => 63,
                _ => return Err(anyhow!("Invalid base64 character in encrypted_key")),
            };
            buf = (buf << 6) | val;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(((buf >> bits) & 0xFF) as u8);
            }
        }
        Ok(out)
    }

    /// Queries the macOS Keychain for `"Chrome Safe Storage"` and derives the 16-byte AES key.
    #[cfg(target_os = "macos")]
    pub fn get_macos_chrome_key() -> Result<Zeroizing<[u8; 16]>> {
        Self::get_macos_browser_key(ChromiumBrowser::Chrome)
    }

    /// Queries the macOS Keychain for a specific Chromium-family browser's Safe Storage key
    /// (e.g. `"Brave Safe Storage"`, `"Arc Safe Storage"`, `"Microsoft Edge Safe Storage"`, `"Vivaldi Safe Storage"`).
    #[cfg(target_os = "macos")]
    pub fn get_macos_browser_key(browser: ChromiumBrowser) -> Result<Zeroizing<[u8; 16]>> {
        use security_framework::passwords::get_generic_password;
        let service = browser.keychain_service();
        let account = browser.keychain_account();
        let raw_pw = Zeroizing::new(
            get_generic_password(service, account).with_context(|| {
                format!(
                    "Could not read '{}' from macOS Keychain. Ensure {} is installed and you click 'Allow' or 'Always Allow' on the Keychain prompt.",
                    service,
                    browser.display_name()
                )
            })?,
        );
        Ok(Self::derive_aes128_key(&raw_pw))
    }

    #[cfg(not(target_os = "macos"))]
    pub fn get_macos_chrome_key() -> Result<Zeroizing<[u8; 16]>> {
        Self::get_macos_browser_key(ChromiumBrowser::Chrome)
    }

    #[cfg(not(target_os = "macos"))]
    pub fn get_macos_browser_key(browser: ChromiumBrowser) -> Result<Zeroizing<[u8; 16]>> {
        Err(anyhow!(
            "macOS Keychain '{}' is only available on macOS",
            browser.keychain_service()
        ))
    }

    /// Decrypts a Chrome `v10` (macOS/Linux) or `v11` (Linux Secret Service) AES-128-CBC encrypted password blob in memory.
    pub fn decrypt_v10_password(
        encrypted_blob: &[u8],
        aes_key: &[u8; 16],
    ) -> Result<Zeroizing<String>> {
        if encrypted_blob.is_empty() {
            return Ok(Zeroizing::new(String::new()));
        }
        let prefix_len = if encrypted_blob.starts_with(CHROME_V10_PREFIX) {
            CHROME_V10_PREFIX.len()
        } else if encrypted_blob.starts_with(CHROME_V11_PREFIX) {
            CHROME_V11_PREFIX.len()
        } else {
            // Fallback if unencrypted UTF-8
            let s = String::from_utf8(encrypted_blob.to_vec())
                .context("Chrome password blob lacks 'v10'/'v11' header and is not valid UTF-8")?;
            return Ok(Zeroizing::new(s));
        };

        let ciphertext = &encrypted_blob[prefix_len..];
        let mut buf = Zeroizing::new(ciphertext.to_vec());
        let decrypted_slice = Aes128CbcDec::new(aes_key.into(), &CHROME_AES_IV.into())
            .decrypt_padded_mut::<Pkcs7>(&mut buf)
            .map_err(|e| anyhow!("AES-128-CBC PKCS7 decryption failed: {:?}", e))?;

        let plaintext = String::from_utf8(decrypted_slice.to_vec())
            .context("Decrypted Chrome password is not valid UTF-8")?;
        Ok(Zeroizing::new(plaintext))
    }

    /// Encrypts a plaintext password into Chrome's `v10` AES-128-CBC format (used for tests and direct SQLite writes).
    pub fn encrypt_v10_password(plaintext: &str, aes_key: &[u8; 16]) -> Vec<u8> {
        let pt_bytes = plaintext.as_bytes();
        let ciphertext =
            Aes128CbcEnc::new(aes_key.into(), &CHROME_AES_IV.into()).encrypt_padded_vec_mut::<Pkcs7>(pt_bytes);
        let mut out = Vec::with_capacity(CHROME_V10_PREFIX.len() + ciphertext.len());
        out.extend_from_slice(CHROME_V10_PREFIX);
        out.extend_from_slice(&ciphertext);
        out
    }

    /// Reads and decrypts all credentials from a Chrome `Login Data` or `Login Data For Account`
    /// SQLite database. Uses RAM-only snapshot handling whenever `/Volumes/PassyncRAM` is mounted,
    /// or opens SQLite directly in immutable read-only mode so zero plaintext or temp copies touch SSD.
    pub fn read_sqlite_db(db_path: &Path, aes_key: &[u8; 16]) -> Result<Vec<CredentialEntry>> {
        if !db_path.exists() {
            return Ok(Vec::new());
        }

        // Verify readability first so macOS TCC PermissionDenied returns a clear, actionable message.
        if let Err(e) = std::fs::File::open(db_path) {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                return Err(anyhow!(
                    "macOS TCC blocked direct reading of Chrome's SQLite file ({:?}). Either: (1) Export Chrome passwords to /Volumes/PassyncRAM/chrome_export.csv (zero permissions needed), OR (2) Grant Full Disk Access in System Settings -> Privacy & Security -> Full Disk Access to 'passync.app' (and to your Terminal app when running the CLI).",
                    db_path
                ));
            }
            return Err(e).with_context(|| {
                format!("Failed to open Chrome database {:?} for reading", db_path)
            });
        }

        // Prefer copying into the mounted in-memory RAM disk (/Volumes/PassyncRAM) so we avoid
        // Chrome's live write lock WITHOUT touching the physical SSD. If RAM disk isn't mounted,
        // open the SQLite file directly in read-only immutable URI mode (zero disk copy).
        let ramdisk_dir = Path::new("/Volumes/PassyncRAM");
        let mut ram_snapshot_to_cleanup: Option<PathBuf> = None;

        let conn = if ramdisk_dir.exists() && ramdisk_dir.is_dir() {
            let snap_path = ramdisk_dir.join(format!(
                ".chrome_snap_{}.sqlite",
                Utc::now().timestamp_nanos_opt().unwrap_or(0)
            ));
            std::fs::copy(db_path, &snap_path).with_context(|| {
                format!(
                    "Failed to copy Chrome database {:?} into in-memory RAM disk",
                    db_path
                )
            })?;
            ram_snapshot_to_cleanup = Some(snap_path.clone());
            Connection::open_with_flags(
                &snap_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?
        } else {
            // Zero-copy read-only immutable URI avoids Chrome's lock and writes zero bytes to disk
            let immutable_uri = format!("file:{}?immutable=1", db_path.to_string_lossy());
            Connection::open_with_flags(
                &immutable_uri,
                OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_URI
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .or_else(|_| {
                Connection::open_with_flags(
                    db_path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )
            })?
        };

        // Load optional `password_notes` table if present (Chrome 110+ stores notes in `password_notes` keyed by `parent_id`).
        let mut notes_map: HashMap<i64, Zeroizing<String>> = HashMap::new();
        let has_notes_table: bool = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='password_notes'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|c| c > 0)
            .unwrap_or(false);

        if has_notes_table {
            if let Ok(mut note_stmt) =
                conn.prepare("SELECT parent_id, value FROM password_notes")
            {
                let rows = note_stmt.query_map([], |row| {
                    let parent_id: i64 = row.get(0)?;
                    let val_bytes: Vec<u8> = row.get(1)?;
                    Ok((parent_id, val_bytes))
                });
                if let Ok(iter) = rows {
                    for item in iter.flatten() {
                        let (pid, raw_note_blob) = item;
                        let note_str = Self::decrypt_v10_password(&raw_note_blob, aes_key)
                            .unwrap_or_else(|_| {
                                Zeroizing::new(
                                    String::from_utf8_lossy(&raw_note_blob).to_string(),
                                )
                            });
                        notes_map.insert(pid, note_str);
                    }
                }
            }
        }

        let mut stmt = conn.prepare(
            "SELECT id, origin_url, signon_realm, username_value, password_value, blacklisted_by_user
             FROM logins
             WHERE blacklisted_by_user = 0",
        ).or_else(|_| {
            // Fallback for older Chrome schemas without `id` column
            conn.prepare(
                "SELECT rowid, origin_url, signon_realm, username_value, password_value, blacklisted_by_user
                 FROM logins
                 WHERE blacklisted_by_user = 0",
            )
        })?;

        let rows = stmt.query_map([], |row| {
            let id: i64 = row.get(0)?;
            let origin_url: String = row.get(1)?;
            let signon_realm: String = row.get(2)?;
            let username: String = row.get(3)?;
            let password_blob: Vec<u8> = row.get(4)?;
            Ok((id, origin_url, signon_realm, username, password_blob))
        })?;

        let mut entries = Vec::new();
        for r in rows {
            let (id, origin_url, signon_realm, username, password_blob) = r?;
            let effective_url = if !origin_url.trim().is_empty() {
                origin_url
            } else {
                signon_realm
            };
            if effective_url.trim().is_empty() && username.trim().is_empty() {
                continue;
            }
            let decrypted_pw = Self::decrypt_v10_password(&password_blob, aes_key)?;
            if decrypted_pw.is_empty() && username.trim().is_empty() {
                continue;
            }
            let note = notes_map
                .get(&id)
                .map(|z| z.as_str().to_string())
                .unwrap_or_default();

            let entry = CredentialEntry::new(
                "",
                effective_url,
                username,
                decrypted_pw.as_str(),
                note,
                None,
            );
            entries.push(entry);
        }

        drop(stmt);
        drop(conn);

        // Zeroize and remove the in-memory RAM disk snapshot immediately after reading
        if let Some(snap_path) = ram_snapshot_to_cleanup {
            if let Ok(len) = std::fs::metadata(&snap_path).map(|m| m.len()) {
                let zeros = vec![0u8; len as usize];
                let _ = std::fs::write(&snap_path, &zeros);
            }
            let _ = std::fs::remove_file(&snap_path);
        }

        Ok(entries)
    }

    /// Reads and merges credentials across both `Login Data` and `Login Data For Account`
    /// for a given `ChromeProfileInfo`, deduplicating by `EntryKey` (preferring `Login Data For Account`).
    pub fn read_profile_entries(
        profile: &ChromeProfileInfo,
        aes_key: &[u8; 16],
    ) -> Result<Vec<CredentialEntry>> {
        let mut merged: BTreeMap<EntryKey, CredentialEntry> = BTreeMap::new();

        if let Some(local_db) = &profile.login_data_path {
            for entry in Self::read_sqlite_db(local_db, aes_key)? {
                merged.insert(entry.key.clone(), entry);
            }
        }
        if let Some(account_db) = &profile.account_login_data_path {
            for entry in Self::read_sqlite_db(account_db, aes_key)? {
                merged.insert(entry.key.clone(), entry);
            }
        }

        Ok(merged.into_values().collect())
    }

    /// Checks whether Google Chrome is currently running on macOS.
    pub fn is_chrome_running() -> bool {
        std::process::Command::new("pgrep")
            .args(["-x", "Google Chrome"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    /// Creates a mode-0600 backup copy of a Chrome SQLite database before any destructive
    /// SQLite write/deletion, keeping at most the 5 most recent backups.
    pub fn backup_sqlite_db(db_path: &Path, backup_dir: &Path) -> Result<PathBuf> {
        std::fs::create_dir_all(backup_dir)
            .with_context(|| format!("Failed to create backup directory {:?}", backup_dir))?;

        let file_stem = db_path
            .file_name()
            .map(|n| n.to_string_lossy().replace(' ', "_"))
            .unwrap_or_else(|| "Login_Data".to_string());
        let ts = Utc::now().format("%Y%m%d_%H%M%S");
        let backup_path = backup_dir.join(format!("{}.passync-{}.bak", file_stem, ts));

        std::fs::copy(db_path, &backup_path).with_context(|| {
            format!(
                "Failed to create pre-delete backup of {:?} at {:?}",
                db_path, backup_path
            )
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&backup_path, std::fs::Permissions::from_mode(0o600));
        }

        // Rotate: keep only the 5 newest `.bak` files
        if let Ok(entries) = std::fs::read_dir(backup_dir) {
            let mut baks: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bak"))
                .collect();
            baks.sort();
            if baks.len() > 5 {
                for old in &baks[..baks.len() - 5] {
                    let _ = std::fs::remove_file(old);
                }
            }
        }

        Ok(backup_path)
    }

    /// Option B Direct SQLite Deletion:
    /// Takes an automatic mode-0600 backup first (under `backup_dir` if provided, or Application Support),
    /// then deletes the specified `EntryKey` records directly from a Chrome SQLite database file.
    /// Returns the number of rows deleted.
    /// NOTE: Should be called when Chrome is closed so Chrome does not overwrite the SQLite file.
    pub fn delete_entries_from_sqlite(db_path: &Path, keys_to_delete: &[EntryKey]) -> Result<usize> {
        let default_backup_dir = dirs::data_dir()
            .unwrap_or_else(|| db_path.parent().unwrap_or(Path::new(".")).to_path_buf())
            .join("com.galaxous.passync")
            .join("backups");
        Self::delete_entries_from_sqlite_with_backup(db_path, keys_to_delete, &default_backup_dir)
            .map(|(count, _)| count)
    }

    pub fn delete_entries_from_sqlite_with_backup(
        db_path: &Path,
        keys_to_delete: &[EntryKey],
        backup_dir: &Path,
    ) -> Result<(usize, Option<PathBuf>)> {
        if !db_path.exists() || keys_to_delete.is_empty() {
            return Ok((0, None));
        }

        let backup_path = Self::backup_sqlite_db(db_path, backup_dir)?;

        let mut conn = Connection::open(db_path)
            .with_context(|| format!("Failed to open Chrome SQLite DB {:?} for deletion", db_path))?;

        let mut rows_to_remove: Vec<(i64, String, String)> = Vec::new();
        {
            let mut stmt = conn
                .prepare("SELECT rowid, origin_url, signon_realm, username_value FROM logins")?;
            let iter = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?;

            for item in iter {
                let (rowid, origin_url, signon_realm, username) = item?;
                let effective_url = if !origin_url.trim().is_empty() {
                    &origin_url
                } else {
                    &signon_realm
                };
                let candidate_key = EntryKey::from_url_and_username(effective_url, &username);
                if keys_to_delete.contains(&candidate_key) {
                    rows_to_remove.push((rowid, origin_url, username));
                }
            }
        }

        let tx = conn.transaction()?;
        let mut deleted_count = 0usize;
        for (rowid, _origin_url, _username) in &rows_to_remove {
            let _ = tx.execute(
                "DELETE FROM password_notes WHERE parent_id = ?1",
                params![rowid],
            );
            deleted_count += tx.execute("DELETE FROM logins WHERE rowid = ?1", params![rowid])?;
        }
        tx.commit()?;

        Ok((deleted_count, Some(backup_path)))
    }

    /// Parses a Google Password Manager CSV (`name,url,username,password,note`).
    pub fn read_csv_from_reader<R: Read>(reader: R) -> Result<Vec<CredentialEntry>> {
        let mut csv_reader = csv::ReaderBuilder::new()
            .flexible(true)
            .trim(csv::Trim::None)
            .from_reader(reader);

        let mut entries = Vec::new();
        for result in csv_reader.deserialize::<ChromeCsvRow>() {
            let row = result.context("Failed to deserialize Chrome CSV row")?;
            if row.url.trim().is_empty() && row.username.trim().is_empty() {
                continue;
            }
            let entry = CredentialEntry::new(
                row.name,
                row.url,
                row.username,
                row.password,
                row.note,
                None,
            );
            entries.push(entry);
        }
        Ok(entries)
    }

    /// Reads a Chrome CSV file from disk / RAM disk.
    pub fn read_csv_file(path: &Path) -> Result<Vec<CredentialEntry>> {
        let raw_bytes = Zeroizing::new(
            std::fs::read(path)
                .with_context(|| format!("Failed to read Chrome CSV at {:?}", path))?,
        );
        Self::read_csv_from_reader(raw_bytes.as_slice())
    }

    /// Serializes `CredentialEntry` items into Chrome CSV format (`name,url,username,password,note`),
    /// embedding any `OTPAuth` URI inside `note` via `[passync-otp:...]` so 2FA secrets are preserved.
    pub fn write_csv_to_writer<W: Write>(writer: W, entries: &[CredentialEntry]) -> Result<()> {
        let mut csv_writer = csv::WriterBuilder::new().from_writer(writer);
        for entry in entries {
            let formatted_note = entry.chrome_formatted_notes();
            let row = ChromeCsvRow {
                name: entry.title.clone(),
                url: entry.url.clone(),
                username: entry.username.clone(),
                password: entry.password().to_string(),
                note: formatted_note.as_str().to_string(),
            };
            csv_writer
                .serialize(row)
                .context("Failed to serialize Chrome CSV row")?;
        }
        csv_writer.flush()?;
        Ok(())
    }

    /// Writes a Chrome import CSV file onto the ephemeral RAM disk.
    pub fn write_csv_file(path: &Path, entries: &[CredentialEntry]) -> Result<()> {
        let mut buf = Zeroizing::new(Vec::with_capacity(entries.len() * 128));
        Self::write_csv_to_writer(&mut *buf, entries)?;
        std::fs::write(path, buf.as_slice())
            .with_context(|| format!("Failed to write Chrome import CSV to {:?}", path))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    /// Generates a direct Chrome Password Manager deep-link URL for Option B deletion/inspection.
    pub fn deep_link_url(search_domain: Option<&str>) -> String {
        match search_domain {
            Some(domain) if !domain.trim().is_empty() => {
                format!("chrome://password-manager/passwords?search={}", domain.trim())
            }
            _ => "chrome://password-manager/passwords".to_string(),
        }
    }
}

impl PasswordProvider for ChromeProvider {
    fn id(&self) -> &'static str {
        "google-chrome"
    }

    fn display_name(&self) -> &'static str {
        "Google Password Manager (Chrome)"
    }

    fn source(&self) -> ProviderSource {
        ProviderSource::Chrome
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            supports_direct_read: true,
            supports_direct_delete: true,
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

    fn deep_link(&self, domain: Option<&str>) -> String {
        Self::deep_link_url(domain)
    }
}
