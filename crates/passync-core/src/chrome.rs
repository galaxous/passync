use crate::model::{CredentialEntry, EntryKey};
use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use anyhow::{anyhow, Context, Result};
use pbkdf2::pbkdf2_hmac;
use rusqlite::{params, Connection};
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
pub const CHROME_AES_IV: [u8; 16] = [b' '; 16];
pub const CHROME_V10_PREFIX: &[u8] = b"v10";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChromeProfileInfo {
    pub profile_name: String,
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
        let Some(home) = dirs::home_dir() else {
            return Vec::new();
        };
        let chrome_base = home
            .join("Library")
            .join("Application Support")
            .join("Google")
            .join("Chrome");
        Self::discover_profiles_in_dir(&chrome_base)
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

        let mut profiles = Vec::new();
        for dir_name in candidate_names {
            let path = chrome_base.join(&dir_name);
            let login_data = path.join("Login Data");
            let account_login_data = path.join("Login Data For Account");
            let has_login = login_data.exists();
            let has_account = account_login_data.exists();
            if has_login || has_account {
                profiles.push(ChromeProfileInfo {
                    profile_name: dir_name,
                    profile_dir: path,
                    login_data_path: has_login.then_some(login_data),
                    account_login_data_path: has_account.then_some(account_login_data),
                });
            }
        }
        profiles.sort_by(|a, b| a.profile_name.cmp(&b.profile_name));
        profiles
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

    /// Queries the macOS Keychain for `"Chrome Safe Storage"` and derives the 16-byte AES key.
    #[cfg(target_os = "macos")]
    pub fn get_macos_chrome_key() -> Result<Zeroizing<[u8; 16]>> {
        use security_framework::passwords::get_generic_password;
        let raw_pw = Zeroizing::new(
            get_generic_password(CHROME_SAFE_STORAGE_SERVICE, CHROME_SAFE_STORAGE_ACCOUNT)
                .context(
                    "Could not read 'Chrome Safe Storage' from macOS Keychain. Ensure Google Chrome is installed and you click 'Allow' or 'Always Allow' on the Keychain prompt.",
                )?,
        );
        Ok(Self::derive_aes128_key(&raw_pw))
    }

    #[cfg(not(target_os = "macos"))]
    pub fn get_macos_chrome_key() -> Result<Zeroizing<[u8; 16]>> {
        Err(anyhow!(
            "macOS Keychain 'Chrome Safe Storage' is only available on macOS"
        ))
    }

    /// Decrypts a Chrome `v10` AES-128-CBC encrypted password blob in memory.
    pub fn decrypt_v10_password(
        encrypted_blob: &[u8],
        aes_key: &[u8; 16],
    ) -> Result<Zeroizing<String>> {
        if encrypted_blob.is_empty() {
            return Ok(Zeroizing::new(String::new()));
        }
        if !encrypted_blob.starts_with(CHROME_V10_PREFIX) {
            // Fallback if unencrypted UTF-8
            let s = String::from_utf8(encrypted_blob.to_vec())
                .context("Chrome password blob lacks 'v10' header and is not valid UTF-8")?;
            return Ok(Zeroizing::new(s));
        }

        let ciphertext = &encrypted_blob[CHROME_V10_PREFIX.len()..];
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
    /// SQLite database. Copies the database to an ephemeral temporary buffer first so it never
    /// conflicts with a running Chrome process's file lock.
    pub fn read_sqlite_db(db_path: &Path, aes_key: &[u8; 16]) -> Result<Vec<CredentialEntry>> {
        if !db_path.exists() {
            return Ok(Vec::new());
        }

        // Copy SQLite file to a temporary directory in memory / temp so SQLite WAL/lock from running Chrome doesn't block us.
        let temp_dir = tempfile::tempdir().context("Failed to create temp dir for SQLite snapshot")?;
        let snapshot_path = temp_dir.path().join("login_data_snapshot.sqlite");
        if let Err(e) = std::fs::copy(db_path, &snapshot_path) {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                return Err(anyhow!(
                    "macOS App Management / TCC blocked direct reading of Chrome's SQLite file ({:?}). Either: (1) Export Chrome passwords to /Volumes/PassyncRAM/chrome_export.csv (Zero permissions needed!), OR (2) Enable 'passync' in System Settings -> Privacy & Security -> Full Disk Access for 0-click direct SQLite reading.",
                    db_path
                ));
            }
            return Err(e).with_context(|| {
                format!(
                    "Failed to copy Chrome database {:?} for safe reading",
                    db_path
                )
            });
        }

        let conn = Connection::open(&snapshot_path)?;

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

        // Best-effort zero-out the temp snapshot before tempdir drops
        if let Ok(len) = std::fs::metadata(&snapshot_path).map(|m| m.len()) {
            let zeros = vec![0u8; len as usize];
            let _ = std::fs::write(&snapshot_path, &zeros);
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

    /// Option B Direct SQLite Deletion:
    /// Deletes the specified `EntryKey` records directly from a Chrome SQLite database file.
    /// Returns the number of rows deleted.
    /// NOTE: Should be called when Chrome is closed so Chrome does not overwrite the SQLite file.
    pub fn delete_entries_from_sqlite(db_path: &Path, keys_to_delete: &[EntryKey]) -> Result<usize> {
        if !db_path.exists() || keys_to_delete.is_empty() {
            return Ok(0);
        }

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

        Ok(deleted_count)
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
