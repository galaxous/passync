use crate::model::{CredentialEntry, EntryKey};
use anyhow::{Context, Result};
use chrono::Utc;
use rand::RngCore;
use rusqlite::{params, Connection};
use std::collections::HashMap;
use std::path::Path;
use zeroize::Zeroizing;

pub const KEYCHAIN_SERVICE_NAME: &str = "com.galaxous.passync.state-key";
pub const KEYCHAIN_ACCOUNT_NAME: &str = "passync-blake3-hmac";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SyncHistoryRecord {
    pub id: i64,
    pub timestamp: i64,
    pub direction: String,
    pub browser: String,
    pub profile: String,
    pub added_count: usize,
    pub updated_count: usize,
    pub deleted_count: usize,
}

/// Snapshot of a single entry's keyed hashes stored in `state.sqlite`.
/// Contains ZERO plaintext domain names, usernames, passwords, notes, or TOTP secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashedBaselineRecord {
    pub key_hash: String,
    pub password_hash: String,
    pub metadata_hash: String,
    pub updated_at: i64,
}

/// Zero-Knowledge State Store backed by SQLite + a 256-bit BLAKE3 key stored in macOS Keychain.
pub struct ZeroKnowledgeStateStore {
    conn: Connection,
    hmac_key: Zeroizing<[u8; 32]>,
}

impl ZeroKnowledgeStateStore {
    /// Opens or creates the zero-knowledge state SQLite database at `db_path`,
    /// loading or creating the 256-bit secret key in macOS Keychain.
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create state directory {:?}", parent))?;
        }
        let hmac_key = Self::load_or_create_keychain_secret()?;
        Self::open_with_key(db_path, *hmac_key)
    }

    /// Opens an in-memory or file-backed store with an explicit 32-byte key (ideal for unit tests).
    pub fn open_with_key(db_path: &Path, key: [u8; 32]) -> Result<Self> {
        let conn = Connection::open(db_path)
            .with_context(|| format!("Failed to open state database at {:?}", db_path))?;
        let store = Self {
            conn,
            hmac_key: Zeroizing::new(key),
        };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory(key: [u8; 32]) -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn,
            hmac_key: Zeroizing::new(key),
        };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<()> {
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS baseline_entries (
                key_hash TEXT PRIMARY KEY NOT NULL,
                password_hash TEXT NOT NULL,
                metadata_hash TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sync_metadata (
                meta_key TEXT PRIMARY KEY NOT NULL,
                meta_value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sync_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                direction TEXT NOT NULL,
                browser TEXT NOT NULL,
                profile TEXT NOT NULL,
                added_count INTEGER NOT NULL,
                updated_count INTEGER NOT NULL,
                deleted_count INTEGER NOT NULL
            );",
        )?;
        Ok(())
    }

    /// Computes the keyed BLAKE3 hash for an `EntryKey`.
    pub fn hash_entry_key(&self, key: &EntryKey) -> String {
        let canonical = key.canonical_bytes();
        blake3::keyed_hash(&self.hmac_key, &canonical)
            .to_hex()
            .to_string()
    }

    /// Computes the keyed BLAKE3 hash for the password of an entry.
    pub fn hash_password(&self, entry: &CredentialEntry) -> String {
        blake3::keyed_hash(&self.hmac_key, entry.password().as_bytes())
            .to_hex()
            .to_string()
    }

    /// Computes the keyed BLAKE3 hash for the cleaned notes + TOTP metadata of an entry.
    pub fn hash_metadata(&self, entry: &CredentialEntry) -> String {
        let payload = format!(
            "{}\0{}",
            entry.notes().trim(),
            entry.otp_auth().unwrap_or("").trim()
        );
        blake3::keyed_hash(&self.hmac_key, payload.as_bytes())
            .to_hex()
            .to_string()
    }

    /// Produces a `HashedBaselineRecord` for an entry without storing any plaintext.
    pub fn to_hashed_record(&self, entry: &CredentialEntry) -> HashedBaselineRecord {
        HashedBaselineRecord {
            key_hash: self.hash_entry_key(&entry.key),
            password_hash: self.hash_password(entry),
            metadata_hash: self.hash_metadata(entry),
            updated_at: Utc::now().timestamp(),
        }
    }

    /// Checks whether a live `CredentialEntry` matches a stored `HashedBaselineRecord`.
    pub fn matches_baseline(&self, entry: &CredentialEntry, record: &HashedBaselineRecord) -> bool {
        self.hash_entry_key(&entry.key) == record.key_hash
            && self.hash_password(entry) == record.password_hash
            && self.hash_metadata(entry) == record.metadata_hash
    }

    /// Records a zero-knowledge sync summary event (counts & metadata only — zero plaintext or domains).
    pub fn record_sync_event(
        &self,
        direction: &str,
        browser: &str,
        profile: &str,
        added_count: usize,
        updated_count: usize,
        deleted_count: usize,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO sync_history (timestamp, direction, browser, profile, added_count, updated_count, deleted_count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                Utc::now().timestamp(),
                direction,
                browser,
                profile,
                added_count as i64,
                updated_count as i64,
                deleted_count as i64,
            ],
        )?;
        Ok(())
    }

    /// Returns the most recent `limit` zero-knowledge sync history events (newest first).
    pub fn load_sync_history(&self, limit: usize) -> Result<Vec<SyncHistoryRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, timestamp, direction, browser, profile, added_count, updated_count, deleted_count
             FROM sync_history
             ORDER BY timestamp DESC, id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(SyncHistoryRecord {
                id: row.get(0)?,
                timestamp: row.get(1)?,
                direction: row.get(2)?,
                browser: row.get(3)?,
                profile: row.get(4)?,
                added_count: row.get::<_, i64>(5)?.max(0) as usize,
                updated_count: row.get::<_, i64>(6)?.max(0) as usize,
                deleted_count: row.get::<_, i64>(7)?.max(0) as usize,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Checks whether only the password matches the baseline (useful when notes/TOTP were enriched).
    pub fn password_matches_baseline(
        &self,
        entry: &CredentialEntry,
        record: &HashedBaselineRecord,
    ) -> bool {
        self.hash_password(entry) == record.password_hash
    }

    /// Loads all hashed baseline records keyed by `key_hash`.
    pub fn load_all_records(&self) -> Result<HashMap<String, HashedBaselineRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT key_hash, password_hash, metadata_hash, updated_at FROM baseline_entries",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(HashedBaselineRecord {
                key_hash: row.get(0)?,
                password_hash: row.get(1)?,
                metadata_hash: row.get(2)?,
                updated_at: row.get(3)?,
            })
        })?;

        let mut map = HashMap::new();
        for r in rows {
            let rec = r?;
            map.insert(rec.key_hash.clone(), rec);
        }
        Ok(map)
    }

    /// Upserts a single entry's keyed hashes into the baseline state database.
    pub fn upsert_entry(&self, entry: &CredentialEntry) -> Result<()> {
        let rec = self.to_hashed_record(entry);
        self.conn.execute(
            "INSERT INTO baseline_entries (key_hash, password_hash, metadata_hash, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(key_hash) DO UPDATE SET
                password_hash = excluded.password_hash,
                metadata_hash = excluded.metadata_hash,
                updated_at = excluded.updated_at",
            params![
                rec.key_hash,
                rec.password_hash,
                rec.metadata_hash,
                rec.updated_at
            ],
        )?;
        Ok(())
    }

    /// Removes a deleted entry from the baseline by its `EntryKey`.
    pub fn remove_key(&self, key: &EntryKey) -> Result<()> {
        let key_hash = self.hash_entry_key(key);
        self.remove_key_hash(&key_hash)
    }

    /// Removes a deleted entry from the baseline by its `key_hash`.
    pub fn remove_key_hash(&self, key_hash: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM baseline_entries WHERE key_hash = ?1",
            params![key_hash],
        )?;
        Ok(())
    }

    /// Replaces the entire baseline state atomically with the provided synchronized entries.
    pub fn replace_baseline(&mut self, entries: &[CredentialEntry]) -> Result<()> {
        let now = Utc::now().timestamp();
        let records: Vec<HashedBaselineRecord> = entries
            .iter()
            .map(|e| HashedBaselineRecord {
                key_hash: self.hash_entry_key(&e.key),
                password_hash: self.hash_password(e),
                metadata_hash: self.hash_metadata(e),
                updated_at: now,
            })
            .collect();

        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM baseline_entries", [])?;
        for rec in &records {
            tx.execute(
                "INSERT INTO baseline_entries (key_hash, password_hash, metadata_hash, updated_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    rec.key_hash,
                    rec.password_hash,
                    rec.metadata_hash,
                    rec.updated_at
                ],
            )?;
        }
        tx.execute(
            "INSERT INTO sync_metadata (meta_key, meta_value) VALUES ('last_sync_ts', ?1)
             ON CONFLICT(meta_key) DO UPDATE SET meta_value = excluded.meta_value",
            params![now.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn baseline_count(&self) -> Result<usize> {
        let count: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM baseline_entries", [], |r| r.get(0))?;
        Ok(count as usize)
    }

    pub fn last_sync_timestamp(&self) -> Result<Option<i64>> {
        let res: rusqlite::Result<String> = self.conn.query_row(
            "SELECT meta_value FROM sync_metadata WHERE meta_key = 'last_sync_ts'",
            [],
            |r| r.get(0),
        );
        match res {
            Ok(val) => Ok(val.parse::<i64>().ok()),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    #[cfg(target_os = "macos")]
    fn load_or_create_keychain_secret() -> Result<Zeroizing<[u8; 32]>> {
        use security_framework::passwords::{get_generic_password, set_generic_password};

        if let Ok(bytes) = get_generic_password(KEYCHAIN_SERVICE_NAME, KEYCHAIN_ACCOUNT_NAME) {
            if let Ok(decoded) = hex::decode(&bytes) {
                if decoded.len() == 32 {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&decoded);
                    return Ok(Zeroizing::new(arr));
                }
            }
        }

        let mut new_key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut new_key);
        let hex_encoded = Zeroizing::new(hex::encode(new_key));

        // Attempt to store in macOS Keychain; if running in an environment where Keychain writes
        // are restricted, fall back to a local mode-0600 keyfile under Application Support.
        if set_generic_password(
            KEYCHAIN_SERVICE_NAME,
            KEYCHAIN_ACCOUNT_NAME,
            hex_encoded.as_bytes(),
        )
        .is_err()
        {
            return Self::load_or_create_fallback_file_secret(new_key);
        }

        Ok(Zeroizing::new(new_key))
    }

    #[cfg(not(target_os = "macos"))]
    fn load_or_create_keychain_secret() -> Result<Zeroizing<[u8; 32]>> {
        let mut new_key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut new_key);
        Self::load_or_create_fallback_file_secret(new_key)
    }

    fn load_or_create_fallback_file_secret(
        generated_key: [u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>> {
        let base_dir = dirs::data_dir()
            .unwrap_or_else(|| std::path::PathBuf::from("."))
            .join("com.galaxous.passync");
        std::fs::create_dir_all(&base_dir)?;
        let key_path = base_dir.join(".state_hmac_key");

        if key_path.exists() {
            let raw = Zeroizing::new(std::fs::read_to_string(&key_path)?);
            if let Ok(decoded) = hex::decode(raw.trim()) {
                if decoded.len() == 32 {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&decoded);
                    return Ok(Zeroizing::new(arr));
                }
            }
        }

        let hex_encoded = Zeroizing::new(hex::encode(generated_key));
        std::fs::write(&key_path, hex_encoded.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(Zeroizing::new(generated_key))
    }
}
