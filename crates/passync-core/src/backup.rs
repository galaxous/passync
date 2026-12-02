use crate::model::CredentialEntry;
use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use anyhow::{anyhow, Context, Result};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use std::path::Path;
use zeroize::Zeroizing;

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

const BACKUP_MAGIC: &[u8; 8] = b"PSBK1\0\0\0";
const SALT_LEN: usize = 32;
const IV_LEN: usize = 16;
const MAC_LEN: usize = 32;
const HEADER_LEN: usize = 8 + SALT_LEN + IV_LEN + MAC_LEN;
const PBKDF2_ITERS: u32 = 210_000;

#[derive(Debug, Serialize, Deserialize)]
struct BackupRecord {
    title: String,
    url: String,
    username: String,
    password: String,
    notes: String,
    otp_auth: Option<String>,
}

/// Authenticated Encrypt-then-MAC cold vault backup (`AES-256-CBC` + `PBKDF2` 210k iters + `BLAKE3` keyed MAC).
/// Produces a single tamper-evident `.passync.enc` file safe for USB drives or cloud cold storage.
pub struct EncryptedVaultBackup;

impl EncryptedVaultBackup {
    fn derive_keys(passphrase: &str, salt: &[u8; SALT_LEN]) -> Zeroizing<[u8; 64]> {
        let mut derived = Zeroizing::new([0u8; 64]);
        pbkdf2_hmac::<Sha1>(passphrase.as_bytes(), salt, PBKDF2_ITERS, &mut *derived);
        derived
    }

    fn compute_mac(mac_key: &[u8; 32], salt: &[u8], iv: &[u8], ciphertext: &[u8]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(mac_key);
        hasher.update(BACKUP_MAGIC);
        hasher.update(salt);
        hasher.update(iv);
        hasher.update(ciphertext);
        *hasher.finalize().as_bytes()
    }

    fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }

    /// Encrypts `entries` into an authenticated `.passync.enc` binary blob.
    pub fn encrypt_entries(entries: &[CredentialEntry], passphrase: &str) -> Result<Vec<u8>> {
        if passphrase.is_empty() {
            return Err(anyhow!("Backup passphrase cannot be empty."));
        }
        let records: Vec<BackupRecord> = entries
            .iter()
            .map(|e| BackupRecord {
                title: e.title.clone(),
                url: e.url.clone(),
                username: e.username.clone(),
                password: e.password().to_string(),
                notes: e.notes().to_string(),
                otp_auth: e.otp_auth().map(|s| s.to_string()),
            })
            .collect();

        let plaintext = Zeroizing::new(
            serde_json::to_vec(&records).context("Failed to serialize backup payload")?,
        );

        let mut salt = [0u8; SALT_LEN];
        let mut iv = [0u8; IV_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        rand::thread_rng().fill_bytes(&mut iv);

        let keys = Self::derive_keys(passphrase, &salt);
        let mut enc_key = Zeroizing::new([0u8; 32]);
        let mut mac_key = Zeroizing::new([0u8; 32]);
        enc_key.copy_from_slice(&keys[..32]);
        mac_key.copy_from_slice(&keys[32..64]);

        let ciphertext = Aes256CbcEnc::new((&*enc_key).into(), &iv.into())
            .encrypt_padded_vec_mut::<Pkcs7>(&plaintext);
        let mac = Self::compute_mac(&mac_key, &salt, &iv, &ciphertext);

        let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
        out.extend_from_slice(BACKUP_MAGIC);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&iv);
        out.extend_from_slice(&mac);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Verifies the BLAKE3 MAC in constant time, then decrypts an authenticated `.passync.enc` blob.
    pub fn decrypt_entries(blob: &[u8], passphrase: &str) -> Result<Vec<CredentialEntry>> {
        if blob.len() <= HEADER_LEN || &blob[..8] != BACKUP_MAGIC {
            return Err(anyhow!("Invalid or corrupted passync backup file header."));
        }

        let mut salt = [0u8; SALT_LEN];
        let mut iv = [0u8; IV_LEN];
        let mut stored_mac = [0u8; MAC_LEN];
        salt.copy_from_slice(&blob[8..8 + SALT_LEN]);
        iv.copy_from_slice(&blob[8 + SALT_LEN..8 + SALT_LEN + IV_LEN]);
        stored_mac.copy_from_slice(&blob[8 + SALT_LEN + IV_LEN..HEADER_LEN]);
        let ciphertext = &blob[HEADER_LEN..];

        let keys = Self::derive_keys(passphrase, &salt);
        let mut enc_key = Zeroizing::new([0u8; 32]);
        let mut mac_key = Zeroizing::new([0u8; 32]);
        enc_key.copy_from_slice(&keys[..32]);
        mac_key.copy_from_slice(&keys[32..64]);

        let expected_mac = Self::compute_mac(&mac_key, &salt, &iv, ciphertext);
        if !Self::constant_time_eq(&stored_mac, &expected_mac) {
            return Err(anyhow!(
                "Authentication failed: wrong passphrase or tampered backup file."
            ));
        }

        let mut buf = Zeroizing::new(ciphertext.to_vec());
        let decrypted = Aes256CbcDec::new((&*enc_key).into(), &iv.into())
            .decrypt_padded_mut::<Pkcs7>(&mut buf)
            .map_err(|_| anyhow!("AES-256-CBC decryption failed"))?;

        let records: Vec<BackupRecord> =
            serde_json::from_slice(decrypted).context("Failed to deserialize decrypted backup")?;
        Ok(records
            .into_iter()
            .map(|r| {
                CredentialEntry::new(r.title, r.url, r.username, r.password, r.notes, r.otp_auth)
            })
            .collect())
    }

    pub fn write_backup_file(
        path: &Path,
        entries: &[CredentialEntry],
        passphrase: &str,
    ) -> Result<()> {
        let blob = Self::encrypt_entries(entries, passphrase)?;
        std::fs::write(path, &blob)
            .with_context(|| format!("Failed to write encrypted backup to {:?}", path))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    pub fn read_backup_file(path: &Path, passphrase: &str) -> Result<Vec<CredentialEntry>> {
        let blob = std::fs::read(path)
            .with_context(|| format!("Failed to read encrypted backup at {:?}", path))?;
        Self::decrypt_entries(&blob, passphrase)
    }
}
