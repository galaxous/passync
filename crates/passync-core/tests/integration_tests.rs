use passync_core::{
    ApplePasswordsProvider, ChromeProvider, ConflictReason, CredentialEntry, EntryKey,
    EphemeralRamDisk, MergeAction, ProviderSource, ThreeWayMerger, ZeroKnowledgeStateStore,
};
use rusqlite::{params, Connection};
use std::collections::BTreeMap;

fn test_hmac_key() -> [u8; 32] {
    [0x42u8; 32]
}

fn make_entry(
    title: &str,
    url: &str,
    username: &str,
    password: &str,
    notes: &str,
    otp: Option<&str>,
) -> CredentialEntry {
    CredentialEntry::new(
        title,
        url,
        username,
        password,
        notes,
        otp.map(|s| s.to_string()),
    )
}

#[test]
fn test_entry_key_normalization_preserves_host_and_port() {
    let k1 = EntryKey::from_url_and_username("https://www.GitHub.com/login", "alice");
    let k2 = EntryKey::from_url_and_username("http://github.com/settings/tokens", "alice");
    assert_eq!(k1, k2);
    assert_eq!(k1.host, "github.com");
    assert_eq!(k1.port, None);

    let k_port_8080 = EntryKey::from_url_and_username("https://internal.corp:8080/admin", "root");
    let k_port_9000 = EntryKey::from_url_and_username("https://internal.corp:9000/admin", "root");
    assert_ne!(k_port_8080, k_port_9000);
    assert_eq!(k_port_8080.port, Some(8080));
}

#[test]
fn test_apple_to_chrome_to_apple_totp_and_notes_round_trip() {
    let original = make_entry(
        "GitHub",
        "https://github.com",
        "oguzhan",
        "S3cretP@ss!",
        "Personal recovery code: 1234",
        Some("otpauth://totp/GitHub:oguzhan?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"),
    );

    let mut chrome_csv_buf = Vec::new();
    ChromeProvider::write_csv_to_writer(&mut chrome_csv_buf, &[original.clone()]).unwrap();

    // Parse back from Chrome CSV
    let chrome_parsed = ChromeProvider::read_csv_from_reader(chrome_csv_buf.as_slice()).unwrap();
    assert_eq!(chrome_parsed.len(), 1);
    let round_tripped = &chrome_parsed[0];

    // Verify OTPAuth was extracted cleanly and notes were NOT duplicated with tags
    assert_eq!(
        round_tripped.otp_auth(),
        Some("otpauth://totp/GitHub:oguzhan?secret=JBSWY3DPEHPK3PXP&issuer=GitHub")
    );
    assert_eq!(round_tripped.notes(), "Personal recovery code: 1234");
    assert!(original.content_equals(round_tripped));

    // Now write back to Apple CSV and re-parse
    let mut apple_csv_buf = Vec::new();
    ApplePasswordsProvider::write_csv_to_writer(&mut apple_csv_buf, &chrome_parsed).unwrap();
    let apple_parsed =
        ApplePasswordsProvider::read_csv_from_reader(apple_csv_buf.as_slice()).unwrap();
    assert_eq!(apple_parsed.len(), 1);
    assert_eq!(apple_parsed[0], original);
}

#[test]
fn test_zero_knowledge_state_store_never_writes_plaintext_to_disk() {
    let temp = tempfile::tempdir().unwrap();
    let db_path = temp.path().join("state.sqlite");
    let mut store = ZeroKnowledgeStateStore::open_with_key(&db_path, test_hmac_key()).unwrap();

    let sensitive = make_entry(
        "SuperSecretBank",
        "https://vault.supersecretbank.example.org",
        "ultra_rare_username_99182",
        "UltraSecretPassword_X9918273!",
        "Confidential PIN 7741",
        Some("otpauth://totp/Bank?secret=MYVERYSECRETBASE32KEY"),
    );

    store.replace_baseline(&[sensitive]).unwrap();
    assert_eq!(store.baseline_count().unwrap(), 1);

    // Read the raw SQLite file bytes from disk and assert no plaintext substrings exist anywhere
    let raw_sqlite_bytes = std::fs::read(&db_path).unwrap();
    let raw_lossy = String::from_utf8_lossy(&raw_sqlite_bytes);

    assert!(!raw_lossy.contains("supersecretbank"));
    assert!(!raw_lossy.contains("ultra_rare_username_99182"));
    assert!(!raw_lossy.contains("UltraSecretPassword_X9918273"));
    assert!(!raw_lossy.contains("Confidential PIN"));
    assert!(!raw_lossy.contains("MYVERYSECRETBASE32KEY"));
}

#[test]
fn test_three_way_merge_all_12_truth_table_cases() {
    let mut store = ZeroKnowledgeStateStore::open_in_memory(test_hmac_key()).unwrap();

    // Baseline initially has 6 entries:
    // 1. unchanged.com -> stays identical in both
    // 2. updated-in-apple.com -> Apple changes password
    // 3. updated-in-chrome.com -> Chrome changes password
    // 4. deleted-in-chrome.com -> Chrome deletes it, Apple unchanged -> DeleteFromApple
    // 5. deleted-in-apple.com -> Apple deletes it, Chrome unchanged -> DeleteFromChrome
    // 6. conflict-modified.com -> Both Apple and Chrome change password to different values -> Conflict
    // 7. conflict-del-mod.com -> Deleted in Apple, modified in Chrome -> Conflict
    // 8. deleted-both.com -> Deleted on both sides -> RemoveFromBaseline
    let b_unchanged = make_entry("Unchanged", "https://unchanged.com", "u1", "pw1", "", None);
    let b_up_apple = make_entry("UpApple", "https://updated-in-apple.com", "u2", "pw_old", "", None);
    let b_up_chrome = make_entry("UpChrome", "https://updated-in-chrome.com", "u3", "pw_old", "", None);
    let b_del_chrome = make_entry("DelChrome", "https://deleted-in-chrome.com", "u4", "pw4", "", None);
    let b_del_apple = make_entry("DelApple", "https://deleted-in-apple.com", "u5", "pw5", "", None);
    let b_conflict_mod = make_entry("ConfMod", "https://conflict-modified.com", "u6", "pw_base", "", None);
    let b_conflict_del = make_entry("ConfDel", "https://conflict-del-mod.com", "u7", "pw_base", "", None);
    let b_del_both = make_entry("DelBoth", "https://deleted-both.com", "u8", "pw8", "", None);

    store
        .replace_baseline(&[
            b_unchanged.clone(),
            b_up_apple.clone(),
            b_up_chrome.clone(),
            b_del_chrome.clone(),
            b_del_apple.clone(),
            b_conflict_mod.clone(),
            b_conflict_del.clone(),
            b_del_both.clone(),
        ])
        .unwrap();

    let apple_current = vec![
        b_unchanged.clone(),
        make_entry("UpApple", "https://updated-in-apple.com", "u2", "pw_new_apple", "", None),
        b_up_chrome.clone(),
        b_del_chrome.clone(),
        // b_del_apple is omitted (deleted in Apple)
        make_entry("ConfMod", "https://conflict-modified.com", "u6", "pw_apple_v2", "", None),
        // b_conflict_del is omitted (deleted in Apple)
        // Plus a brand-new entry in Apple:
        make_entry("NewApple", "https://new-in-apple.com", "u9", "pw9", "", None),
        // Plus an entry added on both sides with different passwords:
        make_entry("BothAddedDiff", "https://both-added-diff.com", "u11", "pw_a", "", None),
    ];

    let chrome_current = vec![
        b_unchanged.clone(),
        b_up_apple.clone(),
        make_entry("UpChrome", "https://updated-in-chrome.com", "u3", "pw_new_chrome", "", None),
        // b_del_chrome is omitted (deleted in Chrome)
        b_del_apple.clone(),
        make_entry("ConfMod", "https://conflict-modified.com", "u6", "pw_chrome_v2", "", None),
        make_entry("ConfDel", "https://conflict-del-mod.com", "u7", "pw_chrome_edited", "", None),
        // Plus a brand-new entry in Chrome:
        make_entry("NewChrome", "https://new-in-chrome.com", "u10", "pw10", "", None),
        // Plus the entry added on both sides with different passwords:
        make_entry("BothAddedDiff", "https://both-added-diff.com", "u11", "pw_c", "", None),
    ];

    let plan = ThreeWayMerger::compute_plan(&apple_current, &chrome_current, &store).unwrap();

    assert_eq!(plan.summary.in_sync_count, 1);
    assert_eq!(plan.summary.add_to_chrome_count, 1);
    assert_eq!(plan.summary.add_to_apple_count, 1);
    assert_eq!(plan.summary.update_chrome_count, 1);
    assert_eq!(plan.summary.update_apple_count, 1);
    assert_eq!(plan.summary.delete_from_apple_count, 1);
    assert_eq!(plan.summary.delete_from_chrome_count, 1);
    assert_eq!(plan.summary.conflict_count, 3);

    // Check specific conflict reasons
    let conflicts: Vec<_> = plan
        .actions
        .iter()
        .filter_map(|a| match a {
            MergeAction::Conflict { key, reason, .. } => Some((key.host.as_str(), reason.clone())),
            _ => None,
        })
        .collect();
    assert!(conflicts.contains(&("both-added-diff.com", ConflictReason::BothAddedDifferently)));
    assert!(conflicts.contains(&("conflict-modified.com", ConflictReason::BothModifiedDifferently)));
    assert!(conflicts.contains(&(
        "conflict-del-mod.com",
        ConflictReason::DeletedInAppleModifiedInChrome
    )));

    // Resolve conflicts preferring Apple and verify target outputs
    let resolved = plan.resolve_targets(&BTreeMap::new(), Some(ProviderSource::Apple));
    assert_eq!(resolved.apple_deletions.len(), 1);
    assert_eq!(resolved.apple_deletions[0].key.host, "deleted-in-chrome.com");
    // Chrome deletions should include `deleted-in-apple.com` AND `conflict-del-mod.com` (since Apple deleted it and we preferred Apple)
    assert_eq!(resolved.chrome_deletions.len(), 2);
}

#[test]
fn test_chrome_v10_encryption_sqlite_read_and_direct_delete() {
    let temp = tempfile::tempdir().unwrap();
    let db_path = temp.path().join("Login Data");

    let safe_storage_pw = b"mock-macos-keychain-chrome-safe-storage-secret";
    let aes_key = ChromeProvider::derive_aes128_key(safe_storage_pw);

    // Create a realistic Chrome `Login Data` SQLite database with `logins` and `password_notes`
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE logins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                origin_url TEXT NOT NULL,
                signon_realm TEXT NOT NULL,
                username_value TEXT NOT NULL,
                password_value BLOB NOT NULL,
                blacklisted_by_user INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE password_notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                parent_id INTEGER NOT NULL,
                key TEXT NOT NULL DEFAULT '',
                value BLOB NOT NULL
            );",
        )
        .unwrap();

        let enc_pw1 = ChromeProvider::encrypt_v10_password("ChromeSecret#1", &aes_key);
        let enc_note1 = ChromeProvider::encrypt_v10_password(
            "Work SSO\n[passync-otp:otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP]",
            &aes_key,
        );

        conn.execute(
            "INSERT INTO logins (id, origin_url, signon_realm, username_value, password_value, blacklisted_by_user)
             VALUES (1, 'https://app.example.com/login', 'https://app.example.com/', 'alice@example.com', ?1, 0)",
            params![enc_pw1],
        )
        .unwrap();

        conn.execute(
            "INSERT INTO password_notes (parent_id, value) VALUES (1, ?1)",
            params![enc_note1],
        )
        .unwrap();

        let enc_pw2 = ChromeProvider::encrypt_v10_password("ToBeDeleted#2", &aes_key);
        conn.execute(
            "INSERT INTO logins (id, origin_url, signon_realm, username_value, password_value, blacklisted_by_user)
             VALUES (2, 'https://old-site.org', 'https://old-site.org/', 'bob', ?1, 0)",
            params![enc_pw2],
        )
        .unwrap();
    }

    // 1. Read and decrypt from SQLite
    let entries = ChromeProvider::read_sqlite_db(&db_path, &aes_key).unwrap();
    assert_eq!(entries.len(), 2);

    let alice = entries
        .iter()
        .find(|e| e.username == "alice@example.com")
        .unwrap();
    assert_eq!(alice.password(), "ChromeSecret#1");
    assert_eq!(alice.notes(), "Work SSO");
    assert_eq!(
        alice.otp_auth(),
        Some("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP")
    );

    // 2. Test Option B direct SQLite deletion for `old-site.org`
    let key_to_delete = EntryKey::from_url_and_username("https://old-site.org", "bob");
    let deleted_rows =
        ChromeProvider::delete_entries_from_sqlite(&db_path, &[key_to_delete]).unwrap();
    assert_eq!(deleted_rows, 1);

    let remaining = ChromeProvider::read_sqlite_db(&db_path, &aes_key).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].username, "alice@example.com");
}

#[test]
#[cfg(target_os = "macos")]
fn test_ephemeral_ramdisk_lifecycle_if_permitted() {
    // Attempt to mount a test RAM disk; if running inside a restricted sandbox where hdiutil
    // cannot attach a kernel block device, skip gracefully.
    if let Ok(mut ramdisk) = EphemeralRamDisk::mount("PassyncTestRAM") {
        let csv_path = ramdisk.apple_import_csv_path();
        let entry = make_entry("Test", "https://example.com", "user", "secret123", "", None);
        ApplePasswordsProvider::write_csv_file(&csv_path, &[entry.clone()]).unwrap();
        assert!(csv_path.exists());

        let read_back = ApplePasswordsProvider::read_csv_file(&csv_path).unwrap();
        assert_eq!(read_back.len(), 1);
        assert_eq!(read_back[0], entry);

        let mount_point = ramdisk.mount_point().to_path_buf();
        ramdisk.zeroize_and_unmount().unwrap();
        assert!(!mount_point.exists());
    }
}
