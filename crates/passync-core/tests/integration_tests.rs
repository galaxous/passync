use passync_core::{
    ApplePasswordsProvider, ChromeProvider, ConflictReason, CredentialEntry, EntryKey,
    EphemeralRamDisk, MergeAction, PasswordProvider, ProviderSource, RamDiskWatcher,
    ResolveOptions, ThreeWayMerger, ZeroKnowledgeStateStore,
};
use rusqlite::{params, Connection};
use std::collections::{BTreeMap, BTreeSet};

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

    // 2. Test Option B direct SQLite deletion for `old-site.org` (with automatic pre-delete backup)
    let backup_dir = temp.path().join("backups");
    let key_to_delete = EntryKey::from_url_and_username("https://old-site.org", "bob");
    let (deleted_rows, backup_path) = ChromeProvider::delete_entries_from_sqlite_with_backup(
        &db_path,
        &[key_to_delete],
        &backup_dir,
    )
    .unwrap();
    assert_eq!(deleted_rows, 1);
    assert!(backup_path.as_ref().map(|p| p.exists()).unwrap_or(false));

    let remaining = ChromeProvider::read_sqlite_db(&db_path, &aes_key).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].username, "alice@example.com");
}

#[test]
fn test_duplicate_detection_and_rich_metadata_merge() {
    let store = ZeroKnowledgeStateStore::open_in_memory(test_hmac_key()).unwrap();

    let apple_entries = vec![
        make_entry("GitHub Old", "https://github.com", "oguz", "old_pw", "", None),
        make_entry(
            "GitHub New",
            "https://www.github.com/login",
            "oguz",
            "new_pw",
            "2FA backup",
            Some("otpauth://totp/GitHub:oguz?secret=ABCDEF"),
        ),
    ];

    let plan = ThreeWayMerger::compute_plan(&apple_entries, &[], &store).unwrap();
    assert_eq!(plan.duplicates.len(), 1);
    assert_eq!(plan.summary.duplicate_warning_count, 1);
    assert_eq!(plan.duplicates[0].source, ProviderSource::Apple);
    assert_eq!(plan.duplicates[0].occurrences, 2);
    assert!(plan.duplicates[0].passwords_differ);

    // Richer entry (with TOTP + notes) should be selected for AddToChrome
    let add_action = plan
        .actions
        .iter()
        .find_map(|a| match a {
            MergeAction::AddToChrome { apple_entry, .. } => Some(apple_entry),
            _ => None,
        })
        .unwrap();
    assert_eq!(add_action.password(), "new_pw");
    assert!(add_action.otp_auth().is_some());
}

#[test]
fn test_empty_side_safeguard_blocks_accidental_mass_deletion() {
    let mut store = ZeroKnowledgeStateStore::open_in_memory(test_hmac_key()).unwrap();
    let e1 = make_entry("Site1", "https://site1.com", "u1", "pw1", "", None);
    let e2 = make_entry("Site2", "https://site2.com", "u2", "pw2", "", None);
    store.replace_baseline(&[e1.clone(), e2.clone()]).unwrap();

    // Apple side is empty (user forgot to export Apple CSV) while baseline has 2 accounts
    let plan = ThreeWayMerger::compute_plan(&[], &[e1, e2], &store).unwrap();
    assert!(plan.empty_side_blocked.is_some());
    assert!(plan
        .empty_side_blocked
        .as_deref()
        .unwrap()
        .contains("Apple Passwords loaded 0 entries"));
}

#[test]
fn test_selective_per_row_skip_preserves_baseline_and_omits_delta() {
    let mut store = ZeroKnowledgeStateStore::open_in_memory(test_hmac_key()).unwrap();
    let base_entry = make_entry("KeepMe", "https://keepme.com", "alice", "pw_v1", "", None);
    store.replace_baseline(&[base_entry.clone()]).unwrap();

    // Chrome deleted `keepme.com`, and Apple added `newsite.com`
    let apple_current = vec![
        base_entry.clone(),
        make_entry("NewSite", "https://newsite.com", "alice", "pw_new", "", None),
    ];
    let chrome_current = vec![];

    let plan = ThreeWayMerger::compute_plan(&apple_current, &chrome_current, &store).unwrap();

    // User decides to SKIP deleting `keepme.com` from Apple
    let mut skipped = BTreeSet::new();
    skipped.insert("del_apple:keepme.com:alice".to_string());

    let resolved = plan.resolve_targets_with_options(&ResolveOptions {
        conflict_resolutions: BTreeMap::new(),
        default_prefer: None,
        skipped_action_ids: skipped,
    });

    assert_eq!(resolved.skipped_count, 1);
    assert!(resolved.apple_deletions.is_empty());
    assert_eq!(resolved.chrome_delta_imports.len(), 1);
    assert_eq!(resolved.chrome_delta_imports[0].key.host, "newsite.com");
    // Both `keepme.com` (preserved) and `newsite.com` (synced) remain in the next baseline
    assert_eq!(resolved.new_baseline_entries.len(), 2);
}

#[test]
fn test_local_state_profile_display_names_and_ramdisk_csv_scanner() {
    let temp = tempfile::tempdir().unwrap();
    let local_state_path = temp.path().join("Local State");
    std::fs::write(
        &local_state_path,
        r#"{
            "profile": {
                "info_cache": {
                    "Default": { "name": "Personal", "user_name": "oguz@gmail.com" },
                    "Profile 3": { "name": "Work", "user_name": "" }
                }
            }
        }"#,
    )
    .unwrap();

    let labels = ChromeProvider::parse_local_state_profile_names(&local_state_path);
    assert_eq!(
        labels.get("Default").map(String::as_str),
        Some("Default — Personal (oguz@gmail.com)")
    );
    assert_eq!(
        labels.get("Profile 3").map(String::as_str),
        Some("Profile 3 — Work")
    );

    // Verify RamDiskWatcher::scan_directory detects arbitrary filenames by CSV header
    std::fs::write(
        temp.path().join("Passwords.csv"),
        "Title,URL,Username,Password,Notes,OTPAuth\nExample,https://example.com,u,p,,\n",
    )
    .unwrap();
    std::fs::write(
        temp.path().join("Google Passwords.csv"),
        "name,url,username,password,note\nExample,https://example.com,u,p,\n",
    )
    .unwrap();
    let scan = RamDiskWatcher::scan_directory(temp.path());
    assert_eq!(scan.apple_csv_name.as_deref(), Some("Passwords.csv"));
    assert_eq!(scan.chrome_csv_name.as_deref(), Some("Google Passwords.csv"));

    // Verify PasswordProvider trait implementations
    let apple_prov = ApplePasswordsProvider;
    let chrome_prov = ChromeProvider;
    assert!(apple_prov.capabilities().supports_native_totp);
    assert!(chrome_prov.capabilities().supports_direct_read);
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

#[test]
fn test_chromium_family_browser_metadata_and_discovery() {
    use passync_core::ChromiumBrowser;

    assert_eq!(ChromiumBrowser::all().len(), 5);
    assert_eq!(ChromiumBrowser::from_id("brave"), ChromiumBrowser::Brave);
    assert_eq!(ChromiumBrowser::from_id("arc"), ChromiumBrowser::Arc);
    assert_eq!(ChromiumBrowser::from_id("edge"), ChromiumBrowser::Edge);
    assert_eq!(ChromiumBrowser::from_id("vivaldi"), ChromiumBrowser::Vivaldi);
    assert_eq!(ChromiumBrowser::from_id("unknown"), ChromiumBrowser::Chrome);

    assert_eq!(ChromiumBrowser::Brave.keychain_service(), "Brave Safe Storage");
    assert_eq!(ChromiumBrowser::Arc.keychain_service(), "Arc Safe Storage");
    assert_eq!(ChromiumBrowser::Edge.keychain_service(), "Microsoft Edge Safe Storage");
    assert_eq!(ChromiumBrowser::Vivaldi.keychain_service(), "Vivaldi Safe Storage");

    let installed = passync_core::ChromeProvider::discover_installed_browsers();
    assert!(!installed.is_empty());
}

#[test]
fn test_bitwarden_json_and_csv_round_trip_with_native_totp() {
    use passync_core::{BitwardenProvider, CredentialEntry};

    let entries = vec![CredentialEntry::new(
        "GitHub",
        "https://github.com/login",
        "alice@example.com",
        "Super$tr0ngPass!2026",
        "Work account",
        Some("otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub".to_string()),
    )];

    // JSON round-trip
    let mut json_buf = Vec::new();
    BitwardenProvider::write_json_to_writer(&mut json_buf, &entries).unwrap();
    let parsed_json = BitwardenProvider::read_json_from_reader(json_buf.as_slice()).unwrap();
    assert_eq!(parsed_json.len(), 1);
    assert_eq!(parsed_json[0].password(), "Super$tr0ngPass!2026");
    assert_eq!(
        parsed_json[0].otp_auth(),
        Some("otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub")
    );

    // CSV round-trip
    let mut csv_buf = Vec::new();
    BitwardenProvider::write_csv_to_writer(&mut csv_buf, &entries).unwrap();
    let parsed_csv = BitwardenProvider::read_csv_from_reader(csv_buf.as_slice()).unwrap();
    assert_eq!(parsed_csv.len(), 1);
    assert_eq!(parsed_csv[0].username, "alice@example.com");
    assert_eq!(parsed_csv[0].otp_auth(), parsed_json[0].otp_auth());
}

#[test]
fn test_password_hygiene_auditor_detects_reused_and_weak_passwords() {
    use passync_core::{CredentialEntry, PasswordHygieneAuditor};

    let entries = vec![
        CredentialEntry::new("SiteA", "https://a.example.com", "u1", "password", "", None),
        CredentialEntry::new("SiteB", "https://b.example.com", "u2", "Reused$ecret99!", "", None),
        CredentialEntry::new("SiteC", "https://c.example.com", "u3", "Reused$ecret99!", "", None),
        CredentialEntry::new(
            "SiteD",
            "https://d.example.com",
            "u4",
            "UniqueVery$trong2026!",
            "",
            Some("otpauth://totp/D:u4?secret=ABC".to_string()),
        ),
    ];

    let report = PasswordHygieneAuditor::audit(&entries);
    assert_eq!(report.total_entries, 4);
    assert_eq!(report.reused_group_count, 1);
    assert_eq!(report.reused_account_count, 2);
    assert_eq!(report.weak_password_count, 1);
    assert_eq!(report.strong_password_count, 3);
    assert_eq!(report.totp_enabled_count, 1);
    assert!(report.overall_score < 100);
}

#[test]
fn test_proton_onepassword_and_firefox_round_trip() {
    use passync_core::{
        CredentialEntry, FirefoxProvider, OnePasswordProvider, ProtonPassProvider,
    };

    let entries = vec![CredentialEntry::new(
        "ExampleApp",
        "https://example.org/login",
        "dev@example.org",
        "P@ssyncMultiProv2026!",
        "Migrated note",
        Some("otpauth://totp/Example:dev?secret=ABCDEF123456".to_string()),
    )];

    // Proton Pass CSV round-trip with native TOTP
    let mut p_buf = Vec::new();
    ProtonPassProvider::write_csv_to_writer(&mut p_buf, &entries).unwrap();
    let p_parsed = ProtonPassProvider::read_csv_from_reader(p_buf.as_slice()).unwrap();
    assert_eq!(p_parsed.len(), 1);
    assert_eq!(p_parsed[0].password(), "P@ssyncMultiProv2026!");
    assert_eq!(
        p_parsed[0].otp_auth(),
        Some("otpauth://totp/Example:dev?secret=ABCDEF123456")
    );

    // 1Password CSV round-trip with native TOTP
    let mut op_buf = Vec::new();
    OnePasswordProvider::write_csv_to_writer(&mut op_buf, &entries).unwrap();
    let op_parsed = OnePasswordProvider::read_csv_from_reader(op_buf.as_slice()).unwrap();
    assert_eq!(op_parsed.len(), 1);
    assert_eq!(op_parsed[0].username, "dev@example.org");
    assert_eq!(op_parsed[0].otp_auth(), p_parsed[0].otp_auth());

    // Firefox CSV round-trip
    let mut ff_buf = Vec::new();
    FirefoxProvider::write_csv_to_writer(&mut ff_buf, &entries).unwrap();
    let ff_parsed = FirefoxProvider::read_csv_from_reader(ff_buf.as_slice()).unwrap();
    assert_eq!(ff_parsed.len(), 1);
    assert_eq!(ff_parsed[0].password(), "P@ssyncMultiProv2026!");
}

#[test]
fn test_keepassxc_csv_round_trip_with_native_totp() {
    use passync_core::{CredentialEntry, KeePassXCProvider};

    let entries = vec![CredentialEntry::new(
        "ServerSSH",
        "https://panel.example.net",
        "ops-admin",
        "K33PassXC$ecret2026!",
        "Prod panel",
        Some("otpauth://totp/Panel:ops?secret=KPXSECRET999".to_string()),
    )];

    let mut buf = Vec::new();
    KeePassXCProvider::write_csv_to_writer(&mut buf, &entries).unwrap();
    let parsed = KeePassXCProvider::read_csv_from_reader(buf.as_slice()).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].username, "ops-admin");
    assert_eq!(parsed[0].password(), "K33PassXC$ecret2026!");
    assert_eq!(
        parsed[0].otp_auth(),
        Some("otpauth://totp/Panel:ops?secret=KPXSECRET999")
    );
}

#[test]
fn test_linux_v11_decryption_and_windows_dpapi_local_state_extraction() {
    use passync_core::ChromeProvider;

    // 1. Linux 1-iteration PBKDF2 ("peanuts") + v11 prefix round-trip
    let linux_key = ChromeProvider::derive_linux_aes128_key(b"peanuts");
    let mut v11_blob = ChromeProvider::encrypt_v10_password("LinuxSecret#2026", &linux_key);
    v11_blob[0..3].copy_from_slice(b"v11");
    let decrypted = ChromeProvider::decrypt_v10_password(&v11_blob, &linux_key).unwrap();
    assert_eq!(decrypted.as_str(), "LinuxSecret#2026");

    // 2. Windows Local State `os_crypt.encrypted_key` DPAPI payload extraction
    // Base64("DPAPI\x01\x02\x03\x04") == "RFBBUEkBAgME"
    let fake_local_state = r#"{"os_crypt":{"encrypted_key":"RFBBUEkBAgME"}}"#;
    let dpapi_blob =
        ChromeProvider::extract_windows_dpapi_key_from_local_state(fake_local_state).unwrap();
    assert_eq!(dpapi_blob, vec![1u8, 2, 3, 4]);
}

#[test]
fn test_hibp_range_parser_vault_converter_and_sync_history() {
    use passync_core::{
        convert_vault_file, BitwardenProvider, CredentialEntry, PasswordHygieneAuditor,
        ZeroKnowledgeStateStore,
    };

    // 1. HIBP k-Anonymity SHA-1 & range response parser
    let sha1 = PasswordHygieneAuditor::sha1_upper_hex(b"password");
    assert_eq!(sha1, "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
    let fake_range = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\r\n00000000000000000000000000000000000:0\r\n";
    let parsed = PasswordHygieneAuditor::parse_hibp_range_response(fake_range);
    assert_eq!(parsed.get(&sha1[5..]), Some(&3861493));

    // 2. Universal 7-provider vault converter (Bitwarden -> Apple Passwords)
    let tmp = tempfile::tempdir().unwrap();
    let in_path = tmp.path().join("bw.csv");
    let out_path = tmp.path().join("apple.csv");
    let entries = vec![CredentialEntry::new(
        "ConvertTest",
        "https://convert.example.com",
        "user@convert.io",
        "Conv$ecret2026!",
        "Lossless TOTP test",
        Some("otpauth://totp/Conv:u?secret=CONVSECRET".to_string()),
    )];
    BitwardenProvider::write_csv_file(&in_path, &entries).unwrap();
    let count = convert_vault_file("bitwarden", "apple", &in_path, &out_path).unwrap();
    assert_eq!(count, 1);

    // 3. Zero-Knowledge Sync History persistence
    let store = ZeroKnowledgeStateStore::open_in_memory([7u8; 32]).unwrap();
    store
        .record_sync_event("chrome->icloud", "chrome", "Default", 3, 1, 0)
        .unwrap();
    let hist = store.load_sync_history(10).unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].added_count, 3);
    assert_eq!(hist[0].updated_count, 1);
}

#[test]
fn test_encrypted_cold_backup_round_trip_and_tamper_detection() {
    use passync_core::{CredentialEntry, EncryptedVaultBackup};

    let entries = vec![CredentialEntry::new(
        "ColdVault",
        "https://vault.example.com",
        "owner@example.com",
        "Cold$torage2026!",
        "Encrypted USB backup",
        Some("otpauth://totp/Vault:owner?secret=COLDSECRET".to_string()),
    )];

    let mut blob = EncryptedVaultBackup::encrypt_entries(&entries, "MyMasterPassphrase!").unwrap();
    let restored =
        EncryptedVaultBackup::decrypt_entries(&blob, "MyMasterPassphrase!").unwrap();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].password(), "Cold$torage2026!");
    assert_eq!(
        restored[0].otp_auth(),
        Some("otpauth://totp/Vault:owner?secret=COLDSECRET")
    );

    // Wrong passphrase must fail MAC verification
    assert!(EncryptedVaultBackup::decrypt_entries(&blob, "WrongPassphrase").is_err());

    // 1-bit tamper in ciphertext must fail MAC verification
    let last = blob.len() - 1;
    blob[last] ^= 0x01;
    assert!(EncryptedVaultBackup::decrypt_entries(&blob, "MyMasterPassphrase!").is_err());
}
