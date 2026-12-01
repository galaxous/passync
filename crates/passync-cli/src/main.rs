use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use passync_core::{
    ApplePasswordsProvider, BitwardenProvider, ChromeProvider, ChromiumBrowser, EphemeralRamDisk,
    FirefoxProvider, KeePassXCProvider, MergeAction, OnePasswordProvider, PasswordHygieneAuditor,
    PasswordProvider, ProtonPassProvider, ProviderSource, RamDiskWatcher, ThreeWayMerger,
    ZeroKnowledgeStateStore,
};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "passync",
    version,
    about = "Zero-Disk-Plaintext 3-Way Password Manager Synchronizer (iCloud Passwords <-> Google Chrome)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum PreferSide {
    Apple,
    Chrome,
}

impl From<PreferSide> for ProviderSource {
    fn from(p: PreferSide) -> Self {
        match p {
            PreferSide::Apple => ProviderSource::Apple,
            PreferSide::Chrome => ProviderSource::Chrome,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect discovered Chrome profiles, zero-knowledge baseline state, and live Chrome SQLite counts
    Status {
        /// Also attempt to read and decrypt Chrome SQLite passwords via macOS Keychain
        #[arg(long)]
        decrypt_chrome: bool,
    },
    /// Compute a 3-way diff between an Apple Passwords CSV and Chrome (via direct SQLite or CSV)
    Diff {
        /// Path to exported Apple Passwords CSV (e.g., on /Volumes/PassyncRAM/apple_export.csv)
        #[arg(long)]
        apple_csv: PathBuf,
        /// Optional path to Chrome CSV (if omitted, reads directly from Chrome SQLite + macOS Keychain)
        #[arg(long)]
        chrome_csv: Option<PathBuf>,
        /// Chrome profile name to read when using direct SQLite (default: "Default")
        #[arg(long, default_value = "Default")]
        profile: String,
        /// Output full merge plan as JSON
        #[arg(long)]
        json: bool,
    },
    /// Run a 3-way sync session inside an ephemeral macOS RAM disk (/Volumes/PassyncRAM)
    Sync {
        /// Path to Apple Passwords CSV (if already exported)
        #[arg(long)]
        apple_csv: Option<PathBuf>,
        /// Optional Chrome CSV (if omitted, reads directly from Chrome SQLite + Keychain)
        #[arg(long)]
        chrome_csv: Option<PathBuf>,
        /// Chrome profile name (default: "Default")
        #[arg(long, default_value = "Default")]
        profile: String,
        /// Automatically resolve 3-way conflicts in favor of one side
        #[arg(long, value_enum)]
        prefer: Option<PreferSide>,
        /// Apply direct SQLite deletions to Chrome's Login Data (requires Chrome to be closed)
        #[arg(long)]
        direct_sqlite_delete: bool,
    },
    /// List all supported password vault providers and discovered local browsers
    Providers,
    /// Run a strictly in-memory Password Hygiene Audit (reused & weak passwords, zero plaintext logged)
    Audit {
        /// Chromium browser to audit (chrome, brave, arc, edge, vivaldi)
        #[arg(long, default_value = "chrome")]
        browser: String,
        /// Browser profile name (default: "Default")
        #[arg(long, default_value = "Default")]
        profile: String,
        /// Optional path to a CSV export (Apple or Chrome) instead of direct SQLite
        #[arg(long)]
        csv: Option<PathBuf>,
        /// Output audit report as JSON
        #[arg(long)]
        json: bool,
    },
}

fn default_state_db_path() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("com.galaxous.passync")
        .join("state.sqlite")
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let state_path = default_state_db_path();

    match cli.command {
        Commands::Providers => {
            let providers: Vec<Box<dyn PasswordProvider>> = vec![
                Box::new(ApplePasswordsProvider),
                Box::new(ChromeProvider),
                Box::new(BitwardenProvider),
                Box::new(ProtonPassProvider),
                Box::new(OnePasswordProvider),
                Box::new(KeePassXCProvider),
                Box::new(FirefoxProvider),
            ];
            println!("=== passync Supported Providers ===");
            for p in providers {
                let c = p.capabilities();
                println!(
                    "  - {:<16} | {:<34} | TOTP: {:<3} | Direct Read: {}",
                    p.id(),
                    p.display_name(),
                    if c.supports_native_totp { "Yes" } else { "CSV" },
                    if c.supports_direct_read { "Yes" } else { "CSV" }
                );
            }
            println!("\nDiscovered Chromium Browsers:");
            for b in ChromeProvider::discover_installed_browsers() {
                let count = ChromeProvider::discover_profiles_for_browser(b).len();
                println!("  - {} ({} profile(s))", b.display_name(), count);
            }
            let ff = FirefoxProvider::discover_profile_dirs();
            println!("Discovered Firefox Profiles: {}", ff.len());
            return Ok(());
        }
        Commands::Audit {
            browser,
            profile,
            csv,
            json,
        } => {
            let entries = if let Some(csv_path) = csv {
                ChromeProvider::read_csv_file(&csv_path)
                    .or_else(|_| ApplePasswordsProvider::read_csv_file(&csv_path))
                    .with_context(|| format!("Failed to parse CSV at {:?}", csv_path))?
            } else {
                let b = ChromiumBrowser::from_id(&browser);
                let profiles = ChromeProvider::discover_profiles_for_browser(b);
                let target = profiles
                    .into_iter()
                    .find(|p| p.profile_name == profile)
                    .with_context(|| {
                        format!("{} profile '{}' not found.", b.display_name(), profile)
                    })?;
                let key = ChromeProvider::get_macos_browser_key(b)?;
                ChromeProvider::read_profile_entries(&target, &key)?
            };

            let report = PasswordHygieneAuditor::audit(&entries);
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(());
            }

            println!("=== passync In-Memory Password Hygiene Audit ===");
            println!("Total Entries     : {}", report.total_entries);
            println!("Hygiene Score     : {}/100", report.overall_score);
            println!(
                "Reused Passwords  : {} accounts ({} groups)",
                report.reused_account_count, report.reused_group_count
            );
            println!("Weak Passwords    : {}", report.weak_password_count);
            println!("Strong Passwords  : {}", report.strong_password_count);
            println!("2FA / TOTP Saved  : {}", report.totp_enabled_count);

            if !report.reused_groups.is_empty() {
                println!("\nReused Password Groups:");
                for (i, grp) in report.reused_groups.iter().enumerate() {
                    let labels: Vec<String> = grp
                        .accounts
                        .iter()
                        .map(|a| format!("{} ({})", a.domain, a.username))
                        .collect();
                    println!("  {}. [{} accounts] {}", i + 1, grp.count, labels.join(", "));
                }
            }
            if !report.weak_findings.is_empty() {
                println!("\nWeak Passwords:");
                for w in &report.weak_findings {
                    println!(
                        "  - {} ({}) — score {}/100 ({})",
                        w.domain, w.username, w.score, w.reason
                    );
                }
            }
            return Ok(());
        }
        Commands::Status { decrypt_chrome } => {
            let store = ZeroKnowledgeStateStore::open(&state_path)?;
            let baseline_count = store.baseline_count()?;
            let last_sync = store.last_sync_timestamp()?;

            println!("=== passync Status ===");
            println!("Zero-Knowledge Baseline DB : {:?}", state_path);
            println!("Baseline Tracked Accounts  : {} (keyed BLAKE3 hashes only)", baseline_count);
            println!(
                "Last Synchronized          : {}",
                last_sync
                    .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0))
                    .map(|dt| dt.to_rfc3339())
                    .unwrap_or_else(|| "Never".to_string())
            );
            println!(
                "Chrome Running             : {}",
                if ChromeProvider::is_chrome_running() {
                    "Yes"
                } else {
                    "No (Direct SQLite deletion available)"
                }
            );

            let profiles = ChromeProvider::discover_profiles();
            println!("Discovered Chrome Profiles : {}", profiles.len());
            for p in &profiles {
                println!(
                    "  - {} (Login Data: {}, Account DB: {})",
                    p.profile_name,
                    p.login_data_path.is_some(),
                    p.account_login_data_path.is_some()
                );
            }

            if decrypt_chrome && !profiles.is_empty() {
                println!("\nQuerying macOS Keychain for 'Chrome Safe Storage'...");
                let aes_key = ChromeProvider::get_macos_chrome_key()?;
                for p in &profiles {
                    let entries = ChromeProvider::read_profile_entries(p, &aes_key)?;
                    println!(
                        "  -> Profile '{}': decrypted {} unique credentials in memory",
                        p.profile_name,
                        entries.len()
                    );
                }
            }
        }
        Commands::Diff {
            apple_csv,
            chrome_csv,
            profile,
            json,
        } => {
            let store = ZeroKnowledgeStateStore::open(&state_path)?;
            let apple_entries = ApplePasswordsProvider::read_csv_file(&apple_csv)?;
            let chrome_entries = match chrome_csv {
                Some(path) => ChromeProvider::read_csv_file(&path)?,
                None => {
                    let profiles = ChromeProvider::discover_profiles();
                    let target_prof = profiles
                        .into_iter()
                        .find(|p| p.profile_name == profile)
                        .with_context(|| format!("Chrome profile '{}' not found", profile))?;
                    let aes_key = ChromeProvider::get_macos_chrome_key()?;
                    ChromeProvider::read_profile_entries(&target_prof, &aes_key)?
                }
            };

            let plan = ThreeWayMerger::compute_plan(&apple_entries, &chrome_entries, &store)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&plan)?);
            } else {
                print_human_plan(&plan);
            }
        }
        Commands::Sync {
            apple_csv,
            chrome_csv,
            profile,
            prefer,
            direct_sqlite_delete,
        } => {
            let mut store = ZeroKnowledgeStateStore::open(&state_path)?;
            let mut ramdisk = EphemeralRamDisk::mount_default()
                .context("Failed to mount ephemeral RAM disk (/Volumes/PassyncRAM)")?;
            println!(
                "Mounted ephemeral RAM disk at {:?} ({})",
                ramdisk.mount_point(),
                ramdisk.device_node()
            );

            let apple_path = if let Some(explicit) = apple_csv {
                explicit
            } else {
                let mut detected = RamDiskWatcher::scan_directory(ramdisk.mount_point())
                    .apple_csv_path
                    .map(PathBuf::from);
                if detected.is_none() {
                    println!(
                        "Opening Apple Passwords.app — choose File -> Export All Passwords to File... and save into {:?}",
                        ramdisk.mount_point()
                    );
                    println!("Waiting up to 180s for Apple Passwords CSV on /Volumes/PassyncRAM (Ctrl+C to cancel)...");
                    #[cfg(target_os = "macos")]
                    {
                        let _ = ApplePasswordsProvider::open_passwords_app();
                    }
                    for _ in 0..360 {
                        std::thread::sleep(std::time::Duration::from_millis(500));
                        if let Some(found) = RamDiskWatcher::scan_directory(ramdisk.mount_point())
                            .apple_csv_path
                        {
                            println!("✓ Auto-detected Apple Passwords CSV: {}", found);
                            detected = Some(PathBuf::from(found));
                            break;
                        }
                    }
                }
                detected.ok_or_else(|| {
                    anyhow::anyhow!(
                        "Timed out waiting for Apple Passwords CSV on {:?}.",
                        ramdisk.mount_point()
                    )
                })?
            };

            let apple_entries = ApplePasswordsProvider::read_csv_file(&apple_path)?;
            let profiles = ChromeProvider::discover_profiles();
            let target_prof_opt = profiles
                .iter()
                .find(|p| p.profile_name == profile)
                .cloned();

            let auto_chrome_csv = chrome_csv.or_else(|| {
                RamDiskWatcher::scan_directory(ramdisk.mount_point())
                    .chrome_csv_path
                    .map(PathBuf::from)
            });

            let chrome_entries = match auto_chrome_csv {
                Some(path) => ChromeProvider::read_csv_file(&path)?,
                None => {
                    let target_prof = target_prof_opt
                        .as_ref()
                        .with_context(|| format!("Chrome profile '{}' not found", profile))?;
                    let aes_key = ChromeProvider::get_macos_chrome_key()?;
                    ChromeProvider::read_profile_entries(target_prof, &aes_key)?
                }
            };

            let plan = ThreeWayMerger::compute_plan(&apple_entries, &chrome_entries, &store)?;
            print_human_plan(&plan);

            let resolved =
                plan.resolve_targets(&BTreeMap::new(), prefer.map(ProviderSource::from));

            let out_apple = ramdisk.apple_import_csv_path();
            let out_chrome = ramdisk.chrome_import_csv_path();
            ApplePasswordsProvider::write_csv_file(&out_apple, &resolved.apple_delta_imports)?;
            ChromeProvider::write_csv_file(&out_chrome, &resolved.chrome_delta_imports)?;

            println!("\nWrote in-memory import CSVs to RAM disk:");
            println!(
                "  - Apple Passwords Import ({} entries): {:?}",
                resolved.apple_delta_imports.len(),
                out_apple
            );
            println!(
                "  - Chrome Import          ({} entries): {:?}",
                resolved.chrome_delta_imports.len(),
                out_chrome
            );

            if !resolved.chrome_deletions.is_empty() {
                let keys_to_del: Vec<_> = resolved
                    .chrome_deletions
                    .iter()
                    .map(|e| e.key.clone())
                    .collect();

                if direct_sqlite_delete {
                    if ChromeProvider::is_chrome_running() {
                        println!(
                            "\n[!] Chrome is running; cannot run direct SQLite deletion. Use deep links or close Chrome first:"
                        );
                    } else if let Some(prof) = &target_prof_opt {
                        let mut removed = 0;
                        if let Some(db) = &prof.login_data_path {
                            removed += ChromeProvider::delete_entries_from_sqlite(db, &keys_to_del)?;
                        }
                        if let Some(db) = &prof.account_login_data_path {
                            removed += ChromeProvider::delete_entries_from_sqlite(db, &keys_to_del)?;
                        }
                        println!(
                            "\n[+] Directly deleted {} row(s) from Chrome SQLite database.",
                            removed
                        );
                    }
                }

                println!("\nChrome Deletions (Option B Deep Links):");
                for del in &resolved.chrome_deletions {
                    println!(
                        "  - {} -> {}",
                        del.key,
                        ChromeProvider::deep_link_url(Some(&del.key.host))
                    );
                }
            }

            if !resolved.apple_deletions.is_empty() {
                println!("\nApple Passwords Deletions:");
                for del in &resolved.apple_deletions {
                    println!(
                        "  - {} -> {}",
                        del.key,
                        ApplePasswordsProvider::deep_link_url(Some(&del.key.host))
                    );
                }
            }

            store.replace_baseline(&resolved.new_baseline_entries)?;
            println!(
                "\nUpdated Zero-Knowledge Baseline ({} hashed records).",
                resolved.new_baseline_entries.len()
            );

            ramdisk.zeroize_and_unmount()?;
            println!("Zeroized and unmounted ephemeral RAM disk.");
        }
    }

    Ok(())
}

fn print_human_plan(plan: &passync_core::MergePlan) {
    println!("\n=== 3-Way Merge Summary ===");
    println!("  In Sync              : {}", plan.summary.in_sync_count);
    println!("  + Add to Chrome      : {}", plan.summary.add_to_chrome_count);
    println!("  + Add to Apple       : {}", plan.summary.add_to_apple_count);
    println!("  ~ Update Chrome      : {}", plan.summary.update_chrome_count);
    println!("  ~ Update Apple       : {}", plan.summary.update_apple_count);
    println!("  - Delete from Chrome : {}", plan.summary.delete_from_chrome_count);
    println!("  - Delete from Apple  : {}", plan.summary.delete_from_apple_count);
    println!("  ! Conflicts          : {}", plan.summary.conflict_count);

    for action in &plan.actions {
        match action {
            MergeAction::AddToChrome { key, apple_entry } => {
                println!(
                    "  [+ Chrome] {} (TOTP: {})",
                    key,
                    apple_entry.otp_auth().is_some()
                );
            }
            MergeAction::AddToApple { key, chrome_entry } => {
                println!(
                    "  [+ Apple ] {} (TOTP: {})",
                    key,
                    chrome_entry.otp_auth().is_some()
                );
            }
            MergeAction::UpdateChrome { key, .. } => {
                println!("  [~ Chrome] {} (Updated in Apple -> Apply to Chrome)", key);
            }
            MergeAction::UpdateApple { key, .. } => {
                println!("  [~ Apple ] {} (Updated in Chrome -> Apply to Apple)", key);
            }
            MergeAction::DeleteFromChrome { key, .. } => {
                println!(
                    "  [- Chrome] {} (Deleted in Apple -> Propagate to Chrome)",
                    key
                );
            }
            MergeAction::DeleteFromApple { key, .. } => {
                println!(
                    "  [- Apple ] {} (Deleted in Chrome -> Propagate to Apple)",
                    key
                );
            }
            MergeAction::Conflict { key, reason, .. } => {
                println!("  [! CONFLICT] {} ({:?})", key, reason);
            }
            _ => {}
        }
    }
}
