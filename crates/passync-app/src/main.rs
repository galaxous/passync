#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use passync_core::{
    ApplePasswordsProvider, ChromeProvider, ConflictReason, CredentialEntry, EntryKey,
    EphemeralRamDisk, MergeAction, MergePlan, MergeSummary, ProviderSource, ThreeWayMerger,
    ZeroKnowledgeStateStore,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    Emitter, Manager, State,
};

struct AppSessionState {
    ramdisk: Mutex<Option<EphemeralRamDisk>>,
    last_apple_entries: Mutex<Vec<CredentialEntry>>,
    last_chrome_entries: Mutex<Vec<CredentialEntry>>,
    last_plan: Mutex<Option<MergePlan>>,
    watcher_active: Mutex<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppStatusDto {
    pub baseline_count: usize,
    pub last_sync_iso: Option<String>,
    pub chrome_running: bool,
    pub chrome_profiles: Vec<String>,
    pub active_profile: String,
    pub ramdisk_mounted: bool,
    pub ramdisk_path: Option<String>,
    pub apple_export_expected_path: Option<String>,
    pub apple_export_detected: bool,
    pub watcher_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiDiffItemDto {
    pub id: String,
    pub domain: String,
    pub username: String,
    pub action_type: String,
    pub title: String,
    pub url: String,
    pub apple_password: Option<String>,
    pub chrome_password: Option<String>,
    pub notes: String,
    pub has_totp: bool,
    pub totp_uri: Option<String>,
    pub conflict_reason: Option<String>,
    pub chrome_deep_link: String,
    pub apple_deep_link: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiDiffResponseDto {
    pub summary: MergeSummary,
    pub items: Vec<UiDiffItemDto>,
    pub chrome_entry_count: usize,
    pub apple_entry_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConflictChoiceDto {
    pub host: String,
    pub port: Option<u16>,
    pub username: String,
    pub prefer: String, // "apple" | "chrome"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplySyncRequestDto {
    pub profile: String,
    pub conflict_choices: Vec<ConflictChoiceDto>,
    pub default_prefer: Option<String>,
    pub direct_sqlite_delete: bool,
    pub unmount_ramdisk_after: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplySyncResultDto {
    pub apple_import_csv_path: Option<String>,
    pub chrome_import_csv_path: Option<String>,
    pub apple_delta_count: usize,
    pub chrome_delta_count: usize,
    pub chrome_sqlite_deleted_count: usize,
    pub new_baseline_count: usize,
    pub message: String,
}

fn default_state_db_path() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("com.galaxous.passync")
        .join("state.sqlite")
}

#[tauri::command]
fn get_app_status(
    state: State<'_, AppSessionState>,
    profile: Option<String>,
) -> Result<AppStatusDto, String> {
    let store =
        ZeroKnowledgeStateStore::open(&default_state_db_path()).map_err(|e| e.to_string())?;
    let baseline_count = store.baseline_count().map_err(|e| e.to_string())?;
    let last_sync_iso = store
        .last_sync_timestamp()
        .map_err(|e| e.to_string())?
        .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0))
        .map(|dt| dt.to_rfc3339());

    let profiles = ChromeProvider::discover_profiles();
    let profile_names: Vec<String> = profiles.iter().map(|p| p.profile_name.clone()).collect();
    let active_profile = profile
        .or_else(|| profile_names.first().cloned())
        .unwrap_or_else(|| "Default".to_string());

    let guard = state.ramdisk.lock().unwrap();
    let (ramdisk_mounted, ramdisk_path, apple_export_expected_path, apple_export_detected) =
        match guard.as_ref() {
            Some(rd) => {
                let exp = rd.apple_export_csv_path();
                let exists = exp.exists();
                (
                    true,
                    Some(rd.mount_point().to_string_lossy().to_string()),
                    Some(exp.to_string_lossy().to_string()),
                    exists,
                )
            }
            None => (false, None, None, false),
        };

    let watcher_active = *state.watcher_active.lock().unwrap();

    Ok(AppStatusDto {
        baseline_count,
        last_sync_iso,
        chrome_running: ChromeProvider::is_chrome_running(),
        chrome_profiles: profile_names,
        active_profile,
        ramdisk_mounted,
        ramdisk_path,
        apple_export_expected_path,
        apple_export_detected,
        watcher_active,
    })
}

#[tauri::command]
fn mount_ramdisk_session(
    state: State<'_, AppSessionState>,
    profile: Option<String>,
) -> Result<AppStatusDto, String> {
    {
        let mut guard = state.ramdisk.lock().unwrap();
        if guard.is_none() {
            let rd = EphemeralRamDisk::mount_default().map_err(|e| e.to_string())?;
            *guard = Some(rd);
        }
    }
    get_app_status(state, profile)
}

#[tauri::command]
fn unmount_ramdisk_session(
    state: State<'_, AppSessionState>,
    profile: Option<String>,
) -> Result<AppStatusDto, String> {
    {
        let mut guard = state.ramdisk.lock().unwrap();
        if let Some(mut rd) = guard.take() {
            rd.zeroize_and_unmount().map_err(|e| e.to_string())?;
        }
    }
    get_app_status(state, profile)
}

#[tauri::command]
fn compute_three_way_diff(
    state: State<'_, AppSessionState>,
    profile: String,
    apple_csv_override: Option<String>,
    chrome_csv_override: Option<String>,
) -> Result<UiDiffResponseDto, String> {
    let store =
        ZeroKnowledgeStateStore::open(&default_state_db_path()).map_err(|e| e.to_string())?;

    // 1. Load Apple Passwords entries from RAM disk or explicit CSV path
    let apple_csv_path = if let Some(custom) = apple_csv_override.filter(|s| !s.trim().is_empty()) {
        PathBuf::from(custom)
    } else {
        let guard = state.ramdisk.lock().unwrap();
        let rd = guard.as_ref().ok_or_else(|| {
            "RAM disk is not mounted. Click 'Mount Ephemeral RAM Disk' or specify an Apple Passwords CSV path.".to_string()
        })?;
        rd.apple_export_csv_path()
    };

    let apple_entries = if apple_csv_path.exists() {
        ApplePasswordsProvider::read_csv_file(&apple_csv_path).map_err(|e| e.to_string())?
    } else {
        Vec::new()
    };

    // 2. Load Chrome entries directly from SQLite + macOS Keychain (or optional CSV override)
    let chrome_entries = if let Some(custom_chrome) =
        chrome_csv_override.filter(|s| !s.trim().is_empty())
    {
        ChromeProvider::read_csv_file(&PathBuf::from(custom_chrome)).map_err(|e| e.to_string())?
    } else {
        let profiles = ChromeProvider::discover_profiles();
        let target_prof = profiles
            .into_iter()
            .find(|p| p.profile_name == profile)
            .ok_or_else(|| format!("Chrome profile '{}' not found", profile))?;
        let aes_key = ChromeProvider::get_macos_chrome_key().map_err(|e| e.to_string())?;
        ChromeProvider::read_profile_entries(&target_prof, &aes_key).map_err(|e| e.to_string())?
    };

    let plan = ThreeWayMerger::compute_plan(&apple_entries, &chrome_entries, &store)
        .map_err(|e| e.to_string())?;

    let mut items = Vec::new();
    for action in &plan.actions {
        if let Some(dto) = map_action_to_dto(action) {
            items.push(dto);
        }
    }

    let summary = plan.summary.clone();
    let apple_count = apple_entries.len();
    let chrome_count = chrome_entries.len();

    *state.last_apple_entries.lock().unwrap() = apple_entries;
    *state.last_chrome_entries.lock().unwrap() = chrome_entries;
    *state.last_plan.lock().unwrap() = Some(plan);

    Ok(UiDiffResponseDto {
        summary,
        items,
        chrome_entry_count: chrome_count,
        apple_entry_count: apple_count,
    })
}

#[tauri::command]
fn apply_sync_plan(
    state: State<'_, AppSessionState>,
    req: ApplySyncRequestDto,
) -> Result<ApplySyncResultDto, String> {
    let plan = state
        .last_plan
        .lock()
        .unwrap()
        .clone()
        .ok_or_else(|| "No active 3-way diff plan computed yet.".to_string())?;

    let mut resolutions = BTreeMap::new();
    for choice in &req.conflict_choices {
        let key = EntryKey {
            host: choice.host.clone(),
            port: choice.port,
            username: choice.username.clone(),
        };
        let src = match choice.prefer.as_str() {
            "apple" => Some(ProviderSource::Apple),
            "chrome" => Some(ProviderSource::Chrome),
            _ => None,
        };
        resolutions.insert(key, src);
    }

    let default_prefer = match req.default_prefer.as_deref() {
        Some("apple") => Some(ProviderSource::Apple),
        Some("chrome") => Some(ProviderSource::Chrome),
        _ => None,
    };

    let resolved = plan.resolve_targets(&resolutions, default_prefer);

    let (apple_import_csv_path, chrome_import_csv_path) = {
        let mut guard = state.ramdisk.lock().unwrap();
        if guard.is_none() {
            *guard = Some(EphemeralRamDisk::mount_default().map_err(|e| e.to_string())?);
        }
        let rd = guard.as_ref().unwrap();
        let a_path = rd.apple_import_csv_path();
        let c_path = rd.chrome_import_csv_path();
        ApplePasswordsProvider::write_csv_file(&a_path, &resolved.apple_delta_imports)
            .map_err(|e| e.to_string())?;
        ChromeProvider::write_csv_file(&c_path, &resolved.chrome_delta_imports)
            .map_err(|e| e.to_string())?;
        (
            Some(a_path.to_string_lossy().to_string()),
            Some(c_path.to_string_lossy().to_string()),
        )
    };

    let mut chrome_sqlite_deleted_count = 0usize;
    if req.direct_sqlite_delete && !resolved.chrome_deletions.is_empty() {
        if ChromeProvider::is_chrome_running() {
            return Err(
                "Google Chrome is currently running. Close Chrome to run Direct SQLite Deletion, or use the one-click Chrome Deep Links."
                    .to_string(),
            );
        }
        let profiles = ChromeProvider::discover_profiles();
        if let Some(prof) = profiles.into_iter().find(|p| p.profile_name == req.profile) {
            let keys_to_del: Vec<_> = resolved
                .chrome_deletions
                .iter()
                .map(|e| e.key.clone())
                .collect();
            if let Some(db) = &prof.login_data_path {
                chrome_sqlite_deleted_count +=
                    ChromeProvider::delete_entries_from_sqlite(db, &keys_to_del)
                        .map_err(|e| e.to_string())?;
            }
            if let Some(db) = &prof.account_login_data_path {
                chrome_sqlite_deleted_count +=
                    ChromeProvider::delete_entries_from_sqlite(db, &keys_to_del)
                        .map_err(|e| e.to_string())?;
            }
        }
    }

    let mut store =
        ZeroKnowledgeStateStore::open(&default_state_db_path()).map_err(|e| e.to_string())?;
    store
        .replace_baseline(&resolved.new_baseline_entries)
        .map_err(|e| e.to_string())?;

    if req.unmount_ramdisk_after {
        let mut guard = state.ramdisk.lock().unwrap();
        if let Some(mut rd) = guard.take() {
            rd.zeroize_and_unmount().map_err(|e| e.to_string())?;
        }
    }

    Ok(ApplySyncResultDto {
        apple_import_csv_path,
        chrome_import_csv_path,
        apple_delta_count: resolved.apple_delta_imports.len(),
        chrome_delta_count: resolved.chrome_delta_imports.len(),
        chrome_sqlite_deleted_count,
        new_baseline_count: resolved.new_baseline_entries.len(),
        message: format!(
            "3-way sync applied! Baseline updated with {} zero-knowledge BLAKE3 records.",
            resolved.new_baseline_entries.len()
        ),
    })
}

#[tauri::command]
fn open_external_deep_link(target: String, domain: Option<String>) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        if target == "apple" {
            ApplePasswordsProvider::open_passwords_app().map_err(|e| e.to_string())?;
        } else if target == "chrome" {
            let url = ChromeProvider::deep_link_url(domain.as_deref());
            std::process::Command::new("open")
                .args(["-a", "Google Chrome", &url])
                .status()
                .map_err(|e| e.to_string())?;
        } else if target == "ramdisk" {
            std::process::Command::new("open")
                .arg("/Volumes/PassyncRAM")
                .status()
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn map_action_to_dto(action: &MergeAction) -> Option<UiDiffItemDto> {
    match action {
        MergeAction::AddToChrome { key, apple_entry } => Some(UiDiffItemDto {
            id: format!("add_chrome:{}:{}", key.display_domain(), key.username),
            domain: key.display_domain(),
            username: key.username.clone(),
            action_type: "add_to_chrome".to_string(),
            title: apple_entry.title.clone(),
            url: apple_entry.url.clone(),
            apple_password: Some(apple_entry.password().to_string()),
            chrome_password: None,
            notes: apple_entry.notes().to_string(),
            has_totp: apple_entry.otp_auth().is_some(),
            totp_uri: apple_entry.otp_auth().map(|s| s.to_string()),
            conflict_reason: None,
            chrome_deep_link: ChromeProvider::deep_link_url(Some(&key.host)),
            apple_deep_link: ApplePasswordsProvider::deep_link_url(Some(&key.host)),
        }),
        MergeAction::AddToApple { key, chrome_entry } => Some(UiDiffItemDto {
            id: format!("add_apple:{}:{}", key.display_domain(), key.username),
            domain: key.display_domain(),
            username: key.username.clone(),
            action_type: "add_to_apple".to_string(),
            title: chrome_entry.title.clone(),
            url: chrome_entry.url.clone(),
            apple_password: None,
            chrome_password: Some(chrome_entry.password().to_string()),
            notes: chrome_entry.notes().to_string(),
            has_totp: chrome_entry.otp_auth().is_some(),
            totp_uri: chrome_entry.otp_auth().map(|s| s.to_string()),
            conflict_reason: None,
            chrome_deep_link: ChromeProvider::deep_link_url(Some(&key.host)),
            apple_deep_link: ApplePasswordsProvider::deep_link_url(Some(&key.host)),
        }),
        MergeAction::UpdateChrome {
            key,
            old_chrome,
            new_apple,
        } => Some(UiDiffItemDto {
            id: format!("upd_chrome:{}:{}", key.display_domain(), key.username),
            domain: key.display_domain(),
            username: key.username.clone(),
            action_type: "update_chrome".to_string(),
            title: new_apple.title.clone(),
            url: new_apple.url.clone(),
            apple_password: Some(new_apple.password().to_string()),
            chrome_password: Some(old_chrome.password().to_string()),
            notes: new_apple.notes().to_string(),
            has_totp: new_apple.otp_auth().is_some(),
            totp_uri: new_apple.otp_auth().map(|s| s.to_string()),
            conflict_reason: None,
            chrome_deep_link: ChromeProvider::deep_link_url(Some(&key.host)),
            apple_deep_link: ApplePasswordsProvider::deep_link_url(Some(&key.host)),
        }),
        MergeAction::UpdateApple {
            key,
            old_apple,
            new_chrome,
        } => Some(UiDiffItemDto {
            id: format!("upd_apple:{}:{}", key.display_domain(), key.username),
            domain: key.display_domain(),
            username: key.username.clone(),
            action_type: "update_apple".to_string(),
            title: new_chrome.title.clone(),
            url: new_chrome.url.clone(),
            apple_password: Some(old_apple.password().to_string()),
            chrome_password: Some(new_chrome.password().to_string()),
            notes: new_chrome.notes().to_string(),
            has_totp: new_chrome.otp_auth().is_some(),
            totp_uri: new_chrome.otp_auth().map(|s| s.to_string()),
            conflict_reason: None,
            chrome_deep_link: ChromeProvider::deep_link_url(Some(&key.host)),
            apple_deep_link: ApplePasswordsProvider::deep_link_url(Some(&key.host)),
        }),
        MergeAction::DeleteFromApple { key, apple_entry } => Some(UiDiffItemDto {
            id: format!("del_apple:{}:{}", key.display_domain(), key.username),
            domain: key.display_domain(),
            username: key.username.clone(),
            action_type: "delete_from_apple".to_string(),
            title: apple_entry.title.clone(),
            url: apple_entry.url.clone(),
            apple_password: Some(apple_entry.password().to_string()),
            chrome_password: None,
            notes: apple_entry.notes().to_string(),
            has_totp: apple_entry.otp_auth().is_some(),
            totp_uri: apple_entry.otp_auth().map(|s| s.to_string()),
            conflict_reason: None,
            chrome_deep_link: ChromeProvider::deep_link_url(Some(&key.host)),
            apple_deep_link: ApplePasswordsProvider::deep_link_url(Some(&key.host)),
        }),
        MergeAction::DeleteFromChrome { key, chrome_entry } => Some(UiDiffItemDto {
            id: format!("del_chrome:{}:{}", key.display_domain(), key.username),
            domain: key.display_domain(),
            username: key.username.clone(),
            action_type: "delete_from_chrome".to_string(),
            title: chrome_entry.title.clone(),
            url: chrome_entry.url.clone(),
            apple_password: None,
            chrome_password: Some(chrome_entry.password().to_string()),
            notes: chrome_entry.notes().to_string(),
            has_totp: chrome_entry.otp_auth().is_some(),
            totp_uri: chrome_entry.otp_auth().map(|s| s.to_string()),
            conflict_reason: None,
            chrome_deep_link: ChromeProvider::deep_link_url(Some(&key.host)),
            apple_deep_link: ApplePasswordsProvider::deep_link_url(Some(&key.host)),
        }),
        MergeAction::Conflict {
            key,
            apple_entry,
            chrome_entry,
            reason,
        } => {
            let reason_label = match reason {
                ConflictReason::BothAddedDifferently => "Added on both sides with different passwords",
                ConflictReason::BothModifiedDifferently => "Modified on both sides since last sync",
                ConflictReason::ModifiedInAppleDeletedInChrome => {
                    "Modified in Apple Passwords, but deleted in Chrome"
                }
                ConflictReason::DeletedInAppleModifiedInChrome => {
                    "Deleted in Apple Passwords, but modified in Chrome"
                }
            };
            let title = apple_entry
                .as_ref()
                .map(|a| a.title.clone())
                .or_else(|| chrome_entry.as_ref().map(|c| c.title.clone()))
                .unwrap_or_else(|| key.display_domain());
            let url = apple_entry
                .as_ref()
                .map(|a| a.url.clone())
                .or_else(|| chrome_entry.as_ref().map(|c| c.url.clone()))
                .unwrap_or_else(|| format!("https://{}", key.host));
            let notes = apple_entry
                .as_ref()
                .map(|a| a.notes().to_string())
                .or_else(|| chrome_entry.as_ref().map(|c| c.notes().to_string()))
                .unwrap_or_default();
            let totp_uri = apple_entry
                .as_ref()
                .and_then(|a| a.otp_auth().map(|s| s.to_string()))
                .or_else(|| {
                    chrome_entry
                        .as_ref()
                        .and_then(|c| c.otp_auth().map(|s| s.to_string()))
                });

            Some(UiDiffItemDto {
                id: format!("conflict:{}:{}", key.display_domain(), key.username),
                domain: key.display_domain(),
                username: key.username.clone(),
                action_type: "conflict".to_string(),
                title,
                url,
                apple_password: apple_entry.as_ref().map(|a| a.password().to_string()),
                chrome_password: chrome_entry.as_ref().map(|c| c.password().to_string()),
                notes,
                has_totp: totp_uri.is_some(),
                totp_uri,
                conflict_reason: Some(reason_label.to_string()),
                chrome_deep_link: ChromeProvider::deep_link_url(Some(&key.host)),
                apple_deep_link: ApplePasswordsProvider::deep_link_url(Some(&key.host)),
            })
        }
        MergeAction::InSync { key, entry, .. } => Some(UiDiffItemDto {
            id: format!("sync:{}:{}", key.display_domain(), key.username),
            domain: key.display_domain(),
            username: key.username.clone(),
            action_type: "in_sync".to_string(),
            title: entry.title.clone(),
            url: entry.url.clone(),
            apple_password: Some(entry.password().to_string()),
            chrome_password: Some(entry.password().to_string()),
            notes: entry.notes().to_string(),
            has_totp: entry.otp_auth().is_some(),
            totp_uri: entry.otp_auth().map(|s| s.to_string()),
            conflict_reason: None,
            chrome_deep_link: ChromeProvider::deep_link_url(Some(&key.host)),
            apple_deep_link: ApplePasswordsProvider::deep_link_url(Some(&key.host)),
        }),
        MergeAction::RemoveFromBaseline { .. } => None,
    }
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            None,
        ))
        .manage(AppSessionState {
            ramdisk: Mutex::new(None),
            last_apple_entries: Mutex::new(Vec::new()),
            last_chrome_entries: Mutex::new(Vec::new()),
            last_plan: Mutex::new(None),
            watcher_active: Mutex::new(false),
        })
        .setup(|app| {
            // Set up macOS Menu Bar Tray Icon
            let open_item = MenuItem::with_id(app, "open", "Open passync Diff Review", true, None::<&str>)?;
            let mount_item = MenuItem::with_id(app, "mount", "Mount Ephemeral RAM Disk", true, None::<&str>)?;
            let unmount_item = MenuItem::with_id(app, "unmount", "Zeroize & Unmount RAM Disk", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit passync", true, None::<&str>)?;

            let menu = Menu::with_items(app, &[&open_item, &mount_item, &unmount_item, &quit_item])?;

            let _tray = TrayIconBuilder::new()
                .menu(&menu)
                .title("passync")
                .tooltip("passync — 3-Way Password Manager Sync")
                .on_menu_event(|app_handle, event| match event.id.as_ref() {
                    "open" => {
                        if let Some(w) = app_handle.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                    "mount" => {
                        let st = app_handle.state::<AppSessionState>();
                        let mut guard = st.ramdisk.lock().unwrap();
                        if guard.is_none() {
                            if let Ok(rd) = EphemeralRamDisk::mount_default() {
                                *guard = Some(rd);
                            }
                        }
                        let _ = app_handle.emit("ramdisk-changed", true);
                    }
                    "unmount" => {
                        let st = app_handle.state::<AppSessionState>();
                        let mut guard = st.ramdisk.lock().unwrap();
                        if let Some(mut rd) = guard.take() {
                            let _ = rd.zeroize_and_unmount();
                        }
                        let _ = app_handle.emit("ramdisk-changed", false);
                    }
                    "quit" => {
                        let st = app_handle.state::<AppSessionState>();
                        let mut guard = st.ramdisk.lock().unwrap();
                        if let Some(mut rd) = guard.take() {
                            let _ = rd.zeroize_and_unmount();
                        }
                        app_handle.exit(0);
                    }
                    _ => {}
                })
                .build(app)?;

            // Start real-time FSEvents watcher on Chrome SQLite databases (replaces cron job)
            let handle = app.handle().clone();
            if let Ok(watcher) = passync_core::ChromeWatcher::start(
                Duration::from_secs(2),
                move |changed_path| {
                    let _ = handle.emit(
                        "chrome-db-changed",
                        changed_path.to_string_lossy().to_string(),
                    );
                },
            ) {
                let st = app.state::<AppSessionState>();
                *st.watcher_active.lock().unwrap() = !watcher.watched_paths.is_empty();
                // Keep watcher alive for the lifetime of the app
                Box::leak(Box::new(watcher));
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_app_status,
            mount_ramdisk_session,
            unmount_ramdisk_session,
            compute_three_way_diff,
            apply_sync_plan,
            open_external_deep_link
        ])
        .run(tauri::generate_context!())
        .expect("error while running passync Tauri application");
}
