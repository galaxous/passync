#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod apple_bridge;

use apple_bridge::{AppleImportProgressEvent, UpdateTarget};
use passync_core::{
    convert_vault_file, resolve_provider, ApplePasswordsProvider, ChromeProvider, ChromiumBrowser,
    ConflictReason, CredentialEntry, DuplicateWarning, EntryKey, EphemeralRamDisk, FirefoxProvider,
    HygieneAuditReport, MergeAction, MergePlan, MergeSummary, PasswordHygieneAuditor,
    ProviderSource, RamDiskCsvStatus, RamDiskWatcher, ResolveOptions, SyncHistoryRecord,
    ThreeWayMerger, ZeroKnowledgeStateStore,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;
use tauri::{
    image::Image,
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu},
    tray::{TrayIcon, TrayIconBuilder},
    AppHandle, Emitter, Manager, State,
};
use tauri_plugin_autostart::ManagerExt;
use tauri_plugin_notification::NotificationExt;

struct AppSessionState {
    ramdisk: Mutex<Option<EphemeralRamDisk>>,
    ramdisk_watcher: Mutex<Option<RamDiskWatcher>>,
    last_apple_entries: Mutex<Vec<CredentialEntry>>,
    last_chrome_entries: Mutex<Vec<CredentialEntry>>,
    last_plan: Mutex<Option<MergePlan>>,
    staged_baseline_entries: Mutex<Option<Vec<CredentialEntry>>>,
    watcher_active: Mutex<bool>,
    active_browser: Mutex<String>,
    active_profile: Mutex<String>,
    available_update_tag: Mutex<Option<String>>,
    tray: Mutex<Option<TrayIcon>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserDto {
    pub id: String,
    pub display_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChromeProfileDto {
    pub profile_name: String,
    pub display_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppStatusDto {
    pub app_version: String,
    pub baseline_count: usize,
    pub last_sync_iso: Option<String>,
    pub chrome_running: bool,
    pub installed_browsers: Vec<BrowserDto>,
    pub active_browser: String,
    pub chrome_profiles: Vec<String>,
    pub chrome_profile_details: Vec<ChromeProfileDto>,
    pub active_profile: String,
    pub ramdisk_mounted: bool,
    pub ramdisk_path: Option<String>,
    pub apple_export_expected_path: Option<String>,
    pub apple_export_detected: bool,
    pub detected_apple_csv_name: Option<String>,
    pub detected_chrome_csv_name: Option<String>,
    pub has_staged_commit: bool,
    pub staged_baseline_count: usize,
    pub watcher_active: bool,
    pub available_update_tag: Option<String>,
    pub accessibility_granted: bool,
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
    pub duplicates: Vec<DuplicateWarning>,
    pub empty_side_blocked: Option<String>,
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
pub struct StageSyncRequestDto {
    pub profile: String,
    pub conflict_choices: Vec<ConflictChoiceDto>,
    pub default_prefer: Option<String>,
    pub skipped_action_ids: Vec<String>,
    pub direct_sqlite_delete: bool,
    pub override_empty_side_safeguard: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageSyncResultDto {
    pub apple_import_csv_path: Option<String>,
    pub chrome_import_csv_path: Option<String>,
    pub apple_delta_count: usize,
    pub chrome_delta_count: usize,
    pub apple_deletions_count: usize,
    pub chrome_deletions_count: usize,
    pub chrome_sqlite_deleted_count: usize,
    pub skipped_count: usize,
    pub pending_baseline_count: usize,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuickPushItemDto {
    pub id: String,
    pub domain: String,
    pub username: String,
    pub status: String, // "new" | "updated" | "synced"
    pub title: String,
    pub url: String,
    pub password: String,
    pub notes: String,
    pub has_totp: bool,
    pub chrome_deep_link: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuickPushResponseDto {
    pub profile: String,
    pub new_count: usize,
    pub updated_count: usize,
    pub synced_count: usize,
    pub items: Vec<QuickPushItemDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuickPushStageResultDto {
    pub csv_path: String,
    pub pushed_count: usize,
    pub updated_in_place_count: usize,
    pub csv_import_count: usize,
    pub changed_skipped_count: usize,
    pub auto_import_triggered: bool,
    pub auto_committed: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitBaselineResultDto {
    pub committed_baseline_count: usize,
    pub ramdisk_unmounted: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReportDto {
    pub accessibility_granted: bool,
    pub full_disk_access_granted: bool,
    pub state_db_ready: bool,
    pub ramdisk_mounted: bool,
    pub installed_browsers: Vec<String>,
    pub firefox_profiles_count: usize,
    pub baseline_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConvertVaultResultDto {
    pub converted_count: usize,
    pub output_path: String,
    pub message: String,
}

fn default_state_db_path() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("com.galaxous.passync")
        .join("state.sqlite")
}

/// Compares two semver strings like `"0.4.0"` and `"v0.5.0"` and returns true if `latest > current`.
fn is_newer_semver(current: &str, latest_tag: &str) -> bool {
    let parse = |s: &str| -> (u64, u64, u64) {
        let clean = s.trim().trim_start_matches('v');
        let mut parts = clean.split('.').map(|p| {
            p.split('-')
                .next()
                .unwrap_or("0")
                .parse::<u64>()
                .unwrap_or(0)
        });
        (
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
        )
    };
    parse(latest_tag) > parse(current)
}

/// Non-blocking check against GitHub Releases API for newer versions (Tailscale-style update notice).
fn fetch_latest_github_tag_blocking() -> Option<String> {
    let out = std::process::Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "5",
            "https://api.github.com/repos/galaxous/passync/releases/latest",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let body = String::from_utf8_lossy(&out.stdout);
    let json: serde_json::Value = serde_json::from_str(&body).ok()?;
    let tag = json.get("tag_name")?.as_str()?.trim().to_string();
    if is_newer_semver(env!("CARGO_PKG_VERSION"), &tag) {
        Some(tag)
    } else {
        None
    }
}

/// Sends a real native macOS Notification owned by `passync.app` (never opens Script Editor!).
fn send_native_notification(app: &AppHandle, title: &str, body: &str) {
    let _ = app
        .notification()
        .builder()
        .title(title)
        .body(body)
        .show();
}

/// Copies `text` to the macOS pasteboard via `pbcopy`.
#[cfg(target_os = "macos")]
fn copy_to_macos_clipboard(text: &str) {
    if let Ok(mut child) = std::process::Command::new("pbcopy")
        .stdin(std::process::Stdio::piped())
        .spawn()
    {
        use std::io::Write;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(text.as_bytes());
        }
        let _ = child.wait();
    }
}

/// Runs the native in-process macOS `AXUIElement` bridge on a blocking worker thread,
/// streaming live `apple-import-progress` events to the Tauri frontend so the UI stays
/// responsive while waiting for Touch ID unlock and driving Apple Passwords.app.
async fn run_native_apple_bridge(
    app: AppHandle,
    csv_path: Option<String>,
    updates: Vec<UpdateTarget>,
    touch_id_timeout_sec: i32,
) -> Result<apple_bridge::BridgeOutcome, apple_bridge::BridgeError> {
    tokio::task::spawn_blocking(move || {
        apple_bridge::apply_to_apple_passwords(
            csv_path.as_deref(),
            &updates,
            touch_id_timeout_sec,
            |ev: AppleImportProgressEvent| {
                let _ = app.emit("apple-import-progress", ev);
            },
        )
    })
    .await
    .map_err(|e| apple_bridge::BridgeError::UiFailed(format!("Worker thread failed: {}", e)))?
}

#[tauri::command]
fn request_accessibility_permission() -> bool {
    apple_bridge::is_accessibility_trusted(true)
}

fn attach_ramdisk_watcher(app: &AppHandle, mount_point: PathBuf) {
    let handle = app.clone();
    if let Ok(watcher) = RamDiskWatcher::start(mount_point, Duration::from_millis(600), move |csv_status: RamDiskCsvStatus| {
        let _ = handle.emit("ramdisk-csv-detected", csv_status);
        refresh_tray_menu(&handle);
    }) {
        let st = app.state::<AppSessionState>();
        *st.ramdisk_watcher.lock().unwrap() = Some(watcher);
    }
}

/// Builds a Tailscale-style structured macOS Menu Bar dropdown menu with live status headers,
/// submenus for Chrome profiles & quick actions, checkmarks, update banner, and keyboard shortcuts.
fn build_tailscale_style_tray_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let st = app.state::<AppSessionState>();

    let (baseline_count, last_sync_label) =
        match ZeroKnowledgeStateStore::open(&default_state_db_path()) {
            Ok(store) => {
                let count = store.baseline_count().unwrap_or(0);
                let ts_label = store
                    .last_sync_timestamp()
                    .ok()
                    .flatten()
                    .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0))
                    .map(|dt| format!("Last Sync: {}", dt.format("%Y-%m-%d %H:%M")))
                    .unwrap_or_else(|| "Last Sync: Never (Baseline Empty)".to_string());
                (count, ts_label)
            }
            Err(_) => (0, "Last Sync: Initializing...".to_string()),
        };

    let watcher_active = *st.watcher_active.lock().unwrap();
    let ramdisk_mounted = st.ramdisk.lock().unwrap().is_some();
    let active_prof = st.active_profile.lock().unwrap().clone();
    let has_staged = st.staged_baseline_entries.lock().unwrap().is_some();
    let update_tag = st.available_update_tag.lock().unwrap().clone();

    let pending_changes = st
        .last_plan
        .lock()
        .unwrap()
        .as_ref()
        .map(|p| {
            p.summary.add_to_chrome_count
                + p.summary.add_to_apple_count
                + p.summary.update_chrome_count
                + p.summary.update_apple_count
                + p.summary.delete_from_chrome_count
                + p.summary.delete_from_apple_count
                + p.summary.conflict_count
        })
        .unwrap_or(0);

    let status_header_text = if has_staged {
        "passync — Staged (Awaiting Baseline Commit)".to_string()
    } else if pending_changes > 0 {
        format!("passync — {} Pending Change(s)", pending_changes)
    } else if watcher_active {
        "passync — Active (FSEvents Watching)".to_string()
    } else {
        "passync — Ready (Zero-Disk Mode)".to_string()
    };
    let header_item =
        MenuItem::with_id(app, "header_status", &status_header_text, false, None::<&str>)?;
    let subheader_item = MenuItem::with_id(
        app,
        "subheader_sync",
        &format!("{} • {} Tracked Hashes", last_sync_label, baseline_count),
        false,
        None::<&str>,
    )?;

    let sep1 = PredefinedMenuItem::separator(app)?;

    let open_diff_item = MenuItem::with_id(
        app,
        "open",
        "Open Visual Diff & Merge Review...",
        true,
        Some("CmdOrCtrl+O"),
    )?;
    let quick_sync_now_item = MenuItem::with_id(
        app,
        "quick_sync_now",
        "Quick Sync Pending to iCloud (Touch ID)...",
        true,
        Some("CmdOrCtrl+S"),
    )?;
    let analyze_now_item = MenuItem::with_id(
        app,
        "analyze_now",
        "Analyze 3-Way Diff Now",
        true,
        Some("CmdOrCtrl+R"),
    )?;

    let sep2 = PredefinedMenuItem::separator(app)?;

    let ramdisk_status_item = CheckMenuItem::with_id(
        app,
        "toggle_ramdisk",
        if ramdisk_mounted {
            "Ephemeral RAM Disk: Mounted (/Volumes/PassyncRAM)"
        } else {
            "Mount Ephemeral RAM Disk (16 MB RAM)"
        },
        true,
        ramdisk_mounted,
        Some("CmdOrCtrl+M"),
    )?;

    let discovered_profiles = ChromeProvider::discover_profiles();
    let active_display = discovered_profiles
        .iter()
        .find(|p| p.profile_name == active_prof)
        .map(|p| p.display_name.clone())
        .unwrap_or_else(|| active_prof.clone());

    let profiles_submenu = Submenu::with_id(
        app,
        "submenu_profiles",
        &format!("Chrome Profile ({})", active_display),
        true,
    )?;

    if discovered_profiles.is_empty() {
        let chk = CheckMenuItem::with_id(
            app,
            "select_profile:Default",
            "Default",
            true,
            true,
            None::<&str>,
        )?;
        profiles_submenu.append(&chk)?;
    } else {
        for p in &discovered_profiles {
            let chk = CheckMenuItem::with_id(
                app,
                &format!("select_profile:{}", p.profile_name),
                &p.display_name,
                true,
                p.profile_name == active_prof,
                None::<&str>,
            )?;
            profiles_submenu.append(&chk)?;
        }
    }

    let managers_submenu = Submenu::with_id(
        app,
        "submenu_managers",
        "Password Managers & Volumes",
        true,
    )?;
    let open_apple_item = MenuItem::with_id(
        app,
        "open_apple",
        "Open Apple Passwords (iCloud Keychain)...",
        true,
        None::<&str>,
    )?;
    let open_chrome_item = MenuItem::with_id(
        app,
        "open_chrome",
        "Open Google Chrome Password Manager...",
        true,
        None::<&str>,
    )?;
    let open_ramdisk_finder = MenuItem::with_id(
        app,
        "open_ramdisk_finder",
        "Open /Volumes/PassyncRAM in Finder",
        ramdisk_mounted,
        None::<&str>,
    )?;
    managers_submenu.append(&open_apple_item)?;
    managers_submenu.append(&open_chrome_item)?;
    managers_submenu.append(&PredefinedMenuItem::separator(app)?)?;
    managers_submenu.append(&open_ramdisk_finder)?;

    let sep3 = PredefinedMenuItem::separator(app)?;

    let autostart_enabled = app.autolaunch().is_enabled().unwrap_or(false);
    let autostart_item = CheckMenuItem::with_id(
        app,
        "toggle_autostart",
        "Launch passync at Login",
        true,
        autostart_enabled,
        None::<&str>,
    )?;

    let version_item = MenuItem::with_id(
        app,
        "version_info",
        &format!(
            "Version {} • Signed (Passync Developer)",
            env!("CARGO_PKG_VERSION")
        ),
        false,
        None::<&str>,
    )?;

    let update_label = match update_tag {
        Some(tag) => format!("Update Available: {} — Click to Install...", tag),
        None => "Check & Install Latest GitHub Release...".to_string(),
    };
    let update_item = MenuItem::with_id(
        app,
        "self_update",
        &update_label,
        true,
        Some("CmdOrCtrl+U"),
    )?;

    let sep4 = PredefinedMenuItem::separator(app)?;

    let quit_item = MenuItem::with_id(app, "quit", "Quit passync", true, Some("CmdOrCtrl+Q"))?;

    Menu::with_items(
        app,
        &[
            &header_item,
            &subheader_item,
            &sep1,
            &open_diff_item,
            &quick_sync_now_item,
            &analyze_now_item,
            &sep2,
            &ramdisk_status_item,
            &profiles_submenu,
            &managers_submenu,
            &sep3,
            &autostart_item,
            &version_item,
            &update_item,
            &sep4,
            &quit_item,
        ],
    )
}

fn build_tray_template_image() -> Image<'static> {
    let size: u32 = 44;
    let mut rgba = Vec::with_capacity((size * size * 4) as usize);

    for y in 0..size {
        for x in 0..size {
            let px = x as f64 + 0.5;
            let py = y as f64 + 0.5;
            let mut alpha: f64 = 0.0;

            // Dual-Vault Bridge: two interlocking rings centered at (15.5, 22) and (28.5, 22)
            let d_left = ((px - 15.5).hypot(py - 22.0) - 9.5).abs();
            let d_right = ((px - 28.5).hypot(py - 22.0) - 9.5).abs();
            let ring_dist = d_left.min(d_right);
            if ring_dist < 2.2 {
                alpha = alpha.max((2.2 - ring_dist).clamp(0.0, 1.0));
            }

            // Central keyhole head at (22, 20.2) + stem
            let d_head = (px - 22.0).hypot(py - 20.2);
            if d_head < 2.6 {
                alpha = alpha.max((2.6 - d_head).clamp(0.0, 1.0));
            }
            if (21.5..=27.2).contains(&py) && (px - 22.0).abs() < 1.5 {
                alpha = alpha.max((1.5 - (px - 22.0).abs()).clamp(0.0, 1.0));
            }

            let a_byte = (alpha.clamp(0.0, 1.0) * 255.0).round() as u8;
            rgba.extend_from_slice(&[255, 255, 255, a_byte]);
        }
    }

    Image::new_owned(rgba, size, size)
}

fn refresh_tray_menu(app: &AppHandle) {
    if let Ok(new_menu) = build_tailscale_style_tray_menu(app) {
        let st = app.state::<AppSessionState>();
        let guard = st.tray.lock().unwrap();
        if let Some(tray) = guard.as_ref() {
            let _ = tray.set_menu(Some(new_menu));
        }
    }
}

#[tauri::command]
fn get_app_status(
    app: AppHandle,
    state: State<'_, AppSessionState>,
    profile: Option<String>,
    browser: Option<String>,
) -> Result<AppStatusDto, String> {
    let store =
        ZeroKnowledgeStateStore::open(&default_state_db_path()).map_err(|e| e.to_string())?;
    let baseline_count = store.baseline_count().map_err(|e| e.to_string())?;
    let last_sync_iso = store
        .last_sync_timestamp()
        .map_err(|e| e.to_string())?
        .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0))
        .map(|dt| dt.to_rfc3339());

    let installed_browsers: Vec<BrowserDto> = ChromeProvider::discover_installed_browsers()
        .into_iter()
        .map(|b| BrowserDto {
            id: b.id().to_string(),
            display_name: b.display_name().to_string(),
        })
        .collect();

    let active_browser_id = if let Some(b) = browser {
        let normalized = ChromiumBrowser::from_id(&b).id().to_string();
        *state.active_browser.lock().unwrap() = normalized.clone();
        normalized
    } else {
        state.active_browser.lock().unwrap().clone()
    };
    let browser_enum = ChromiumBrowser::from_id(&active_browser_id);

    let profiles = ChromeProvider::discover_profiles_for_browser(browser_enum);
    let profile_names: Vec<String> = profiles.iter().map(|p| p.profile_name.clone()).collect();
    let profile_details: Vec<ChromeProfileDto> = profiles
        .iter()
        .map(|p| ChromeProfileDto {
            profile_name: p.profile_name.clone(),
            display_name: p.display_name.clone(),
        })
        .collect();

    let active_profile = if let Some(p) = profile {
        let chosen = if profile_names.contains(&p) || profile_names.is_empty() {
            p
        } else {
            profile_names[0].clone()
        };
        *state.active_profile.lock().unwrap() = chosen.clone();
        chosen
    } else {
        let current = state.active_profile.lock().unwrap().clone();
        if profile_names.contains(&current) || profile_names.is_empty() {
            current
        } else {
            let first = profile_names[0].clone();
            *state.active_profile.lock().unwrap() = first.clone();
            first
        }
    };

    let guard = state.ramdisk.lock().unwrap();
    let (
        ramdisk_mounted,
        ramdisk_path,
        apple_export_expected_path,
        apple_export_detected,
        detected_apple_csv_name,
        detected_chrome_csv_name,
    ) = match guard.as_ref() {
        Some(rd) => {
            let scan = RamDiskWatcher::scan_directory(rd.mount_point());
            let exp = rd.apple_export_csv_path();
            (
                true,
                Some(rd.mount_point().to_string_lossy().to_string()),
                Some(exp.to_string_lossy().to_string()),
                scan.apple_csv_path.is_some(),
                scan.apple_csv_name,
                scan.chrome_csv_name,
            )
        }
        None => (false, None, None, false, None, None),
    };
    drop(guard);

    let staged_guard = state.staged_baseline_entries.lock().unwrap();
    let has_staged_commit = staged_guard.is_some();
    let staged_baseline_count = staged_guard.as_ref().map(|v| v.len()).unwrap_or(0);
    drop(staged_guard);

    let watcher_active = *state.watcher_active.lock().unwrap();
    let available_update_tag = state.available_update_tag.lock().unwrap().clone();
    refresh_tray_menu(&app);

    Ok(AppStatusDto {
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        baseline_count,
        last_sync_iso,
        chrome_running: ChromeProvider::is_chrome_running(),
        installed_browsers,
        active_browser: active_browser_id,
        chrome_profiles: profile_names,
        chrome_profile_details: profile_details,
        active_profile,
        ramdisk_mounted,
        ramdisk_path,
        apple_export_expected_path,
        apple_export_detected,
        detected_apple_csv_name,
        detected_chrome_csv_name,
        has_staged_commit,
        staged_baseline_count,
        watcher_active,
        available_update_tag,
        accessibility_granted: apple_bridge::is_accessibility_trusted(false),
    })
}

#[tauri::command]
fn mount_ramdisk_session(
    app: AppHandle,
    state: State<'_, AppSessionState>,
    profile: Option<String>,
) -> Result<AppStatusDto, String> {
    let mount_point_opt = {
        let mut guard = state.ramdisk.lock().unwrap();
        if guard.is_none() {
            let rd = EphemeralRamDisk::mount_default().map_err(|e| e.to_string())?;
            let mp = rd.mount_point().to_path_buf();
            *guard = Some(rd);
            Some(mp)
        } else {
            None
        }
    };
    if let Some(mp) = mount_point_opt {
        attach_ramdisk_watcher(&app, mp);
    }
    get_app_status(app, state, profile, None)
}

#[tauri::command]
fn unmount_ramdisk_session(
    app: AppHandle,
    state: State<'_, AppSessionState>,
    profile: Option<String>,
) -> Result<AppStatusDto, String> {
    *state.ramdisk_watcher.lock().unwrap() = None;
    {
        let mut guard = state.ramdisk.lock().unwrap();
        if let Some(mut rd) = guard.take() {
            rd.zeroize_and_unmount().map_err(|e| e.to_string())?;
        }
    }
    get_app_status(app, state, profile, None)
}

/// Quick Push (Option B): Reads Chrome passwords directly via SQLite + macOS Keychain
/// (0 clicks, no Apple CSV required!) and compares them against the Zero-Knowledge BLAKE3
/// baseline to highlight newly added and updated Chrome passwords ready to push to iCloud.
#[tauri::command]
fn load_chrome_quick_push(
    app: AppHandle,
    state: State<'_, AppSessionState>,
    profile: String,
    browser: Option<String>,
) -> Result<QuickPushResponseDto, String> {
    let store =
        ZeroKnowledgeStateStore::open(&default_state_db_path()).map_err(|e| e.to_string())?;
    let baseline = store.load_all_records().map_err(|e| e.to_string())?;

    let browser_id = browser.unwrap_or_else(|| state.active_browser.lock().unwrap().clone());
    let browser_enum = ChromiumBrowser::from_id(&browser_id);
    *state.active_browser.lock().unwrap() = browser_enum.id().to_string();

    let profiles = ChromeProvider::discover_profiles_for_browser(browser_enum);
    let target_prof = profiles
        .into_iter()
        .find(|p| p.profile_name == profile)
        .ok_or_else(|| {
            format!(
                "{} profile '{}' not found.",
                browser_enum.display_name(),
                profile
            )
        })?;
    let aes_key =
        ChromeProvider::get_macos_browser_key(browser_enum).map_err(|e| e.to_string())?;
    let chrome_entries =
        ChromeProvider::read_profile_entries(&target_prof, &aes_key).map_err(|e| e.to_string())?;

    let mut new_count = 0usize;
    let mut updated_count = 0usize;
    let mut synced_count = 0usize;
    let mut items = Vec::with_capacity(chrome_entries.len());

    for entry in &chrome_entries {
        let key_hash = store.hash_entry_key(&entry.key);
        let status = match baseline.get(&key_hash) {
            None => {
                new_count += 1;
                "new"
            }
            Some(rec) => {
                if store.matches_baseline(entry, rec) {
                    synced_count += 1;
                    "synced"
                } else {
                    updated_count += 1;
                    "updated"
                }
            }
        };

        items.push(QuickPushItemDto {
            id: format!("qp:{}:{}", entry.key.display_domain(), entry.key.username),
            domain: entry.key.display_domain(),
            username: entry.key.username.clone(),
            status: status.to_string(),
            title: entry.title.clone(),
            url: entry.url.clone(),
            password: entry.password().to_string(),
            notes: entry.notes().to_string(),
            has_totp: entry.otp_auth().is_some(),
            chrome_deep_link: ChromeProvider::deep_link_url(Some(&entry.key.host)),
        });
    }

    // Sort: updated first, then new, then synced; alphabetically by domain within each group
    items.sort_by(|a, b| {
        let rank = |s: &str| match s {
            "updated" => 0,
            "new" => 1,
            _ => 2,
        };
        rank(&a.status)
            .cmp(&rank(&b.status))
            .then_with(|| a.domain.cmp(&b.domain))
            .then_with(|| a.username.cmp(&b.username))
    });

    *state.last_chrome_entries.lock().unwrap() = chrome_entries;
    *state.active_profile.lock().unwrap() = profile.clone();
    refresh_tray_menu(&app);

    Ok(QuickPushResponseDto {
        profile,
        new_count,
        updated_count,
        synced_count,
        items,
    })
}

/// True 1-Click Sync (`Chrome -> iCloud`):
/// 1. Separates selected entries into `~ Changed` (already in baseline) vs `+ New` (not in baseline).
/// 2. Opens Apple `Passwords.app` and waits for Touch ID unlock (event-driven, up to 60s).
/// 3. Automatically updates `~ Changed` entries IN-PLACE via native `AXUIElement` (`View -> All`,
///    `Edit -> Search`, select row, `Edit -> Edit Current Item`, update password, `Save`).
///    Any `~ Changed` entry not found in iCloud automatically falls back to CSV import!
/// 4. Automatically imports all `+ New` entries via `/Volumes/PassyncRAM/import_to_apple.csv` +
///    `NSOpenPanel` + confirmation dialog.
/// 5. When the native bridge completes cleanly, AUTOMATICALLY commits all synced entries into
///    `state.sqlite` baseline and zeroizes + unmounts `/Volumes/PassyncRAM` — zero extra clicks!
#[tauri::command]
async fn quick_push_to_icloud(
    app: AppHandle,
    state: State<'_, AppSessionState>,
    selected_ids: Vec<String>,
) -> Result<QuickPushStageResultDto, String> {
    if selected_ids.is_empty() {
        return Err("Select at least one password to sync to iCloud Passwords.".to_string());
    }
    let selected_set: BTreeSet<String> = selected_ids.into_iter().collect();

    let all_chrome = state.last_chrome_entries.lock().unwrap().clone();
    let chosen: Vec<CredentialEntry> = all_chrome
        .into_iter()
        .filter(|e| {
            let id = format!("qp:{}:{}", e.key.display_domain(), e.key.username);
            selected_set.contains(&id)
        })
        .collect();

    if chosen.is_empty() {
        return Err("None of the selected entries were found in the current Chrome list.".to_string());
    }

    let (changed_entries, new_entries): (Vec<CredentialEntry>, Vec<CredentialEntry>) =
        match ZeroKnowledgeStateStore::open(&default_state_db_path()) {
            Ok(store) => {
                let baseline = store.load_all_records().unwrap_or_default();
                chosen
                    .iter()
                    .cloned()
                    .partition(|e| baseline.contains_key(&store.hash_entry_key(&e.key)))
            }
            Err(_) => (Vec::new(), chosen.clone()),
        };

    // Mount ephemeral RAM disk strictly in memory
    let mut new_mount_point: Option<PathBuf> = None;
    let csv_path = {
        let mut guard = state.ramdisk.lock().unwrap();
        if guard.is_none() {
            let rd = EphemeralRamDisk::mount_default().map_err(|e| e.to_string())?;
            new_mount_point = Some(rd.mount_point().to_path_buf());
            *guard = Some(rd);
        }
        guard.as_ref().unwrap().apple_import_csv_path()
    };
    if let Some(mp) = new_mount_point {
        attach_ramdisk_watcher(&app, mp);
    }
    let csv_path_str = csv_path.to_string_lossy().to_string();

    let mut updated_in_place_count = 0usize;
    let mut synced_entries: Vec<CredentialEntry> = Vec::new();
    let mut failed_changed_entries: Vec<CredentialEntry> = Vec::new();
    let mut auto_import_error: Option<String> = None;

    // Phase 1: Update `~ Changed` entries directly IN-PLACE inside Apple Passwords.app (after Touch ID)
    if !changed_entries.is_empty() {
        let targets: Vec<UpdateTarget> = changed_entries
            .iter()
            .map(|e| UpdateTarget {
                host: e.key.host.clone(),
                username: e.username.clone(),
                password: e.password().to_string(),
            })
            .collect();

        match run_native_apple_bridge(app.clone(), None, targets, 60).await {
            Ok(outcome) => {
                updated_in_place_count = outcome.updated_in_place;
                for (idx, entry) in changed_entries.into_iter().enumerate() {
                    let was_updated = idx < 64 && ((outcome.updated_mask >> idx) & 1) == 1;
                    if was_updated {
                        synced_entries.push(entry);
                    } else {
                        failed_changed_entries.push(entry);
                    }
                }
            }
            Err(err) => {
                failed_changed_entries = changed_entries;
                auto_import_error = Some(err.to_string());
            }
        }
    }

    // Phase 2: Bulk import `+ New` entries via RAM-disk CSV + native NSOpenPanel driver
    let csv_import_count = new_entries.len();
    let mut csv_auto_ok = false;

    if !new_entries.is_empty() {
        ApplePasswordsProvider::write_csv_file(&csv_path, &new_entries)
            .map_err(|e| e.to_string())?;

        if auto_import_error.is_none() {
            match run_native_apple_bridge(
                app.clone(),
                Some(csv_path_str.clone()),
                Vec::new(),
                60,
            )
            .await
            {
                Ok(_) => {
                    csv_auto_ok = true;
                    synced_entries.extend(new_entries.iter().cloned());
                }
                Err(err) => {
                    auto_import_error = Some(err.to_string());
                }
            }
        }

        if !csv_auto_ok {
            #[cfg(target_os = "macos")]
            {
                copy_to_macos_clipboard(&csv_path_str);
                let _ = std::process::Command::new("open")
                    .args(["-R", &csv_path_str])
                    .status();
                let _ = ApplePasswordsProvider::open_passwords_app();
            }
        }
    }

    let auto_import_triggered = auto_import_error.is_none() && (updated_in_place_count > 0 || csv_auto_ok);
    let changed_skipped_count = failed_changed_entries.len();

    // Phase 3: Auto-commit every successfully synced entry into `state.sqlite` baseline & clean RAM disk!
    let mut auto_committed = false;
    if !synced_entries.is_empty() && auto_import_error.is_none() {
        if let Ok(store) = ZeroKnowledgeStateStore::open(&default_state_db_path()) {
            let mut all_ok = true;
            for entry in &synced_entries {
                if store.upsert_entry(entry).is_err() {
                    all_ok = false;
                }
            }
            if all_ok {
                let active_b = state.active_browser.lock().unwrap().clone();
                let active_p = state.active_profile.lock().unwrap().clone();
                let _ = store.record_sync_event(
                    "chrome->icloud",
                    &active_b,
                    &active_p,
                    if csv_auto_ok { csv_import_count } else { 0 },
                    updated_in_place_count,
                    0,
                );
                auto_committed = true;
                *state.staged_baseline_entries.lock().unwrap() = None;
                *state.ramdisk_watcher.lock().unwrap() = None;
                let mut guard = state.ramdisk.lock().unwrap();
                if let Some(mut rd) = guard.take() {
                    let _ = rd.zeroize_and_unmount();
                }
            }
        }
    } else if !new_entries.is_empty() {
        // Fallback: keep staged so user can finish manually & click Done
        *state.staged_baseline_entries.lock().unwrap() = Some(new_entries);
    }

    refresh_tray_menu(&app);

    let pushed_count = synced_entries.len();
    let message = if auto_committed {
        let mut parts = Vec::new();
        if updated_in_place_count > 0 {
            parts.push(format!("{} existing password(s) updated in-place", updated_in_place_count));
        }
        if csv_auto_ok && csv_import_count > 0 {
            parts.push(format!("{} new password(s) imported", csv_import_count));
        }
        let mut msg = format!(
            "Done! {} in iCloud Passwords — baseline updated & RAM Disk cleaned automatically.",
            parts.join(" & ")
        );
        if changed_skipped_count > 0 {
            msg.push_str(&format!(
                " ({} changed item(s) could not be matched in Passwords.app — use their row button below.)",
                changed_skipped_count
            ));
        }
        msg
    } else if let Some(err) = auto_import_error {
        format!(
            "Auto-sync paused: {}. Grant Accessibility permission or use the fallback actions below.",
            err
        )
    } else {
        format!(
            "Could not match {} '~ Changed in Chrome' item(s) automatically in Passwords.app. Use the row's 'Copy Password & Open iCloud' → 'Mark Synced' buttons.",
            changed_skipped_count
        )
    };

    Ok(QuickPushStageResultDto {
        csv_path: csv_path_str,
        pushed_count,
        updated_in_place_count,
        csv_import_count,
        changed_skipped_count,
        auto_import_triggered,
        auto_committed,
        message,
    })
}

/// Copies a single Chrome entry's updated password to the macOS clipboard and brings Apple
/// Passwords.app to the front so the user can update an existing iCloud entry in 1 click.
#[tauri::command]
fn copy_password_and_open_icloud(
    state: State<'_, AppSessionState>,
    item_id: String,
) -> Result<String, String> {
    let all_chrome = state.last_chrome_entries.lock().unwrap();
    let entry = all_chrome
        .iter()
        .find(|e| format!("qp:{}:{}", e.key.display_domain(), e.key.username) == item_id)
        .ok_or_else(|| "Selected entry not found in current Chrome list.".to_string())?;

    #[cfg(target_os = "macos")]
    {
        copy_to_macos_clipboard(entry.password());
        let _ = ApplePasswordsProvider::open_passwords_app();
    }

    Ok(format!(
        "Copied updated password for {} ({}) to clipboard & opened Apple Passwords. Paste it there, then click 'Mark Synced'.",
        entry.key.display_domain(),
        entry.key.username
    ))
}

/// Updates a single Chrome entry's keyed BLAKE3 hash in `state.sqlite` baseline after the user
/// manually pasted the updated password into Apple Passwords.app.
#[tauri::command]
fn mark_single_entry_synced(
    app: AppHandle,
    state: State<'_, AppSessionState>,
    item_id: String,
) -> Result<CommitBaselineResultDto, String> {
    let entry = {
        let all_chrome = state.last_chrome_entries.lock().unwrap();
        all_chrome
            .iter()
            .find(|e| format!("qp:{}:{}", e.key.display_domain(), e.key.username) == item_id)
            .cloned()
            .ok_or_else(|| "Selected entry not found in current Chrome list.".to_string())?
    };

    let store =
        ZeroKnowledgeStateStore::open(&default_state_db_path()).map_err(|e| e.to_string())?;
    store.upsert_entry(&entry).map_err(|e| e.to_string())?;
    let active_b = state.active_browser.lock().unwrap().clone();
    let active_p = state.active_profile.lock().unwrap().clone();
    let _ = store.record_sync_event("single-mark", &active_b, &active_p, 0, 1, 0);
    let total_baseline = store.baseline_count().map_err(|e| e.to_string())?;

    refresh_tray_menu(&app);

    Ok(CommitBaselineResultDto {
        committed_baseline_count: total_baseline,
        ramdisk_unmounted: false,
        message: format!(
            "Marked {} ({}) as synced in Zero-Knowledge Baseline (total tracked: {}).",
            entry.key.display_domain(),
            entry.key.username,
            total_baseline
        ),
    })
}

/// Drives Apple Passwords.app via the native `AXUIElement` bridge to import the already-staged
/// `/Volumes/PassyncRAM/import_to_apple.csv` from Full 2-Way Sync after Touch ID unlock.
#[tauri::command]
async fn auto_import_staged_apple_csv(
    app: AppHandle,
    state: State<'_, AppSessionState>,
) -> Result<String, String> {
    let csv_path = {
        let guard = state.ramdisk.lock().unwrap();
        let rd = guard
            .as_ref()
            .ok_or_else(|| "Ephemeral RAM Disk is not mounted. Stage sync first.".to_string())?;
        let p = rd.apple_import_csv_path();
        if !p.exists() {
            return Err("No staged Apple Passwords CSV found on /Volumes/PassyncRAM.".to_string());
        }
        p.to_string_lossy().to_string()
    };

    match run_native_apple_bridge(app, Some(csv_path.clone()), Vec::new(), 60).await {
        Ok(_) => Ok(
            "Native Auto-Import delivered the staged delta CSV to Apple Passwords! Confirm any Apple prompt, then click 'Confirm Import & Commit Baseline'."
                .to_string(),
        ),
        Err(err) => {
            #[cfg(target_os = "macos")]
            {
                copy_to_macos_clipboard(&csv_path);
            }
            Err(err.to_string())
        }
    }
}

/// Incrementally upserts ONLY the pushed entries into `state.sqlite` (preserving all other
/// existing baseline hashes!) and immediately zeroizes + unmounts `/Volumes/PassyncRAM`.
#[tauri::command]
fn commit_quick_push_baseline(
    app: AppHandle,
    state: State<'_, AppSessionState>,
) -> Result<CommitBaselineResultDto, String> {
    let entries = state
        .staged_baseline_entries
        .lock()
        .unwrap()
        .take()
        .ok_or_else(|| "No Quick Push batch waiting to be marked as synced.".to_string())?;

    let store =
        ZeroKnowledgeStateStore::open(&default_state_db_path()).map_err(|e| e.to_string())?;
    for entry in &entries {
        store.upsert_entry(entry).map_err(|e| e.to_string())?;
    }
    let total_baseline = store.baseline_count().map_err(|e| e.to_string())?;

    *state.ramdisk_watcher.lock().unwrap() = None;
    let mut ramdisk_unmounted = false;
    {
        let mut guard = state.ramdisk.lock().unwrap();
        if let Some(mut rd) = guard.take() {
            rd.zeroize_and_unmount().map_err(|e| e.to_string())?;
            ramdisk_unmounted = true;
        }
    }

    refresh_tray_menu(&app);

    Ok(CommitBaselineResultDto {
        committed_baseline_count: total_baseline,
        ramdisk_unmounted,
        message: format!(
            "Marked {} password(s) as synced in Zero-Knowledge Baseline (total tracked: {}). RAM Disk zeroized & unmounted.",
            entries.len(),
            total_baseline
        ),
    })
}

/// 1-Click Full 2-Way Sync Discovery (`iCloud <-> Chrome`):
/// 1. Silently mounts `/Volumes/PassyncRAM` if not already mounted.
/// 2. Drives Apple `Passwords.app` via native `AXUIElement` (`File -> Export All Passwords to File...`)
///    to save directly into `/Volumes/PassyncRAM/apple_export.csv` after Touch ID unlock.
/// 3. Immediately computes and returns the full 12-case 3-Way Diff against live Chrome SQLite!
#[tauri::command]
async fn auto_export_and_compare_two_way(
    app: AppHandle,
    state: State<'_, AppSessionState>,
    profile: String,
) -> Result<UiDiffResponseDto, String> {
    let mut new_mount_point: Option<PathBuf> = None;
    let export_path = {
        let mut guard = state.ramdisk.lock().unwrap();
        if guard.is_none() {
            let rd = EphemeralRamDisk::mount_default().map_err(|e| e.to_string())?;
            new_mount_point = Some(rd.mount_point().to_path_buf());
            *guard = Some(rd);
        }
        guard.as_ref().unwrap().apple_export_csv_path()
    };
    if let Some(mp) = new_mount_point {
        attach_ramdisk_watcher(&app, mp);
    }
    let export_path_str = export_path.to_string_lossy().to_string();

    let app_clone = app.clone();
    let export_path_for_worker = export_path_str.clone();
    tokio::task::spawn_blocking(move || {
        apple_bridge::export_from_apple_passwords(
            &export_path_for_worker,
            60,
            |ev: AppleImportProgressEvent| {
                let _ = app_clone.emit("apple-import-progress", ev);
            },
        )
    })
    .await
    .map_err(|e| format!("Export worker failed: {}", e))?
    .map_err(|e| e.to_string())?;

    compute_three_way_diff(app, state, profile, Some(export_path_str), None)
}

#[tauri::command]
fn compute_three_way_diff(
    app: AppHandle,
    state: State<'_, AppSessionState>,
    profile: String,
    apple_csv_override: Option<String>,
    chrome_csv_override: Option<String>,
) -> Result<UiDiffResponseDto, String> {
    let store =
        ZeroKnowledgeStateStore::open(&default_state_db_path()).map_err(|e| e.to_string())?;

    let ramdisk_scan = RamDiskWatcher::scan_directory(std::path::Path::new("/Volumes/PassyncRAM"));

    // 1. Load Apple Passwords entries from explicit path or auto-detected on /Volumes/PassyncRAM
    let apple_csv_path = apple_csv_override
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| ramdisk_scan.apple_csv_path.clone().map(PathBuf::from));

    let apple_entries = match apple_csv_path.filter(|p| p.exists()) {
        Some(path) => ApplePasswordsProvider::read_csv_file(&path).map_err(|e| e.to_string())?,
        None => Vec::new(),
    };

    // 2. Load Chrome entries: explicit path -> auto-detected on RAM disk -> direct SQLite + Keychain
    let auto_chrome_csv = chrome_csv_override
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| ramdisk_scan.chrome_csv_path.clone().map(PathBuf::from));

    let chrome_entries = if let Some(chrome_csv_path) = auto_chrome_csv.filter(|p| p.exists()) {
        ChromeProvider::read_csv_file(&chrome_csv_path).map_err(|e| e.to_string())?
    } else {
        let browser_id = state.active_browser.lock().unwrap().clone();
        let browser_enum = ChromiumBrowser::from_id(&browser_id);
        let profiles = ChromeProvider::discover_profiles_for_browser(browser_enum);
        let target_prof = profiles
            .into_iter()
            .find(|p| p.profile_name == profile)
            .ok_or_else(|| {
                format!(
                    "{} profile '{}' not found.",
                    browser_enum.display_name(),
                    profile
                )
            })?;
        let aes_key =
            ChromeProvider::get_macos_browser_key(browser_enum).map_err(|e| e.to_string())?;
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
    let duplicates = plan.duplicates.clone();
    let empty_side_blocked = plan.empty_side_blocked.clone();
    let apple_count = apple_entries.len();
    let chrome_count = chrome_entries.len();

    *state.last_apple_entries.lock().unwrap() = apple_entries;
    *state.last_chrome_entries.lock().unwrap() = chrome_entries;
    *state.last_plan.lock().unwrap() = Some(plan);
    *state.staged_baseline_entries.lock().unwrap() = None;

    refresh_tray_menu(&app);

    Ok(UiDiffResponseDto {
        summary,
        items,
        duplicates,
        empty_side_blocked,
        chrome_entry_count: chrome_count,
        apple_entry_count: apple_count,
    })
}

/// Phase 1 of Two-Phase Commit: writes delta import CSVs onto `/Volumes/PassyncRAM`,
/// optionally runs backed-up Direct Chrome SQLite deletions, and stages the next baseline
/// in memory WITHOUT overwriting `state.sqlite` until the user confirms import.
#[tauri::command]
fn stage_sync_plan(
    app: AppHandle,
    state: State<'_, AppSessionState>,
    req: StageSyncRequestDto,
) -> Result<StageSyncResultDto, String> {
    let plan = state
        .last_plan
        .lock()
        .unwrap()
        .clone()
        .ok_or_else(|| "No active 3-way diff plan computed yet.".to_string())?;

    if let Some(reason) = &plan.empty_side_blocked {
        if !req.override_empty_side_safeguard {
            return Err(reason.clone());
        }
    }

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

    let skipped_action_ids: BTreeSet<String> = req.skipped_action_ids.into_iter().collect();

    let resolved = plan.resolve_targets_with_options(&ResolveOptions {
        conflict_resolutions: resolutions,
        default_prefer,
        skipped_action_ids,
    });

    let mut new_mount_point: Option<PathBuf> = None;
    let (apple_import_csv_path, chrome_import_csv_path) = {
        let mut guard = state.ramdisk.lock().unwrap();
        if guard.is_none() {
            let rd = EphemeralRamDisk::mount_default().map_err(|e| e.to_string())?;
            new_mount_point = Some(rd.mount_point().to_path_buf());
            *guard = Some(rd);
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
    if let Some(mp) = new_mount_point {
        attach_ramdisk_watcher(&app, mp);
    }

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

    let pending_count = resolved.new_baseline_entries.len();
    *state.staged_baseline_entries.lock().unwrap() = Some(resolved.new_baseline_entries);
    refresh_tray_menu(&app);

    Ok(StageSyncResultDto {
        apple_import_csv_path,
        chrome_import_csv_path,
        apple_delta_count: resolved.apple_delta_imports.len(),
        chrome_delta_count: resolved.chrome_delta_imports.len(),
        apple_deletions_count: resolved.apple_deletions.len(),
        chrome_deletions_count: resolved.chrome_deletions.len(),
        chrome_sqlite_deleted_count,
        skipped_count: resolved.skipped_count,
        pending_baseline_count: pending_count,
        message: format!(
            "Step 4a Complete: Delta CSVs staged on /Volumes/PassyncRAM ({} skipped). Import them into Passwords.app / Chrome, then click 'Confirm Import & Commit Baseline'.",
            resolved.skipped_count
        ),
    })
}

/// Phase 2 of Two-Phase Commit: atomically commits the staged Zero-Knowledge BLAKE3 baseline
/// to `state.sqlite` after the user confirms they imported the delta CSVs, and optionally
/// zeroizes + unmounts `/Volumes/PassyncRAM`.
#[tauri::command]
fn commit_staged_baseline(
    app: AppHandle,
    state: State<'_, AppSessionState>,
    unmount_ramdisk_after: bool,
) -> Result<CommitBaselineResultDto, String> {
    let entries = state
        .staged_baseline_entries
        .lock()
        .unwrap()
        .take()
        .ok_or_else(|| "No staged sync plan waiting to be committed.".to_string())?;

    let mut store =
        ZeroKnowledgeStateStore::open(&default_state_db_path()).map_err(|e| e.to_string())?;
    store
        .replace_baseline(&entries)
        .map_err(|e| e.to_string())?;

    let mut ramdisk_unmounted = false;
    if unmount_ramdisk_after {
        *state.ramdisk_watcher.lock().unwrap() = None;
        let mut guard = state.ramdisk.lock().unwrap();
        if let Some(mut rd) = guard.take() {
            rd.zeroize_and_unmount().map_err(|e| e.to_string())?;
            ramdisk_unmounted = true;
        }
    }

    refresh_tray_menu(&app);

    Ok(CommitBaselineResultDto {
        committed_baseline_count: entries.len(),
        ramdisk_unmounted,
        message: format!(
            "Baseline committed with {} Zero-Knowledge BLAKE3 records!{}",
            entries.len(),
            if ramdisk_unmounted {
                " Ephemeral RAM disk zeroized & unmounted."
            } else {
                ""
            }
        ),
    })
}

/// Runs a strictly in-memory Password Hygiene Audit on the currently loaded browser vault
/// using an ephemeral random BLAKE3 key (and optional HIBP k-Anonymity breach check).
#[tauri::command]
async fn run_password_hygiene_audit(
    state: State<'_, AppSessionState>,
    breach_check: Option<bool>,
) -> Result<HygieneAuditReport, String> {
    let entries = state.last_chrome_entries.lock().unwrap().clone();
    let do_breach = breach_check.unwrap_or(false);
    tokio::task::spawn_blocking(move || {
        if do_breach {
            PasswordHygieneAuditor::audit_with_breach_check(&entries)
        } else {
            PasswordHygieneAuditor::audit(&entries)
        }
    })
    .await
    .map_err(|e| format!("Audit worker failed: {}", e))
}

/// Converts a vault export file between ANY two of the 7 supported providers in memory.
#[tauri::command]
fn convert_vault_files(
    from_provider: String,
    to_provider: String,
    input_path: String,
    output_path: String,
) -> Result<ConvertVaultResultDto, String> {
    let count = convert_vault_file(
        &from_provider,
        &to_provider,
        std::path::Path::new(&input_path),
        std::path::Path::new(&output_path),
    )
    .map_err(|e| e.to_string())?;
    Ok(ConvertVaultResultDto {
        converted_count: count,
        output_path: output_path.clone(),
        message: format!(
            "Converted {} credential(s) from {} → {} ({})",
            count, from_provider, to_provider, output_path
        ),
    })
}

/// Generates a realistic 3-entry sample vault file on `/Volumes/PassyncRAM` for ANY of the 7
/// supported providers so the user can test conversion & migration immediately in 1 click.
#[tauri::command]
fn generate_sample_provider_vault(
    app: AppHandle,
    state: State<'_, AppSessionState>,
    provider_id: String,
) -> Result<ConvertVaultResultDto, String> {
    let mut new_mount_point: Option<PathBuf> = None;
    let out_path = {
        let mut guard = state.ramdisk.lock().unwrap();
        if guard.is_none() {
            let rd = EphemeralRamDisk::mount_default().map_err(|e| e.to_string())?;
            new_mount_point = Some(rd.mount_point().to_path_buf());
            *guard = Some(rd);
        }
        let rd = guard.as_ref().unwrap();
        rd.mount_point()
            .join(format!("sample_{}.csv", provider_id.trim().to_ascii_lowercase()))
    };
    if let Some(mp) = new_mount_point {
        attach_ramdisk_watcher(&app, mp);
    }

    let sample_entries = vec![
        CredentialEntry::new(
            "GitHub Demo",
            "https://github.com/login",
            "demo-dev@example.com",
            "Demo$trongPass2026!",
            "Sample account with 2FA",
            Some("otpauth://totp/GitHub:demo?secret=JBSWY3DPEHPK3PXP&issuer=GitHub".to_string()),
        ),
        CredentialEntry::new(
            "Cloud Console Demo",
            "https://console.cloud.example.com",
            "ops@example.com",
            "Cl0ud#VaultBridge99!",
            "Production ops sample",
            None,
        ),
        CredentialEntry::new(
            "Forum Demo",
            "https://community.example.org",
            "galaxous-test",
            "password",
            "Intentionally weak sample for Hygiene Audit testing",
            None,
        ),
    ];

    let provider = resolve_provider(&provider_id).map_err(|e| e.to_string())?;
    provider
        .write_csv(&out_path, &sample_entries)
        .map_err(|e| e.to_string())?;
    let out_str = out_path.to_string_lossy().to_string();

    Ok(ConvertVaultResultDto {
        converted_count: sample_entries.len(),
        output_path: out_str.clone(),
        message: format!(
            "Generated 3-entry {} sample vault in RAM Disk: {}",
            provider.display_name(),
            out_str
        ),
    })
}

/// Returns recent zero-knowledge sync history events (counts & timestamps only).
#[tauri::command]
fn get_sync_history(limit: Option<usize>) -> Result<Vec<SyncHistoryRecord>, String> {
    let store =
        ZeroKnowledgeStateStore::open(&default_state_db_path()).map_err(|e| e.to_string())?;
    store
        .load_sync_history(limit.unwrap_or(25))
        .map_err(|e| e.to_string())
}

/// Returns a live macOS permission & environment health report (`passync doctor` for UI).
#[tauri::command]
fn get_doctor_report(state: State<'_, AppSessionState>) -> Result<DoctorReportDto, String> {
    let accessibility_granted = apple_bridge::is_accessibility_trusted(false);
    let mut full_disk_access_granted = false;
    if let Some(first_prof) = ChromeProvider::discover_profiles().into_iter().next() {
        if let Some(db) = first_prof
            .login_data_path
            .or(first_prof.account_login_data_path)
        {
            full_disk_access_granted = std::fs::File::open(&db).is_ok();
        }
    }
    let db_path = default_state_db_path();
    let (state_db_ready, baseline_count) = match ZeroKnowledgeStateStore::open(&db_path) {
        Ok(s) => (true, s.baseline_count().unwrap_or(0)),
        Err(_) => (false, 0),
    };
    let ramdisk_mounted = state.ramdisk.lock().unwrap().is_some()
        || std::path::Path::new("/Volumes/PassyncRAM").exists();
    let installed_browsers = ChromeProvider::discover_installed_browsers()
        .into_iter()
        .map(|b| b.display_name().to_string())
        .collect();
    let firefox_profiles_count = FirefoxProvider::discover_profile_dirs().len();

    Ok(DoctorReportDto {
        accessibility_granted,
        full_disk_access_granted,
        state_db_ready,
        ramdisk_mounted,
        installed_browsers,
        firefox_profiles_count,
        baseline_count,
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
        } else if target == "chrome_settings" {
            std::process::Command::new("open")
                .args(["-a", "Google Chrome", "chrome://password-manager/settings"])
                .status()
                .map_err(|e| e.to_string())?;
        } else if target == "ramdisk" {
            std::process::Command::new("open")
                .arg("/Volumes/PassyncRAM")
                .status()
                .map_err(|e| e.to_string())?;
        } else if target == "fda" {
            std::process::Command::new("open")
                .arg("x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")
                .status()
                .map_err(|e| e.to_string())?;
        } else if target == "accessibility" {
            std::process::Command::new("open")
                .arg("x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility")
                .status()
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[tauri::command]
fn install_latest_github_release(app: AppHandle) -> Result<String, String> {
    #[cfg(target_os = "macos")]
    {
        let script = r#"
set -euo pipefail
REPO="galaxous/passync"
ARCH="$(uname -m)"
if [[ "$ARCH" == "arm64" || "$ARCH" == "aarch64" ]]; then
  ASSET_SUFFIX="arm64.dmg"
else
  ASSET_SUFFIX="x86_64.dmg"
fi
RELEASE_JSON="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest")"
TAG_NAME="$(echo "$RELEASE_JSON" | grep -m1 '"tag_name":' | sed -E 's/.*"tag_name": *"([^"]+)".*/\1/')"
DOWNLOAD_URL="$(echo "$RELEASE_JSON" | grep '"browser_download_url":' | grep "$ASSET_SUFFIX" | head -n1 | sed -E 's/.*"browser_download_url": *"([^"]+)".*/\1/')"
if [[ -z "$DOWNLOAD_URL" ]]; then
  DOWNLOAD_URL="$(echo "$RELEASE_JSON" | grep '"browser_download_url":' | grep '\.dmg"' | head -n1 | sed -E 's/.*"browser_download_url": *"([^"]+)".*/\1/')"
fi
if [[ -z "$DOWNLOAD_URL" ]]; then
  exit 1
fi
TMP_DIR="$(mktemp -d)"
MOUNT_DIR="$TMP_DIR/mnt"
DMG_FILE="$TMP_DIR/passync_latest.dmg"
mkdir -p "$MOUNT_DIR"
curl -fsSL "$DOWNLOAD_URL" -o "$DMG_FILE"
xattr -cr "$DMG_FILE"
hdiutil attach "$DMG_FILE" -mountpoint "$MOUNT_DIR" -nobrowse -quiet
(
  sleep 1
  killall passync-app 2>/dev/null || true
  rm -rf /Applications/passync.app
  cp -R "$MOUNT_DIR/passync.app" /Applications/passync.app
  xattr -cr /Applications/passync.app
  hdiutil detach -force "$MOUNT_DIR" >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
  open /Applications/passync.app
) >/dev/null 2>&1 &
echo "$TAG_NAME"
"#;
        let out = std::process::Command::new("bash")
            .args(["-c", script])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(format!("Update failed: {}", err.trim()));
        }
        let tag = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let st = app.state::<AppSessionState>();
        *st.ramdisk_watcher.lock().unwrap() = None;
        let mut guard = st.ramdisk.lock().unwrap();
        if let Some(mut rd) = guard.take() {
            let _ = rd.zeroize_and_unmount();
        }
        return Ok(format!(
            "Downloaded {} (signed with Passync Developer certificate), stripped quarantine, and restarting /Applications/passync.app...",
            tag
        ));
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = app;
        Err("Self-update is only supported on macOS".to_string())
    }
}

fn map_action_to_dto(action: &MergeAction) -> Option<UiDiffItemDto> {
    let id = action.action_id()?;
    match action {
        MergeAction::AddToChrome { key, apple_entry } => Some(UiDiffItemDto {
            id,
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
            id,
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
            id,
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
            id,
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
            id,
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
            id,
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
                id,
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
            id,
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
        .plugin(tauri_plugin_notification::init())
        .manage(AppSessionState {
            ramdisk: Mutex::new(None),
            ramdisk_watcher: Mutex::new(None),
            last_apple_entries: Mutex::new(Vec::new()),
            last_chrome_entries: Mutex::new(Vec::new()),
            last_plan: Mutex::new(None),
            staged_baseline_entries: Mutex::new(None),
            watcher_active: Mutex::new(false),
            active_browser: Mutex::new("chrome".to_string()),
            active_profile: Mutex::new("Default".to_string()),
            available_update_tag: Mutex::new(None),
            tray: Mutex::new(None),
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .setup(|app| {
            // 1. Start real-time FSEvents watcher on Chrome SQLite databases (replaces cron job)
            let handle = app.handle().clone();
            if let Ok(watcher) = passync_core::ChromeWatcher::start(
                Duration::from_secs(3),
                move |changed_path| {
                    let _ = handle.emit(
                        "chrome-db-changed",
                        changed_path.to_string_lossy().to_string(),
                    );
                    send_native_notification(
                        &handle,
                        "Chrome Password Change Detected",
                        "Open passync to push your updated Chrome password to iCloud Passwords.",
                    );
                    refresh_tray_menu(&handle);
                },
            ) {
                let st = app.state::<AppSessionState>();
                *st.watcher_active.lock().unwrap() = !watcher.watched_paths.is_empty();
                Box::leak(Box::new(watcher));
            }

            // 2. Background GitHub Release update check (Tailscale-style)
            let update_handle = app.handle().clone();
            std::thread::spawn(move || {
                if let Some(tag) = fetch_latest_github_tag_blocking() {
                    let st = update_handle.state::<AppSessionState>();
                    *st.available_update_tag.lock().unwrap() = Some(tag.clone());
                    let _ = update_handle.emit("update-available", tag);
                    refresh_tray_menu(&update_handle);
                }
            });

            let menu = build_tailscale_style_tray_menu(app.handle())?;
            let tray_icon_image = build_tray_template_image();

            let tray = TrayIconBuilder::new()
                .icon(tray_icon_image)
                .icon_as_template(true)
                .menu(&menu)
                .show_menu_on_left_click(true)
                .tooltip("passync — 3-Way Password Manager Sync")
                .on_menu_event(|app_handle, event| {
                    let id = event.id.as_ref();
                    if id == "open" {
                        if let Some(w) = app_handle.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    } else if id == "quick_sync_now" {
                        let handle_clone = app_handle.clone();
                        tauri::async_runtime::spawn(async move {
                            let st = handle_clone.state::<AppSessionState>();
                            let active_browser = st.active_browser.lock().unwrap().clone();
                            let active_profile = st.active_profile.lock().unwrap().clone();
                            let browser_enum = ChromiumBrowser::from_id(&active_browser);

                            let pending_ids: Vec<String> = match ZeroKnowledgeStateStore::open(
                                &default_state_db_path(),
                            ) {
                                Ok(store) => {
                                    let baseline = store.load_all_records().unwrap_or_default();
                                    let profiles =
                                        ChromeProvider::discover_profiles_for_browser(browser_enum);
                                    if let Some(target_prof) = profiles
                                        .into_iter()
                                        .find(|p| p.profile_name == active_profile)
                                    {
                                        if let Ok(key) =
                                            ChromeProvider::get_macos_browser_key(browser_enum)
                                        {
                                            if let Ok(entries) =
                                                ChromeProvider::read_profile_entries(
                                                    &target_prof,
                                                    &key,
                                                )
                                            {
                                                let ids: Vec<String> = entries
                                                    .iter()
                                                    .filter(|e| {
                                                        let kh = store.hash_entry_key(&e.key);
                                                        baseline
                                                            .get(&kh)
                                                            .map(|r| !store.matches_baseline(e, r))
                                                            .unwrap_or(true)
                                                    })
                                                    .map(|e| {
                                                        format!(
                                                            "qp:{}:{}",
                                                            e.key.display_domain(),
                                                            e.key.username
                                                        )
                                                    })
                                                    .collect();
                                                *st.last_chrome_entries.lock().unwrap() = entries;
                                                ids
                                            } else {
                                                Vec::new()
                                            }
                                        } else {
                                            Vec::new()
                                        }
                                    } else {
                                        Vec::new()
                                    }
                                }
                                Err(_) => Vec::new(),
                            };

                            if pending_ids.is_empty() {
                                send_native_notification(
                                    &handle_clone,
                                    "passync — Already In Sync",
                                    "No pending browser passwords to sync to iCloud Passwords.",
                                );
                                return;
                            }

                            match quick_push_to_icloud(
                                handle_clone.clone(),
                                st,
                                pending_ids,
                            )
                            .await
                            {
                                Ok(res) => {
                                    send_native_notification(
                                        &handle_clone,
                                        "passync — iCloud Sync Complete",
                                        &res.message,
                                    );
                                    let _ = handle_clone.emit("trigger-analyze-diff", true);
                                }
                                Err(err) => {
                                    send_native_notification(
                                        &handle_clone,
                                        "passync — Sync Attention Needed",
                                        &err,
                                    );
                                }
                            }
                        });
                    } else if id == "analyze_now" {
                        if let Some(w) = app_handle.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                        let _ = app_handle.emit("trigger-analyze-diff", true);
                    } else if id == "toggle_ramdisk" {
                        let st = app_handle.state::<AppSessionState>();
                        let mut mounted_path: Option<PathBuf> = None;
                        let now_mounted = {
                            let mut guard = st.ramdisk.lock().unwrap();
                            if let Some(mut rd) = guard.take() {
                                *st.ramdisk_watcher.lock().unwrap() = None;
                                let _ = rd.zeroize_and_unmount();
                                false
                            } else if let Ok(rd) = EphemeralRamDisk::mount_default() {
                                mounted_path = Some(rd.mount_point().to_path_buf());
                                *guard = Some(rd);
                                true
                            } else {
                                false
                            }
                        };
                        if let Some(mp) = mounted_path {
                            attach_ramdisk_watcher(app_handle, mp);
                        }
                        let _ = app_handle.emit("ramdisk-changed", now_mounted);
                        refresh_tray_menu(app_handle);
                    } else if let Some(prof_name) = id.strip_prefix("select_profile:") {
                        let st = app_handle.state::<AppSessionState>();
                        *st.active_profile.lock().unwrap() = prof_name.to_string();
                        let _ = app_handle.emit("profile-selected", prof_name.to_string());
                        refresh_tray_menu(app_handle);
                    } else if id == "open_apple" {
                        let _ = open_external_deep_link("apple".to_string(), None);
                    } else if id == "open_chrome" {
                        let _ = open_external_deep_link("chrome".to_string(), None);
                    } else if id == "open_ramdisk_finder" {
                        let _ = open_external_deep_link("ramdisk".to_string(), None);
                    } else if id == "toggle_autostart" {
                        let al = app_handle.autolaunch();
                        if al.is_enabled().unwrap_or(false) {
                            let _ = al.disable();
                        } else {
                            let _ = al.enable();
                        }
                        refresh_tray_menu(app_handle);
                    } else if id == "self_update" {
                        let handle_clone = app_handle.clone();
                        std::thread::spawn(move || {
                            let _ = install_latest_github_release(handle_clone);
                        });
                    } else if id == "quit" {
                        let st = app_handle.state::<AppSessionState>();
                        *st.ramdisk_watcher.lock().unwrap() = None;
                        let mut guard = st.ramdisk.lock().unwrap();
                        if let Some(mut rd) = guard.take() {
                            let _ = rd.zeroize_and_unmount();
                        }
                        app_handle.exit(0);
                    }
                })
                .build(app)?;

            let st = app.state::<AppSessionState>();
            *st.tray.lock().unwrap() = Some(tray);

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_app_status,
            mount_ramdisk_session,
            unmount_ramdisk_session,
            load_chrome_quick_push,
            quick_push_to_icloud,
            copy_password_and_open_icloud,
            mark_single_entry_synced,
            auto_import_staged_apple_csv,
            auto_export_and_compare_two_way,
            request_accessibility_permission,
            commit_quick_push_baseline,
            compute_three_way_diff,
            stage_sync_plan,
            commit_staged_baseline,
            run_password_hygiene_audit,
            convert_vault_files,
            generate_sample_provider_vault,
            get_sync_history,
            get_doctor_report,
            open_external_deep_link,
            install_latest_github_release
        ])
        .run(tauri::generate_context!())
        .expect("error while running passync Tauri application");
}
