use crate::chrome::ChromeProvider;
use anyhow::Result;
use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

/// Real-time file system watcher (`FSEvents` on macOS) for Chrome's `Login Data` and
/// `Login Data For Account` SQLite databases.
/// Replaces the need for any cron job or polling script.
pub struct ChromeWatcher {
    _watcher: RecommendedWatcher,
    pub watched_paths: Vec<PathBuf>,
}

impl ChromeWatcher {
    /// Starts watching all discovered Chrome profile SQLite files for changes to
    /// `Login Data` or `Login Data For Account`, invoking `on_change` (debounced by `debounce_dur`)
    /// whenever Chrome writes a password addition, update, or deletion.
    pub fn start<F>(debounce_dur: Duration, mut on_change: F) -> Result<Self>
    where
        F: FnMut(PathBuf) + Send + 'static,
    {
        let profiles = ChromeProvider::discover_profiles();
        let mut targets: Vec<PathBuf> = Vec::new();
        for p in profiles {
            // Watch the profile directory itself (catches Login Data-journal / atomic renames)
            // AND the SQLite files directly as fallback.
            targets.push(p.profile_dir);
            if let Some(ld) = p.login_data_path {
                targets.push(ld);
            }
            if let Some(ald) = p.account_login_data_path {
                targets.push(ald);
            }
        }
        Self::start_for_dirs(targets, debounce_dur, move |p| on_change(p))
    }

    pub fn start_for_dirs<F>(
        dirs_to_watch: Vec<PathBuf>,
        debounce_dur: Duration,
        mut on_change: F,
    ) -> Result<Self>
    where
        F: FnMut(PathBuf) + Send + 'static,
    {
        let (tx, rx): (_, Receiver<notify::Result<Event>>) = channel();

        let mut watcher = RecommendedWatcher::new(tx, Config::default())?;
        let mut active_paths = Vec::new();

        for dir in dirs_to_watch {
            if dir.exists() {
                if watcher.watch(&dir, RecursiveMode::NonRecursive).is_ok() {
                    active_paths.push(dir);
                }
            }
        }

        std::thread::spawn(move || {
            let mut last_fired: Option<Instant> = None;
            while let Ok(res) = rx.recv() {
                if let Ok(event) = res {
                    let relevant_path = event.paths.into_iter().find(|p| {
                        p.file_name()
                            .map(|f| {
                                let name = f.to_string_lossy();
                                name == "Login Data"
                                    || name == "Login Data For Account"
                                    || name == "Login Data-journal"
                                    || name == "Login Data For Account-journal"
                            })
                            .unwrap_or(false)
                    });

                    if let Some(matched) = relevant_path {
                        let now = Instant::now();
                        let should_fire = match last_fired {
                            Some(prev) => now.duration_since(prev) >= debounce_dur,
                            None => true,
                        };
                        if should_fire {
                            last_fired = Some(now);
                            on_change(matched);
                        }
                    }
                }
            }
        });

        Ok(Self {
            _watcher: watcher,
            watched_paths: active_paths,
        })
    }
}

/// Snapshot of CSV files detected on `/Volumes/PassyncRAM`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RamDiskCsvStatus {
    pub apple_csv_path: Option<String>,
    pub apple_csv_name: Option<String>,
    pub chrome_csv_path: Option<String>,
    pub chrome_csv_name: Option<String>,
}

/// Real-time FSEvents watcher for `/Volumes/PassyncRAM` that immediately detects
/// Apple Passwords or Chrome CSV exports as soon as the user saves them onto the RAM disk.
pub struct RamDiskWatcher {
    _watcher: RecommendedWatcher,
}

impl RamDiskWatcher {
    /// Inspects a directory (typically `/Volumes/PassyncRAM`) and identifies Apple and Chrome CSVs
    /// by inspecting their CSV header line (regardless of filename).
    pub fn scan_directory(dir: &Path) -> RamDiskCsvStatus {
        let mut status = RamDiskCsvStatus::default();
        let Ok(entries) = std::fs::read_dir(dir) else {
            return status;
        };

        for entry in entries.flatten() {
            let path = entry.path();
            let fname = entry.file_name().to_string_lossy().to_string();
            if !fname.ends_with(".csv")
                || fname == "import_to_apple.csv"
                || fname == "import_to_chrome.csv"
            {
                continue;
            }
            if let Ok(content) = std::fs::read_to_string(&path) {
                if let Some(first_line) = content.lines().next() {
                    let header = first_line.trim().trim_start_matches('\u{feff}');
                    if header.starts_with("Title,URL,Username,Password")
                        && status.apple_csv_path.is_none()
                    {
                        status.apple_csv_path = Some(path.to_string_lossy().to_string());
                        status.apple_csv_name = Some(fname);
                    } else if header.starts_with("name,url,username,password")
                        && status.chrome_csv_path.is_none()
                    {
                        status.chrome_csv_path = Some(path.to_string_lossy().to_string());
                        status.chrome_csv_name = Some(fname);
                    }
                }
            }
        }
        status
    }

    pub fn start<F>(ramdisk_dir: PathBuf, debounce_dur: Duration, mut on_update: F) -> Result<Self>
    where
        F: FnMut(RamDiskCsvStatus) + Send + 'static,
    {
        let (tx, rx): (_, Receiver<notify::Result<Event>>) = channel();
        let mut watcher = RecommendedWatcher::new(tx, Config::default())?;
        watcher.watch(&ramdisk_dir, RecursiveMode::NonRecursive)?;

        std::thread::spawn(move || {
            let mut last_fired: Option<Instant> = None;
            while let Ok(res) = rx.recv() {
                if res.is_ok() {
                    let now = Instant::now();
                    let should_fire = match last_fired {
                        Some(prev) => now.duration_since(prev) >= debounce_dur,
                        None => true,
                    };
                    if should_fire {
                        last_fired = Some(now);
                        // Brief pause so macOS finishes flushing the exported CSV file
                        std::thread::sleep(Duration::from_millis(250));
                        let status = Self::scan_directory(&ramdisk_dir);
                        on_update(status);
                    }
                }
            }
        });

        Ok(Self { _watcher: watcher })
    }
}
