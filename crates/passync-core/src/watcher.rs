use crate::chrome::ChromeProvider;
use anyhow::Result;
use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};
use std::path::PathBuf;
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
    /// Starts watching all discovered Chrome profile directories for changes to
    /// `Login Data` or `Login Data For Account`, invoking `on_change` (debounced by `debounce_dur`)
    /// whenever Chrome writes a password addition, update, or deletion.
    pub fn start<F>(debounce_dur: Duration, mut on_change: F) -> Result<Self>
    where
        F: FnMut(PathBuf) + Send + 'static,
    {
        let profiles = ChromeProvider::discover_profiles();
        let mut targets: Vec<PathBuf> = Vec::new();
        for p in profiles {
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
