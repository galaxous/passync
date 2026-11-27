use crate::model::{CredentialEntry, EntryKey, ProviderSource};
use crate::state::ZeroKnowledgeStateStore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictReason {
    /// Entry was not in baseline and exists in both Apple and Chrome with different passwords/notes.
    BothAddedDifferently,
    /// Entry existed in baseline and was modified in both Apple and Chrome to different values.
    BothModifiedDifferently,
    /// Entry was modified in Apple, but deleted in Chrome since the last sync.
    ModifiedInAppleDeletedInChrome,
    /// Entry was deleted in Apple, but modified in Chrome since the last sync.
    DeletedInAppleModifiedInChrome,
}

/// Warning emitted when a single source (Apple or Chrome) contains multiple entries
/// sharing the same normalized `(host, port, username)` key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateWarning {
    pub source: ProviderSource,
    pub key: EntryKey,
    pub occurrences: usize,
    pub passwords_differ: bool,
}

/// Represents a single categorized action in the 3-way merge plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action_type", rename_all = "snake_case")]
pub enum MergeAction {
    /// Already identical on both sides (or metadata enriched cleanly).
    InSync {
        key: EntryKey,
        entry: CredentialEntry,
        needs_baseline_update: bool,
    },
    /// New entry created in Apple Passwords -> should be added to Chrome.
    AddToChrome {
        key: EntryKey,
        apple_entry: CredentialEntry,
    },
    /// New entry created in Chrome -> should be added to Apple Passwords.
    AddToApple {
        key: EntryKey,
        chrome_entry: CredentialEntry,
    },
    /// Entry was updated in Apple Passwords -> should update Chrome.
    UpdateChrome {
        key: EntryKey,
        old_chrome: CredentialEntry,
        new_apple: CredentialEntry,
    },
    /// Entry was updated in Chrome -> should update Apple Passwords.
    UpdateApple {
        key: EntryKey,
        old_apple: CredentialEntry,
        new_chrome: CredentialEntry,
    },
    /// Entry existed in baseline, was deleted in Chrome, and unchanged in Apple -> delete from Apple.
    DeleteFromApple {
        key: EntryKey,
        apple_entry: CredentialEntry,
    },
    /// Entry existed in baseline, was deleted in Apple, and unchanged in Chrome -> delete from Chrome.
    DeleteFromChrome {
        key: EntryKey,
        chrome_entry: CredentialEntry,
    },
    /// Entry existed in baseline and was deleted on both sides -> remove hash from baseline.
    RemoveFromBaseline {
        key_hash: String,
    },
    /// True 3-way conflict requiring user decision (or `--prefer` resolution).
    Conflict {
        key: EntryKey,
        apple_entry: Option<CredentialEntry>,
        chrome_entry: Option<CredentialEntry>,
        reason: ConflictReason,
    },
}

impl MergeAction {
    /// Deterministic string identifier used by UI checkboxes and `skipped_action_ids`.
    pub fn action_id(&self) -> Option<String> {
        match self {
            MergeAction::AddToChrome { key, .. } => {
                Some(format!("add_chrome:{}:{}", key.display_domain(), key.username))
            }
            MergeAction::AddToApple { key, .. } => {
                Some(format!("add_apple:{}:{}", key.display_domain(), key.username))
            }
            MergeAction::UpdateChrome { key, .. } => {
                Some(format!("upd_chrome:{}:{}", key.display_domain(), key.username))
            }
            MergeAction::UpdateApple { key, .. } => {
                Some(format!("upd_apple:{}:{}", key.display_domain(), key.username))
            }
            MergeAction::DeleteFromApple { key, .. } => {
                Some(format!("del_apple:{}:{}", key.display_domain(), key.username))
            }
            MergeAction::DeleteFromChrome { key, .. } => {
                Some(format!("del_chrome:{}:{}", key.display_domain(), key.username))
            }
            MergeAction::Conflict { key, .. } => {
                Some(format!("conflict:{}:{}", key.display_domain(), key.username))
            }
            MergeAction::InSync { key, .. } => {
                Some(format!("sync:{}:{}", key.display_domain(), key.username))
            }
            MergeAction::RemoveFromBaseline { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeSummary {
    pub in_sync_count: usize,
    pub add_to_chrome_count: usize,
    pub add_to_apple_count: usize,
    pub update_chrome_count: usize,
    pub update_apple_count: usize,
    pub delete_from_apple_count: usize,
    pub delete_from_chrome_count: usize,
    pub conflict_count: usize,
    pub duplicate_warning_count: usize,
}

#[derive(Debug, Clone, Default)]
pub struct ResolveOptions {
    pub conflict_resolutions: BTreeMap<EntryKey, Option<ProviderSource>>,
    pub default_prefer: Option<ProviderSource>,
    /// Action IDs (e.g., `del_chrome:example.com:alice`) unchecked / skipped by the user in the UI.
    pub skipped_action_ids: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergePlan {
    pub actions: Vec<MergeAction>,
    pub summary: MergeSummary,
    pub duplicates: Vec<DuplicateWarning>,
    /// Safety lock: populated if `baseline_count > 0` and either Apple or Chrome loaded 0 entries,
    /// preventing accidental mass deletion of the vault.
    pub empty_side_blocked: Option<String>,
}

impl MergePlan {
    /// Legacy convenience wrapper when no rows are skipped.
    pub fn resolve_targets(
        &self,
        conflict_resolutions: &BTreeMap<EntryKey, Option<ProviderSource>>,
        default_prefer: Option<ProviderSource>,
    ) -> ResolvedSyncTargets {
        self.resolve_targets_with_options(&ResolveOptions {
            conflict_resolutions: conflict_resolutions.clone(),
            default_prefer,
            skipped_action_ids: BTreeSet::new(),
        })
    }

    /// Computes the final target credential lists for Apple Passwords, Chrome, deletions,
    /// and the next Zero-Knowledge baseline snapshot, respecting per-row `skipped_action_ids`
    /// and conflict resolutions.
    pub fn resolve_targets_with_options(&self, opts: &ResolveOptions) -> ResolvedSyncTargets {
        let mut apple_target = Vec::new();
        let mut chrome_target = Vec::new();
        let mut apple_additions_or_updates = Vec::new();
        let mut chrome_additions_or_updates = Vec::new();
        let mut apple_deletions = Vec::new();
        let mut chrome_deletions = Vec::new();
        let mut baseline_entries = Vec::new();
        let mut skipped_count = 0usize;

        for action in &self.actions {
            let is_skipped = action
                .action_id()
                .map(|id| opts.skipped_action_ids.contains(&id))
                .unwrap_or(false);

            match action {
                MergeAction::InSync { entry, .. } => {
                    apple_target.push(entry.clone());
                    chrome_target.push(entry.clone());
                    baseline_entries.push(entry.clone());
                }
                MergeAction::AddToChrome { apple_entry, .. } => {
                    if is_skipped {
                        skipped_count += 1;
                        // Keep on Apple only; do NOT add to baseline so it reappears next sync
                        apple_target.push(apple_entry.clone());
                    } else {
                        apple_target.push(apple_entry.clone());
                        chrome_target.push(apple_entry.clone());
                        chrome_additions_or_updates.push(apple_entry.clone());
                        baseline_entries.push(apple_entry.clone());
                    }
                }
                MergeAction::AddToApple { chrome_entry, .. } => {
                    if is_skipped {
                        skipped_count += 1;
                        chrome_target.push(chrome_entry.clone());
                    } else {
                        apple_target.push(chrome_entry.clone());
                        chrome_target.push(chrome_entry.clone());
                        apple_additions_or_updates.push(chrome_entry.clone());
                        baseline_entries.push(chrome_entry.clone());
                    }
                }
                MergeAction::UpdateChrome {
                    old_chrome,
                    new_apple,
                    ..
                } => {
                    if is_skipped {
                        skipped_count += 1;
                        // Preserve old baseline (`old_chrome`) so UpdateChrome is detected again next sync
                        apple_target.push(new_apple.clone());
                        chrome_target.push(old_chrome.clone());
                        baseline_entries.push(old_chrome.clone());
                    } else {
                        apple_target.push(new_apple.clone());
                        chrome_target.push(new_apple.clone());
                        chrome_additions_or_updates.push(new_apple.clone());
                        baseline_entries.push(new_apple.clone());
                    }
                }
                MergeAction::UpdateApple {
                    old_apple,
                    new_chrome,
                    ..
                } => {
                    if is_skipped {
                        skipped_count += 1;
                        apple_target.push(old_apple.clone());
                        chrome_target.push(new_chrome.clone());
                        baseline_entries.push(old_apple.clone());
                    } else {
                        let merged = new_chrome.clone();
                        apple_target.push(merged.clone());
                        chrome_target.push(merged.clone());
                        apple_additions_or_updates.push(merged.clone());
                        baseline_entries.push(merged);
                    }
                }
                MergeAction::DeleteFromApple { apple_entry, .. } => {
                    if is_skipped {
                        skipped_count += 1;
                        // User skipped deleting from Apple -> preserve Apple entry in baseline
                        apple_target.push(apple_entry.clone());
                        baseline_entries.push(apple_entry.clone());
                    } else {
                        apple_deletions.push(apple_entry.clone());
                    }
                }
                MergeAction::DeleteFromChrome { chrome_entry, .. } => {
                    if is_skipped {
                        skipped_count += 1;
                        // User skipped deleting from Chrome -> preserve Chrome entry in baseline
                        chrome_target.push(chrome_entry.clone());
                        baseline_entries.push(chrome_entry.clone());
                    } else {
                        chrome_deletions.push(chrome_entry.clone());
                    }
                }
                MergeAction::RemoveFromBaseline { .. } => {}
                MergeAction::Conflict {
                    key,
                    apple_entry,
                    chrome_entry,
                    ..
                } => {
                    if is_skipped {
                        skipped_count += 1;
                        if let Some(a) = apple_entry {
                            apple_target.push(a.clone());
                        }
                        if let Some(c) = chrome_entry {
                            chrome_target.push(c.clone());
                        }
                        continue;
                    }

                    let chosen = opts
                        .conflict_resolutions
                        .get(key)
                        .copied()
                        .flatten()
                        .or(opts.default_prefer);

                    match chosen {
                        Some(ProviderSource::Apple) => {
                            if let Some(a) = apple_entry {
                                let merged = match chrome_entry {
                                    Some(c) => a.merge_metadata_from(c),
                                    None => a.clone(),
                                };
                                apple_target.push(merged.clone());
                                chrome_target.push(merged.clone());
                                chrome_additions_or_updates.push(merged.clone());
                                baseline_entries.push(merged);
                            } else if let Some(c) = chrome_entry {
                                chrome_deletions.push(c.clone());
                            }
                        }
                        Some(ProviderSource::Chrome) => {
                            if let Some(c) = chrome_entry {
                                let merged = match apple_entry {
                                    Some(a) => c.merge_metadata_from(a),
                                    None => c.clone(),
                                };
                                apple_target.push(merged.clone());
                                chrome_target.push(merged.clone());
                                apple_additions_or_updates.push(merged.clone());
                                baseline_entries.push(merged);
                            } else if let Some(a) = apple_entry {
                                apple_deletions.push(a.clone());
                            }
                        }
                        None => {
                            if let Some(a) = apple_entry {
                                apple_target.push(a.clone());
                            }
                            if let Some(c) = chrome_entry {
                                chrome_target.push(c.clone());
                            }
                        }
                    }
                }
            }
        }

        ResolvedSyncTargets {
            apple_full_target: apple_target,
            chrome_full_target: chrome_target,
            apple_delta_imports: apple_additions_or_updates,
            chrome_delta_imports: chrome_additions_or_updates,
            apple_deletions,
            chrome_deletions,
            new_baseline_entries: baseline_entries,
            skipped_count,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedSyncTargets {
    pub apple_full_target: Vec<CredentialEntry>,
    pub chrome_full_target: Vec<CredentialEntry>,
    pub apple_delta_imports: Vec<CredentialEntry>,
    pub chrome_delta_imports: Vec<CredentialEntry>,
    pub apple_deletions: Vec<CredentialEntry>,
    pub chrome_deletions: Vec<CredentialEntry>,
    pub new_baseline_entries: Vec<CredentialEntry>,
    pub skipped_count: usize,
}

pub struct ThreeWayMerger;

impl ThreeWayMerger {
    /// Deduplicates entries within a single source while recording `DuplicateWarning`s
    /// and preferring entries with non-empty passwords and richer metadata (TOTP/notes).
    fn deduplicate_source(
        entries: &[CredentialEntry],
        source: ProviderSource,
        warnings: &mut Vec<DuplicateWarning>,
    ) -> BTreeMap<EntryKey, CredentialEntry> {
        let mut grouped: BTreeMap<EntryKey, Vec<&CredentialEntry>> = BTreeMap::new();
        for e in entries {
            grouped.entry(e.key.clone()).or_default().push(e);
        }

        let mut map = BTreeMap::new();
        for (key, group) in grouped {
            if group.len() > 1 {
                let first_pw = group[0].password();
                let passwords_differ = group.iter().any(|e| e.password() != first_pw);
                warnings.push(DuplicateWarning {
                    source,
                    key: key.clone(),
                    occurrences: group.len(),
                    passwords_differ,
                });
            }

            // Pick the richest entry (prefer non-empty password, then TOTP, then notes)
            let mut best = group[0].clone();
            for candidate in &group[1..] {
                let best_score = (!best.password().is_empty() as u8) * 4
                    + (best.otp_auth().is_some() as u8) * 2
                    + (!best.notes().trim().is_empty() as u8);
                let cand_score = (!candidate.password().is_empty() as u8) * 4
                    + (candidate.otp_auth().is_some() as u8) * 2
                    + (!candidate.notes().trim().is_empty() as u8);
                if cand_score >= best_score {
                    best = (*candidate).merge_metadata_from(&best);
                } else {
                    best = best.merge_metadata_from(candidate);
                }
            }
            map.insert(key, best);
        }
        map
    }

    /// Computes the full 12-case 3-way merge plan between Apple Passwords, Chrome, and the
    /// Zero-Knowledge Baseline State Store, including duplicate warnings and Empty-Side Safeguard.
    pub fn compute_plan(
        apple_entries: &[CredentialEntry],
        chrome_entries: &[CredentialEntry],
        state_store: &ZeroKnowledgeStateStore,
    ) -> anyhow::Result<MergePlan> {
        let baseline_records = state_store.load_all_records()?;

        let mut duplicates = Vec::new();
        let apple_map =
            Self::deduplicate_source(apple_entries, ProviderSource::Apple, &mut duplicates);
        let chrome_map =
            Self::deduplicate_source(chrome_entries, ProviderSource::Chrome, &mut duplicates);

        // P0 Empty-Side Safeguard: prevent accidental mass deletion if baseline exists
        // but one of the two password managers wasn't exported/loaded yet.
        let empty_side_blocked = if !baseline_records.is_empty() && apple_map.is_empty() {
            Some(format!(
                "Safety Lock: Apple Passwords loaded 0 entries while your Zero-Knowledge Baseline tracks {} accounts. Export Apple Passwords CSV to /Volumes/PassyncRAM before staging sync to prevent accidental mass deletion in Chrome.",
                baseline_records.len()
            ))
        } else if !baseline_records.is_empty() && chrome_map.is_empty() {
            Some(format!(
                "Safety Lock: Google Chrome loaded 0 entries while your Zero-Knowledge Baseline tracks {} accounts. Verify Chrome SQLite access or export Chrome CSV to /Volumes/PassyncRAM before staging sync to prevent accidental mass deletion in Apple Passwords.",
                baseline_records.len()
            ))
        } else {
            None
        };

        let mut all_keys: BTreeSet<EntryKey> = BTreeSet::new();
        all_keys.extend(apple_map.keys().cloned());
        all_keys.extend(chrome_map.keys().cloned());

        let mut seen_key_hashes = BTreeSet::new();
        let mut actions = Vec::new();
        let mut summary = MergeSummary {
            duplicate_warning_count: duplicates.len(),
            ..Default::default()
        };

        for key in all_keys {
            let key_hash = state_store.hash_entry_key(&key);
            seen_key_hashes.insert(key_hash.clone());

            let base_opt = baseline_records.get(&key_hash);
            let apple_opt = apple_map.get(&key);
            let chrome_opt = chrome_map.get(&key);

            match (base_opt, apple_opt, chrome_opt) {
                (None, Some(a), None) => {
                    summary.add_to_chrome_count += 1;
                    actions.push(MergeAction::AddToChrome {
                        key,
                        apple_entry: a.clone(),
                    });
                }
                (None, None, Some(c)) => {
                    summary.add_to_apple_count += 1;
                    actions.push(MergeAction::AddToApple {
                        key,
                        chrome_entry: c.clone(),
                    });
                }
                (None, Some(a), Some(c)) => {
                    if a.content_equals(c) {
                        summary.in_sync_count += 1;
                        let merged = a.merge_metadata_from(c);
                        actions.push(MergeAction::InSync {
                            key,
                            entry: merged,
                            needs_baseline_update: true,
                        });
                    } else if a.password() == c.password()
                        && a.notes().trim() == c.notes().trim()
                        && a.otp_auth().is_some()
                        && c.otp_auth().is_none()
                    {
                        summary.update_chrome_count += 1;
                        actions.push(MergeAction::UpdateChrome {
                            key,
                            old_chrome: c.clone(),
                            new_apple: a.clone(),
                        });
                    } else {
                        summary.conflict_count += 1;
                        actions.push(MergeAction::Conflict {
                            key,
                            apple_entry: Some(a.clone()),
                            chrome_entry: Some(c.clone()),
                            reason: ConflictReason::BothAddedDifferently,
                        });
                    }
                }
                (Some(base), Some(a), None) => {
                    if state_store.matches_baseline(a, base)
                        || state_store.password_matches_baseline(a, base)
                    {
                        summary.delete_from_apple_count += 1;
                        actions.push(MergeAction::DeleteFromApple {
                            key,
                            apple_entry: a.clone(),
                        });
                    } else {
                        summary.conflict_count += 1;
                        actions.push(MergeAction::Conflict {
                            key,
                            apple_entry: Some(a.clone()),
                            chrome_entry: None,
                            reason: ConflictReason::ModifiedInAppleDeletedInChrome,
                        });
                    }
                }
                (Some(base), None, Some(c)) => {
                    if state_store.matches_baseline(c, base)
                        || state_store.password_matches_baseline(c, base)
                    {
                        summary.delete_from_chrome_count += 1;
                        actions.push(MergeAction::DeleteFromChrome {
                            key,
                            chrome_entry: c.clone(),
                        });
                    } else {
                        summary.conflict_count += 1;
                        actions.push(MergeAction::Conflict {
                            key,
                            apple_entry: None,
                            chrome_entry: Some(c.clone()),
                            reason: ConflictReason::DeletedInAppleModifiedInChrome,
                        });
                    }
                }
                (Some(base), Some(a), Some(c)) => {
                    let a_matches_base = state_store.matches_baseline(a, base);
                    let c_matches_base = state_store.matches_baseline(c, base);

                    if a.content_equals(c) {
                        summary.in_sync_count += 1;
                        let merged = a.merge_metadata_from(c);
                        actions.push(MergeAction::InSync {
                            key,
                            entry: merged,
                            needs_baseline_update: !a_matches_base,
                        });
                    } else if !a_matches_base && c_matches_base {
                        summary.update_chrome_count += 1;
                        let enriched = a.merge_metadata_from(c);
                        actions.push(MergeAction::UpdateChrome {
                            key,
                            old_chrome: c.clone(),
                            new_apple: enriched,
                        });
                    } else if a_matches_base && !c_matches_base {
                        summary.update_apple_count += 1;
                        let enriched = c.merge_metadata_from(a);
                        actions.push(MergeAction::UpdateApple {
                            key,
                            old_apple: a.clone(),
                            new_chrome: enriched,
                        });
                    } else if !state_store.password_matches_baseline(c, base)
                        && state_store.password_matches_baseline(a, base)
                    {
                        summary.update_apple_count += 1;
                        let enriched = c.merge_metadata_from(a);
                        actions.push(MergeAction::UpdateApple {
                            key,
                            old_apple: a.clone(),
                            new_chrome: enriched,
                        });
                    } else if !state_store.password_matches_baseline(a, base)
                        && state_store.password_matches_baseline(c, base)
                    {
                        summary.update_chrome_count += 1;
                        let enriched = a.merge_metadata_from(c);
                        actions.push(MergeAction::UpdateChrome {
                            key,
                            old_chrome: c.clone(),
                            new_apple: enriched,
                        });
                    } else {
                        summary.conflict_count += 1;
                        actions.push(MergeAction::Conflict {
                            key,
                            apple_entry: Some(a.clone()),
                            chrome_entry: Some(c.clone()),
                            reason: ConflictReason::BothModifiedDifferently,
                        });
                    }
                }
                (_, None, None) => unreachable!("Key came from union of apple_map and chrome_map"),
            }
        }

        for base_key_hash in baseline_records.keys() {
            if !seen_key_hashes.contains(base_key_hash) {
                actions.push(MergeAction::RemoveFromBaseline {
                    key_hash: base_key_hash.clone(),
                });
            }
        }

        Ok(MergePlan {
            actions,
            summary,
            duplicates,
            empty_side_blocked,
        })
    }
}
