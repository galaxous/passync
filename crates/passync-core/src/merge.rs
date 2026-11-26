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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergePlan {
    pub actions: Vec<MergeAction>,
    pub summary: MergeSummary,
}

impl MergePlan {
    /// Given an optional conflict preference (or user resolution map), computes the final
    /// target credential lists for Apple Passwords, Chrome, and the list of Chrome deletions.
    pub fn resolve_targets(
        &self,
        conflict_resolutions: &BTreeMap<EntryKey, Option<ProviderSource>>,
        default_prefer: Option<ProviderSource>,
    ) -> ResolvedSyncTargets {
        let mut apple_target = Vec::new();
        let mut chrome_target = Vec::new();
        let mut apple_additions_or_updates = Vec::new();
        let mut chrome_additions_or_updates = Vec::new();
        let mut apple_deletions = Vec::new();
        let mut chrome_deletions = Vec::new();
        let mut baseline_entries = Vec::new();

        for action in &self.actions {
            match action {
                MergeAction::InSync { entry, .. } => {
                    apple_target.push(entry.clone());
                    chrome_target.push(entry.clone());
                    baseline_entries.push(entry.clone());
                }
                MergeAction::AddToChrome { apple_entry, .. } => {
                    apple_target.push(apple_entry.clone());
                    chrome_target.push(apple_entry.clone());
                    chrome_additions_or_updates.push(apple_entry.clone());
                    baseline_entries.push(apple_entry.clone());
                }
                MergeAction::AddToApple { chrome_entry, .. } => {
                    apple_target.push(chrome_entry.clone());
                    chrome_target.push(chrome_entry.clone());
                    apple_additions_or_updates.push(chrome_entry.clone());
                    baseline_entries.push(chrome_entry.clone());
                }
                MergeAction::UpdateChrome { new_apple, .. } => {
                    apple_target.push(new_apple.clone());
                    chrome_target.push(new_apple.clone());
                    chrome_additions_or_updates.push(new_apple.clone());
                    baseline_entries.push(new_apple.clone());
                }
                MergeAction::UpdateApple { new_chrome, .. } => {
                    let merged = new_chrome.clone();
                    apple_target.push(merged.clone());
                    chrome_target.push(merged.clone());
                    apple_additions_or_updates.push(merged.clone());
                    baseline_entries.push(merged);
                }
                MergeAction::DeleteFromApple { apple_entry, .. } => {
                    apple_deletions.push(apple_entry.clone());
                }
                MergeAction::DeleteFromChrome { chrome_entry, .. } => {
                    chrome_deletions.push(chrome_entry.clone());
                }
                MergeAction::RemoveFromBaseline { .. } => {}
                MergeAction::Conflict {
                    key,
                    apple_entry,
                    chrome_entry,
                    ..
                } => {
                    let chosen = conflict_resolutions
                        .get(key)
                        .copied()
                        .flatten()
                        .or(default_prefer);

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
                                // Apple deleted it and user chose Apple -> delete from Chrome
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
                                // Chrome deleted it and user chose Chrome -> delete from Apple
                                apple_deletions.push(a.clone());
                            }
                        }
                        None => {
                            // Unresolved conflict: preserve each side as-is without overwriting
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
}

pub struct ThreeWayMerger;

impl ThreeWayMerger {
    /// Computes the full 12-case 3-way merge plan between Apple Passwords, Chrome, and the
    /// Zero-Knowledge Baseline State Store.
    pub fn compute_plan(
        apple_entries: &[CredentialEntry],
        chrome_entries: &[CredentialEntry],
        state_store: &ZeroKnowledgeStateStore,
    ) -> anyhow::Result<MergePlan> {
        let baseline_records = state_store.load_all_records()?;

        let mut apple_map: BTreeMap<EntryKey, CredentialEntry> = BTreeMap::new();
        for entry in apple_entries {
            apple_map.insert(entry.key.clone(), entry.clone());
        }

        let mut chrome_map: BTreeMap<EntryKey, CredentialEntry> = BTreeMap::new();
        for entry in chrome_entries {
            chrome_map.insert(entry.key.clone(), entry.clone());
        }

        let mut all_keys: BTreeSet<EntryKey> = BTreeSet::new();
        all_keys.extend(apple_map.keys().cloned());
        all_keys.extend(chrome_map.keys().cloned());

        let mut seen_key_hashes = BTreeSet::new();
        let mut actions = Vec::new();
        let mut summary = MergeSummary::default();

        for key in all_keys {
            let key_hash = state_store.hash_entry_key(&key);
            seen_key_hashes.insert(key_hash.clone());

            let base_opt = baseline_records.get(&key_hash);
            let apple_opt = apple_map.get(&key);
            let chrome_opt = chrome_map.get(&key);

            match (base_opt, apple_opt, chrome_opt) {
                // Case 1: Not in baseline, Present in Apple, Absent in Chrome -> Add to Chrome
                (None, Some(a), None) => {
                    summary.add_to_chrome_count += 1;
                    actions.push(MergeAction::AddToChrome {
                        key,
                        apple_entry: a.clone(),
                    });
                }
                // Case 2: Not in baseline, Absent in Apple, Present in Chrome -> Add to Apple
                (None, None, Some(c)) => {
                    summary.add_to_apple_count += 1;
                    actions.push(MergeAction::AddToApple {
                        key,
                        chrome_entry: c.clone(),
                    });
                }
                // Case 3 & 4: Not in baseline, Present in BOTH Apple and Chrome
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
                        // Same password and notes, Apple also has TOTP -> enrich Chrome with TOTP tag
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
                // Case 5 & 11: Present in Baseline, Present in Apple, Absent in Chrome (Deleted in Chrome!)
                (Some(base), Some(a), None) => {
                    if state_store.matches_baseline(a, base)
                        || state_store.password_matches_baseline(a, base)
                    {
                        // Apple wasn't modified since baseline, so Chrome intentionally deleted it
                        summary.delete_from_apple_count += 1;
                        actions.push(MergeAction::DeleteFromApple {
                            key,
                            apple_entry: a.clone(),
                        });
                    } else {
                        // Apple modified the password while Chrome deleted the entry -> Conflict!
                        summary.conflict_count += 1;
                        actions.push(MergeAction::Conflict {
                            key,
                            apple_entry: Some(a.clone()),
                            chrome_entry: None,
                            reason: ConflictReason::ModifiedInAppleDeletedInChrome,
                        });
                    }
                }
                // Case 6 & 12: Present in Baseline, Absent in Apple (Deleted in Apple!), Present in Chrome
                (Some(base), None, Some(c)) => {
                    if state_store.matches_baseline(c, base)
                        || state_store.password_matches_baseline(c, base)
                    {
                        // Chrome wasn't modified since baseline, so Apple intentionally deleted it
                        summary.delete_from_chrome_count += 1;
                        actions.push(MergeAction::DeleteFromChrome {
                            key,
                            chrome_entry: c.clone(),
                        });
                    } else {
                        // Chrome modified the password while Apple deleted the entry -> Conflict!
                        summary.conflict_count += 1;
                        actions.push(MergeAction::Conflict {
                            key,
                            apple_entry: None,
                            chrome_entry: Some(c.clone()),
                            reason: ConflictReason::DeletedInAppleModifiedInChrome,
                        });
                    }
                }
                // Case 8, 9, 10: Present in Baseline, Present in Apple, Present in Chrome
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
                        // Apple was updated, Chrome is still at baseline -> Update Chrome
                        summary.update_chrome_count += 1;
                        let enriched = a.merge_metadata_from(c);
                        actions.push(MergeAction::UpdateChrome {
                            key,
                            old_chrome: c.clone(),
                            new_apple: enriched,
                        });
                    } else if a_matches_base && !c_matches_base {
                        // Chrome was updated, Apple is still at baseline -> Update Apple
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
                        // Chrome updated password (even if TOTP metadata differed before), Apple password unchanged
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
                        // Apple updated password, Chrome password unchanged
                        summary.update_chrome_count += 1;
                        let enriched = a.merge_metadata_from(c);
                        actions.push(MergeAction::UpdateChrome {
                            key,
                            old_chrome: c.clone(),
                            new_apple: enriched,
                        });
                    } else {
                        // Both modified differently since baseline -> Conflict!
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

        // Case 7: Entries present in baseline that are now absent from BOTH Apple and Chrome
        for base_key_hash in baseline_records.keys() {
            if !seen_key_hashes.contains(base_key_hash) {
                actions.push(MergeAction::RemoveFromBaseline {
                    key_hash: base_key_hash.clone(),
                });
            }
        }

        Ok(MergePlan { actions, summary })
    }
}
