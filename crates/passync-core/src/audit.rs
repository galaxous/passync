use crate::model::CredentialEntry;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditAccountRef {
    pub domain: String,
    pub username: String,
    pub title: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReusedPasswordGroup {
    pub count: usize,
    pub accounts: Vec<AuditAccountRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeakPasswordFinding {
    pub domain: String,
    pub username: String,
    pub title: String,
    pub length: usize,
    pub score: u8, // 0..=100
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HygieneAuditReport {
    pub total_entries: usize,
    pub overall_score: u8, // 0..=100
    pub reused_group_count: usize,
    pub reused_account_count: usize,
    pub weak_password_count: usize,
    pub strong_password_count: usize,
    pub totp_enabled_count: usize,
    pub reused_groups: Vec<ReusedPasswordGroup>,
    pub weak_findings: Vec<WeakPasswordFinding>,
}

/// Strictly in-memory Password Hygiene Auditor.
/// Uses an ephemeral per-run random 256-bit BLAKE3 key to detect reused passwords
/// without ever storing or logging plaintext credentials.
pub struct PasswordHygieneAuditor;

impl PasswordHygieneAuditor {
    pub fn audit(entries: &[CredentialEntry]) -> HygieneAuditReport {
        let mut ephemeral_key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut ephemeral_key);

        let mut pw_groups: BTreeMap<[u8; 32], Vec<AuditAccountRef>> = BTreeMap::new();
        let mut weak_findings = Vec::new();
        let mut strong_count = 0usize;
        let mut totp_count = 0usize;

        for entry in entries {
            if entry.otp_auth().is_some() {
                totp_count += 1;
            }
            let pw = entry.password();

            if !pw.is_empty() {
                let hash = *blake3::keyed_hash(&ephemeral_key, pw.as_bytes()).as_bytes();
                pw_groups.entry(hash).or_default().push(AuditAccountRef {
                    domain: entry.key.display_domain(),
                    username: entry.username.clone(),
                    title: entry.title.clone(),
                    url: entry.url.clone(),
                });
            }

            let (score, weak_reason) = Self::evaluate_strength(pw);
            if let Some(reason) = weak_reason {
                weak_findings.push(WeakPasswordFinding {
                    domain: entry.key.display_domain(),
                    username: entry.username.clone(),
                    title: entry.title.clone(),
                    length: pw.chars().count(),
                    score,
                    reason,
                });
            } else {
                strong_count += 1;
            }
        }

        let mut reused_groups: Vec<ReusedPasswordGroup> = pw_groups
            .into_values()
            .filter(|accounts| accounts.len() > 1)
            .map(|mut accounts| {
                accounts.sort_by(|a, b| a.domain.cmp(&b.domain).then(a.username.cmp(&b.username)));
                let count = accounts.len();
                ReusedPasswordGroup { count, accounts }
            })
            .collect();

        reused_groups.sort_by(|a, b| b.count.cmp(&a.count));
        weak_findings.sort_by(|a, b| a.score.cmp(&b.score).then(a.domain.cmp(&b.domain)));

        let reused_account_count: usize = reused_groups.iter().map(|g| g.count).sum();
        let total = entries.len();

        let overall_score = if total == 0 {
            100
        } else {
            let weak_penalty = ((weak_findings.len() as f64 / total as f64) * 55.0).round() as i32;
            let reuse_penalty = ((reused_account_count as f64 / total as f64) * 45.0).round() as i32;
            (100 - weak_penalty - reuse_penalty).clamp(0, 100) as u8
        };

        HygieneAuditReport {
            total_entries: total,
            overall_score,
            reused_group_count: reused_groups.len(),
            reused_account_count,
            weak_password_count: weak_findings.len(),
            strong_password_count: strong_count,
            totp_enabled_count: totp_count,
            reused_groups,
            weak_findings,
        }
    }

    fn evaluate_strength(pw: &str) -> (u8, Option<String>) {
        let len = pw.chars().count();
        if len == 0 {
            return (0, Some("Empty password".to_string()));
        }

        let lower = pw.to_ascii_lowercase();
        const COMMON_WEAK: &[&str] = &[
            "password", "123456", "12345678", "123456789", "qwerty", "abc123",
            "letmein", "admin", "welcome", "iloveyou", "passw0rd", "000000", "111111",
        ];
        if COMMON_WEAK.iter().any(|c| lower == *c) {
            return (10, Some("Common breached password pattern".to_string()));
        }

        let has_lower = pw.chars().any(|c| c.is_ascii_lowercase());
        let has_upper = pw.chars().any(|c| c.is_ascii_uppercase());
        let has_digit = pw.chars().any(|c| c.is_ascii_digit());
        let has_symbol = pw.chars().any(|c| !c.is_ascii_alphanumeric());
        let classes = [has_lower, has_upper, has_digit, has_symbol]
            .into_iter()
            .filter(|&b| b)
            .count();

        if len < 8 {
            return (20, Some(format!("Too short ({} chars; use at least 12)", len)));
        }
        if classes == 1 && len < 14 {
            return (
                35,
                Some("Single character class (mix letters, numbers & symbols)".to_string()),
            );
        }
        if len < 10 && classes < 3 {
            return (
                45,
                Some(format!("Short & low complexity ({} chars)", len)),
            );
        }

        let score = (40 + (len.min(20) * 2) + (classes * 5)).min(100) as u8;
        (score, None)
    }
}
