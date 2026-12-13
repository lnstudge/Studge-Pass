//! Health scoring (SPEC §8, Phase 10).
//!
//! Turns a materialised vault into one number plus per-item findings, an
//! action queue and a blast-radius grouping. Everything is computed on the
//! device: the score never leaves it and is never logged. Passwords are only
//! touched through [`breach`] helpers and the keyed reuse hashes below — never
//! stored, logged or serialised; anything holding a password keeps a redacted
//! `Debug`.
//!
//! Rules:
//! - the score formula is fixed by SPEC §8 (`round(100 × Σ(w·p) / Σw)`,
//!   half-up), protection values §8.1, weights §8.2, empty-vault state and
//!   rounding per §8.3 / D-0116;
//! - classification comes from the item template and user tags only, never
//!   from a URL lookup;
//! - no `unwrap`/`expect`/`panic` on input; `#![forbid(unsafe_code)]` holds.

pub mod breach;
pub mod cache;
pub mod sites;

use crate::crypto::random;
use crate::crypto::signing::Timestamp;
use crate::error::CoreResult;
use crate::vault::items::{Item, ItemKind};
use serde::Serialize;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Password unchanged for longer than this is "old" (SPEC §8 findings).
pub const OLD_AFTER_SECONDS: i64 = 2 * 365 * 24 * 60 * 60;

/// One finding on one item. Order is the severity order used for tie-breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Finding {
    /// Breached / common password (offline dictionary or opt-in HIBP).
    Breached,
    /// Weak password (zxcvbn score <= 2).
    Weak,
    /// Same password as another item (keyed in-memory hash).
    Reused,
    /// Password unchanged for more than two years.
    Old,
    /// Site offers 2FA (verified dataset) but the item has none.
    NoSecondFactor,
    /// Site is passkey-capable (verified dataset) but the item is password-only.
    PasskeyCapablePasswordOnly,
    /// Item has a passkey AND a password that still works (fallback).
    FallbackPassword,
    /// Passkey exists only in another manager (import metadata tag).
    PasskeyElsewhere,
}

impl Finding {
    /// Stable machine name for IPC/UI.
    pub fn as_str(self) -> &'static str {
        match self {
            Finding::Breached => "breached",
            Finding::Weak => "weak",
            Finding::Reused => "reused",
            Finding::Old => "old",
            Finding::NoSecondFactor => "no-2fa",
            Finding::PasskeyCapablePasswordOnly => "passkey-capable-password-only",
            Finding::FallbackPassword => "fallback-password",
            Finding::PasskeyElsewhere => "passkey-elsewhere",
        }
    }
}

/// Per-item health result. Never contains a password or a password hash.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ItemHealth {
    /// Item id, hex.
    pub item_id: String,
    /// Kind, e.g. "login".
    pub kind: String,
    /// Title (rendered as text only by clients).
    pub title: String,
    /// Weight w (SPEC §8.2).
    pub weight: u32,
    /// Protection value p (SPEC §8.1).
    pub protection: f64,
    /// Why this p (machine-readable reason).
    pub protection_reason: &'static str,
    /// Findings on this item, severity order.
    pub findings: Vec<Finding>,
    /// Item URLs (for the UI; never sent anywhere).
    pub urls: Vec<String>,
}

/// One ranked next-best action.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Action {
    /// Item id, hex.
    pub item_id: String,
    /// Title.
    pub title: String,
    /// The finding this action addresses (highest severity on the item).
    pub finding: Finding,
    /// Rank key w × (1 − p), descending.
    pub rank: f64,
    /// Kind of action: fix the password, add 2FA, upgrade to passkey, retire.
    pub action: ActionKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ActionKind {
    FixPassword,
    AddSecondFactor,
    UpgradeToPasskey,
    Retire,
    ImportPasskey,
}

impl ActionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ActionKind::FixPassword => "fix-password",
            ActionKind::AddSecondFactor => "add-2fa",
            ActionKind::UpgradeToPasskey => "upgrade-passkey",
            ActionKind::Retire => "retire",
            ActionKind::ImportPasskey => "import-passkey",
        }
    }
}

/// A recovery root: items sharing one email/phone in their username field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecoveryRoot {
    /// Normalised root identifier (email or E.164-ish phone).
    pub root: String,
    /// Provider/carrier class, if recognised from the bundled list.
    pub provider: Option<String>,
    /// Item ids in this root.
    pub item_ids: Vec<String>,
}

/// The whole health report. Scores, counts, findings, ids/titles/URLs only.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HealthReport {
    /// SPEC §8 score, 0..=100, half-up rounded.
    pub score: u32,
    /// True when the vault is empty (D-0116: display "nothing to score yet").
    pub empty: bool,
    /// Per-item results.
    pub items: Vec<ItemHealth>,
    /// Ranked action queue.
    pub actions: Vec<Action>,
    /// Blast-radius groups.
    pub roots: Vec<RecoveryRoot>,
    /// Counts per finding kind.
    pub counts: BTreeMap<&'static str, usize>,
}

/// Per-unlock context: the random key for the in-memory reuse hashes.
/// Never stored; dropped on lock.
pub struct HealthContext {
    reuse_key: Zeroizing<[u8; 32]>,
}

impl HealthContext {
    /// A fresh context with a fresh random key.
    pub fn new() -> CoreResult<Self> {
        Ok(Self {
            reuse_key: Zeroizing::new(random::array()?),
        })
    }
}

impl std::fmt::Debug for HealthContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HealthContext(<redacted>)")
    }
}

/// Weight w from the item's class (SPEC §8.2): tags and kind only.
pub fn weight_of(item: &Item) -> u32 {
    let tags = item.tags();
    if tags.iter().any(|t| t.eq_ignore_ascii_case("root")) {
        return 5;
    }
    if item.kind() == ItemKind::Card || tags.iter().any(|t| t.eq_ignore_ascii_case("money")) {
        return 3;
    }
    1
}

/// Keyed BLAKE3 hash of the normalised password, for reuse comparison.
/// The key never leaves the context; the hash is memory-only.
pub fn reuse_hash(ctx: &HealthContext, password: &str) -> [u8; 32] {
    let normalized: String = unicode_normalization::UnicodeNormalization::nfc(password).collect();
    let mut hasher = blake3::Hasher::new_keyed(&ctx.reuse_key);
    hasher.update(normalized.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Protection value p (SPEC §8.1) and the reason, from what the item carries.
/// `breached` is supplied by the caller (offline dictionary or opt-in HIBP).
pub fn protection_of(item: &Item, breached: bool, zxcvbn_score: Option<u8>) -> (f64, &'static str) {
    let has_passkey_link = !item.passkeys().is_empty();
    let has_passkey_item = item.kind() == ItemKind::Passkey;
    let password = item.field(crate::vault::items::field_cred()).unwrap_or("");
    let has_password = !password.is_empty();
    let has_totp = item.field("totp").is_some();
    if breached || zxcvbn_score.is_some_and(|s| s == 0) {
        return (0.0, "breached-or-trivially-weak");
    }
    if has_passkey_item || (has_passkey_link && !has_password) {
        return (1.0, "passkey-no-password");
    }
    if has_passkey_link && has_password {
        // Passkey plus fallback password: strong fallback -> 0.8, weak -> lower.
        let strong = zxcvbn_score.is_some_and(|s| s >= 3);
        return if strong {
            (0.8, "passkey-plus-strong-fallback")
        } else {
            (0.1, "passkey-plus-weak-fallback")
        };
    }
    if has_password && has_totp {
        return (0.6, "password-plus-totp");
    }
    if has_password {
        if zxcvbn_score.is_some_and(|s| s >= 3) {
            return (0.1, "strong-unique-password");
        }
        return (0.0, "weak-reused-or-breached-password");
    }
    (0.0, "nothing")
}

/// zxcvbn score of a password (0..=4) with the item's own fields as user inputs.
pub fn password_strength(item: &Item, password: &str) -> u8 {
    let inputs: Vec<&str> = vec![
        item.field("username").unwrap_or(""),
        item.field("title").unwrap_or(""),
    ];
    let entropy = zxcvbn::zxcvbn(password, &inputs);
    entropy.score() as u8
}

/// Offline "breached/common" check: zxcvbn score <= 1 with a dictionary warning.
pub fn offline_breach_flag(item: &Item, password: &str) -> bool {
    let entropy = zxcvbn::zxcvbn(password, &[item.field("username").unwrap_or("")]);
    if entropy.score() as u8 > 1 {
        return false;
    }
    use zxcvbn::feedback::Warning;
    matches!(
        entropy.feedback().and_then(|f| f.warning()),
        Some(
            Warning::ThisIsATop10Password
                | Warning::ThisIsATop100Password
                | Warning::ThisIsACommonPassword
                | Warning::ThisIsSimilarToACommonlyUsedPassword
        )
    )
}

/// Is the password unchanged for more than two years (history or created_at)?
pub fn is_old(item: &Item, now: &Timestamp) -> bool {
    let last_change = item
        .history("password")
        .last()
        .map(|h| h.at().clone())
        .unwrap_or_else(|| item.created_at().clone());
    now.unix_seconds() - last_change.unix_seconds() > OLD_AFTER_SECONDS
}

/// Compute the report for a set of items. `sites` is the verified capability
/// dataset (None = unavailable; the dataset-dependent findings are skipped
/// and the UI shows "capability data unavailable"). `breached_ids` is the set
/// of item ids flagged breached by the opt-in lookup (empty when off).
pub fn report(
    ctx: &HealthContext,
    items: &[Item],
    now: &Timestamp,
    sites: Option<&sites::SiteDataset>,
    breached_ids: &std::collections::BTreeSet<[u8; 16]>,
) -> CoreResult<HealthReport> {
    // Reuse: keyed hash per password-bearing item; any hash seen twice flags
    // all items carrying it.
    let mut hash_counts: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    let mut item_hash: Vec<Option<[u8; 32]>> = Vec::with_capacity(items.len());
    for item in items {
        let value = item.field(crate::vault::items::field_cred()).unwrap_or("");
        if value.is_empty() {
            item_hash.push(None);
        } else {
            let h = reuse_hash(ctx, value);
            *hash_counts.entry(h).or_insert(0) += 1;
            item_hash.push(Some(h));
        }
    }

    let mut out_items: Vec<ItemHealth> = Vec::with_capacity(items.len());
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for (idx, item) in items.iter().enumerate() {
        let mut findings: Vec<Finding> = Vec::new();
        let value = item.field(crate::vault::items::field_cred()).unwrap_or("");
        let zx = if value.is_empty() {
            None
        } else {
            Some(password_strength(item, value))
        };
        let breached = !value.is_empty()
            && (offline_breach_flag(item, value) || breached_ids.contains(item.id()));
        if breached {
            findings.push(Finding::Breached);
        }
        if let Some(s) = zx {
            if s <= 2 && !breached {
                findings.push(Finding::Weak);
            }
        }
        if let Some(Some(h)) = item_hash.get(idx) {
            if hash_counts[h] > 1 {
                findings.push(Finding::Reused);
            }
        }
        if !value.is_empty() && is_old(item, now) {
            findings.push(Finding::Old);
        }
        let has_totp = item.field("totp").is_some();
        let linked_passkeys = !item.passkeys().is_empty();
        if let Some(ds) = sites {
            if let Some(host) = item
                .urls()
                .first()
                .and_then(|u| crate::vault::matching::host_of(u.url()).ok())
            {
                if let Some(info) = ds.get(&host) {
                    if info.twofa_available() && !has_totp && pw_or_passkey_only(item) {
                        findings.push(Finding::NoSecondFactor);
                    }
                    if info.passkey && item.kind() == ItemKind::Login && !linked_passkeys {
                        findings.push(Finding::PasskeyCapablePasswordOnly);
                    }
                }
            }
        }
        if linked_passkeys && !value.is_empty() {
            findings.push(Finding::FallbackPassword);
        }
        if item.kind() == ItemKind::Passkey && item.tags().contains(&"source:cxf-import") {
            findings.push(Finding::PasskeyElsewhere);
        }
        findings.sort();
        findings.dedup();
        for f in &findings {
            *counts.entry(f.as_str()).or_insert(0) += 1;
        }
        let (p, reason) = protection_of(item, breached, zx);
        out_items.push(ItemHealth {
            item_id: hex(item.id()),
            kind: item.kind().as_str().to_string(),
            title: item.field("title").unwrap_or("").to_string(),
            weight: weight_of(item),
            protection: p,
            protection_reason: reason,
            findings,
            urls: item.urls().iter().map(|u| u.url().to_string()).collect(),
        });
    }

    // SPEC §8 score via the pure helper (fixtures test it directly).
    let wp: Vec<(u32, f64)> = out_items.iter().map(|i| (i.weight, i.protection)).collect();
    let (score, empty) = score_items(&wp);

    // Action queue: rank by w × (1 − p) desc, ties by finding severity then title.
    let mut actions: Vec<Action> = out_items
        .iter()
        .filter(|i| !i.findings.is_empty())
        .map(|i| {
            let finding = i.findings[0];
            let action = match finding {
                Finding::Breached | Finding::Weak | Finding::Reused | Finding::Old => {
                    ActionKind::FixPassword
                }
                Finding::NoSecondFactor => ActionKind::AddSecondFactor,
                Finding::PasskeyCapablePasswordOnly | Finding::FallbackPassword => {
                    ActionKind::UpgradeToPasskey
                }
                Finding::PasskeyElsewhere => ActionKind::ImportPasskey,
            };
            Action {
                item_id: i.item_id.clone(),
                title: i.title.clone(),
                finding,
                rank: i.weight as f64 * (1.0 - i.protection),
                action,
            }
        })
        .collect();
    actions.sort_by(|a, b| {
        b.rank
            .partial_cmp(&a.rank)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.finding.cmp(&b.finding))
            .then_with(|| a.title.cmp(&b.title))
    });

    // Blast radius: group login items by normalised username (email/phone).
    let mut roots_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for item in items {
        if item.kind() != ItemKind::Login {
            continue;
        }
        let Some(u) = item.field("username") else {
            continue;
        };
        let norm = normalize_root(u);
        if norm.is_empty() {
            continue;
        }
        roots_map.entry(norm).or_default().push(hex(item.id()));
    }
    let mut roots: Vec<RecoveryRoot> = roots_map
        .into_iter()
        .map(|(root, item_ids)| RecoveryRoot {
            provider: provider_of(&root),
            root,
            item_ids,
        })
        .collect();
    roots.sort_by(|a, b| {
        b.item_ids
            .len()
            .cmp(&a.item_ids.len())
            .then_with(|| a.root.cmp(&b.root))
    });

    Ok(HealthReport {
        score,
        empty,
        items: out_items,
        actions,
        roots,
        counts,
    })
}

fn pw_or_passkey_only(item: &Item) -> bool {
    item.field(crate::vault::items::field_cred()).is_some() || !item.passkeys().is_empty()
}

/// Half-up rounding to the nearest integer (SPEC §8.3).
pub fn round_half_up(x: f64) -> u32 {
    (x + 0.5).floor() as u32
}

/// The SPEC §8 score for a set of (w, p) pairs: `round_half_up(100·Σ(w·p)/Σw)`.
/// Empty input = (100, empty=true) per D-0116.
pub fn score_items(wp: &[(u32, f64)]) -> (u32, bool) {
    if wp.is_empty() {
        return (100, true);
    }
    let sum_w: f64 = wp.iter().map(|(w, _)| *w as f64).sum();
    let sum_wp: f64 = wp.iter().map(|(w, p)| *w as f64 * p).sum();
    (round_half_up(100.0 * sum_wp / sum_w), false)
}

/// Normalise a username into a recovery-root key: lowercase trimmed email, or
/// phone digits (E.164-ish when unambiguous).
pub fn normalize_root(raw: &str) -> String {
    let t = raw.trim().to_lowercase();
    if t.contains('@') {
        t
    } else {
        let digits: String = t.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() >= 7 {
            format!("+{digits}")
        } else {
            String::new()
        }
    }
}

/// Small bundled provider/carrier list (no lookups). Returns the provider name.
pub fn provider_of(root: &str) -> Option<String> {
    const MAIL: &[&str] = &[
        "gmail.com",
        "outlook.com",
        "hotmail.com",
        "yahoo.com",
        "icloud.com",
        "proton.me",
        "protonmail.com",
    ];
    const CARRIERS: &[&str] = &["+1", "+44", "+91", "+61", "+81"];
    if let Some(domain) = root.split('@').nth(1) {
        if MAIL.contains(&domain) {
            return Some(format!("mail:{domain}"));
        }
        return None;
    }
    for c in CARRIERS {
        if let Some(rest) = root.strip_prefix(c) {
            if rest.len() >= 8 {
                return Some(format!("carrier:{c}"));
            }
        }
    }
    None
}

fn hex(bytes: &[u8; 16]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests;
