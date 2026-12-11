//! Autofill origin matching (SPEC §12.3): which vault items may fill on a
//! given page URL. One implementation in Rust, shared by the desktop app,
//! the CLI and the browser extension (wasm), so every client makes the same
//! decision.
//!
//! The default rule is exact host. `base-domain` uses the public suffix list
//! (embedded statically by the `psl` crate, D-0801), so an entry for
//! `example.com` matches `login.example.com` but never
//! `example.com.evil.io`. Hosts are compared in lowercase ASCII punycode
//! only; a URL whose host is not ASCII (a raw Unicode homograph) is rejected
//! rather than matched, and the UI shows the punycode form.

use super::items::{Item, UrlEntry, UrlMatch};
use crate::error::{CoreError, CoreResult};

/// Extract the lowercase ASCII host from an `http(s)://` URL.
///
/// Userinfo (`https://user@host/`), non-ASCII hosts, empty hosts and control
/// characters are all rejected. A single trailing dot is stripped.
pub fn host_of(url: &str) -> CoreResult<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or(CoreError::InvalidText)?;
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .ok_or(CoreError::InvalidText)?;
    if authority.is_empty() || authority.contains('@') {
        return Err(CoreError::InvalidText);
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        // IPv6 literal: [::1]:8443 — keep the bracketed part.
        let end = bracketed.find(']').ok_or(CoreError::InvalidText)?;
        &authority[..=end + 1]
    } else {
        authority.split(':').next().ok_or(CoreError::InvalidText)?
    };
    if host.is_empty() {
        return Err(CoreError::InvalidText);
    }
    let mut host = host.to_ascii_lowercase();
    if host.ends_with('.') {
        host.pop();
    }
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '[' | ']' | ':'))
    {
        return Err(CoreError::InvalidText);
    }
    Ok(host)
}

/// The registrable domain of a host per the public suffix list, e.g.
/// `www.example.co.uk` -> `example.co.uk`. `None` for IP literals and hosts
/// that are themselves a public suffix.
pub fn registrable_domain(host: &str) -> Option<String> {
    // IP literals are never registrable domains; psl would otherwise treat
    // the last octet of an IPv4 address as a TLD.
    if host.starts_with('[') || host.split('.').all(|p| p.parse::<u8>().is_ok()) {
        return None;
    }
    psl::domain_str(host).map(str::to_ascii_lowercase)
}

/// The scheme of an `http(s)://` URL ("http" or "https").
pub fn scheme_of(url: &str) -> CoreResult<&str> {
    if url.starts_with("https://") {
        Ok("https")
    } else if url.starts_with("http://") {
        Ok("http")
    } else {
        Err(CoreError::InvalidText)
    }
}

/// Does `page_url` satisfy this URL entry under its match rule?
///
/// `exact-host` and `base-domain` also require the same scheme, so an
/// `https://` entry never fills on an `http://` page.
pub fn entry_matches(entry: &UrlEntry, page_url: &str) -> CoreResult<bool> {
    let entry_url = entry.url();
    match entry.match_rule() {
        UrlMatch::ExactHost => Ok(scheme_of(entry_url)? == scheme_of(page_url)?
            && host_of(entry_url)? == host_of(page_url)?),
        UrlMatch::BaseDomain => {
            let same_scheme = scheme_of(entry_url)? == scheme_of(page_url)?;
            let entry_domain = registrable_domain(&host_of(entry_url)?);
            let page_domain = registrable_domain(&host_of(page_url)?);
            Ok(same_scheme && entry_domain.is_some() && entry_domain == page_domain)
        }
        UrlMatch::StartsWith => {
            let entry_norm = normalize_prefix(entry_url)?;
            let page_norm = normalize_prefix(page_url)?;
            Ok(page_norm.starts_with(&entry_norm))
        }
    }
}

/// Lowercase scheme+host+path with trailing slash kept, for starts-with
/// matching. Userinfo and non-ASCII are rejected as in [`host_of`].
fn normalize_prefix(url: &str) -> CoreResult<String> {
    let scheme = scheme_of(url)?;
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or(CoreError::InvalidText)?;
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .ok_or(CoreError::InvalidText)?;
    if authority.contains('@') {
        return Err(CoreError::InvalidText);
    }
    let host = host_of(url)?;
    let after_authority = &rest[authority.len()..];
    let path = after_authority.split(['?', '#']).next().unwrap_or_default();
    Ok(format!("{scheme}://{host}{path}"))
}

/// All items that have at least one URL entry matching `page_url`,
/// favourites first then by title, so the UI can offer the best match first.
pub fn matching_items<'a>(items: &'a [Item], page_url: &str) -> CoreResult<Vec<&'a Item>> {
    let mut matched: Vec<&Item> = Vec::new();
    for item in items {
        let any = item
            .urls()
            .iter()
            .map(|e| entry_matches(e, page_url))
            .collect::<CoreResult<Vec<bool>>>()?;
        if any.into_iter().any(|b| b) {
            matched.push(item);
        }
    }
    matched.sort_by(|a, b| {
        b.favourite().cmp(&a.favourite()).then_with(|| {
            a.field("title")
                .unwrap_or("")
                .cmp(b.field("title").unwrap_or(""))
        })
    });
    Ok(matched)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::signing::Timestamp;
    use crate::vault::items::{Item, ItemKind, UrlEntry, UrlMatch};

    fn entry(url: &str, rule: UrlMatch) -> UrlEntry {
        UrlEntry::new(url, rule).expect("valid test url")
    }

    #[test]
    fn host_of_parses_and_rejects() {
        assert_eq!(host_of("https://Example.COM/path").unwrap(), "example.com");
        assert_eq!(host_of("https://example.com:8443/").unwrap(), "example.com");
        assert_eq!(host_of("http://example.com./x").unwrap(), "example.com");
        assert_eq!(host_of("https://[::1]:8443/x").unwrap(), "[::1]");
        assert!(host_of("https://user@example.com/").is_err());
        assert!(host_of("https://exämple.com/").is_err());
        assert!(host_of("ftp://example.com/").is_err());
        assert!(host_of("https:///path").is_err());
        assert!(host_of("https://exa mple.com/").is_err());
    }

    #[test]
    fn registrable_domain_uses_psl() {
        assert_eq!(
            registrable_domain("www.example.co.uk").as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(
            registrable_domain("example.com").as_deref(),
            Some("example.com")
        );
        // A public suffix itself has no registrable domain.
        assert_eq!(registrable_domain("co.uk"), None);
        // IP literals have none.
        assert_eq!(registrable_domain("127.0.0.1"), None);
        assert_eq!(registrable_domain("[::1]"), None);
    }

    #[test]
    fn exact_host_requires_same_host_and_scheme() {
        let e = entry("https://bank.example/login", UrlMatch::ExactHost);
        assert!(entry_matches(&e, "https://bank.example/login").unwrap());
        assert!(entry_matches(&e, "https://bank.example/other").unwrap());
        assert!(!entry_matches(&e, "https://other.example/login").unwrap());
        assert!(!entry_matches(&e, "https://bank.example.evil.io/").unwrap());
        // Scheme downgrade must not match.
        assert!(!entry_matches(&e, "http://bank.example/login").unwrap());
    }

    #[test]
    fn base_domain_uses_public_suffix() {
        let e = entry("https://example.com", UrlMatch::BaseDomain);
        assert!(entry_matches(&e, "https://example.com/").unwrap());
        assert!(entry_matches(&e, "https://login.example.com/").unwrap());
        assert!(!entry_matches(&e, "https://example.com.evil.io/").unwrap());
        assert!(!entry_matches(&e, "https://notexample.com/").unwrap());
        // co.uk is a public suffix: example.co.uk must not match
        // example.co.uk.evil.io.
        let e2 = entry("https://example.co.uk", UrlMatch::BaseDomain);
        assert!(entry_matches(&e2, "https://app.example.co.uk/").unwrap());
        assert!(!entry_matches(&e2, "https://example.co.uk.evil.io/").unwrap());
    }

    #[test]
    fn starts_with_matches_prefix() {
        let e = entry("https://corp.example/wiki/", UrlMatch::StartsWith);
        assert!(entry_matches(&e, "https://corp.example/wiki/page").unwrap());
        assert!(!entry_matches(&e, "https://corp.example/other").unwrap());
        assert!(!entry_matches(&e, "https://corp.example.evil.io/wiki/").unwrap());
    }

    #[test]
    fn matching_items_filters_and_orders() {
        let now = Timestamp::parse("2026-11-05T09:30:00Z").unwrap();
        let vault = [0x22; 16];
        let mut a = Item::new([0x01; 16], vault, ItemKind::Login, now.clone()).unwrap();
        a.set_field("title", "Bank", &now).unwrap();
        a.add_url("https://bank.example", UrlMatch::ExactHost, &now)
            .unwrap();
        let mut b = Item::new([0x02; 16], vault, ItemKind::Login, now.clone()).unwrap();
        b.set_field("title", "Bank fav", &now).unwrap();
        b.set_favourite(true, &now);
        b.add_url("https://bank.example", UrlMatch::ExactHost, &now)
            .unwrap();
        let mut c = Item::new([0x03; 16], vault, ItemKind::Login, now.clone()).unwrap();
        c.set_field("title", "Other", &now).unwrap();
        c.add_url("https://other.example", UrlMatch::ExactHost, &now)
            .unwrap();
        let items = vec![a, c, b];
        let matched = matching_items(&items, "https://bank.example/login").unwrap();
        assert_eq!(matched.len(), 2);
        // Favourite first.
        assert_eq!(matched[0].field("title"), Some("Bank fav"));
        assert_eq!(matched[1].field("title"), Some("Bank"));
        assert!(matching_items(&items, "https://evil.io/")
            .unwrap()
            .is_empty());
    }

    proptest::proptest! {
        /// Whatever the host strings, base-domain matching only succeeds when
        /// the public-suffix registrable domains are equal — the core
        /// phishing property (an entry for example.com must never match
        /// example.com.evil.io or notexample.com).
        #[test]
        fn base_domain_never_crosses_suffix(host_a in "[a-z0-9.-]{1,40}", host_b in "[a-z0-9.-]{1,40}") {
            let url_a = format!("https://{host_a}/");
            let url_b = format!("https://{host_b}/");
            if let (Ok(ha), Ok(hb)) = (host_of(&url_a), host_of(&url_b)) {
                let e = entry(&url_a, UrlMatch::BaseDomain);
                let matched = entry_matches(&e, &url_b).unwrap();
                let da = registrable_domain(&ha);
                let db = registrable_domain(&hb);
                let expect = da.is_some() && da == db;
                assert_eq!(matched, expect, "hosts {ha} vs {hb}");
            }
        }

        /// host_of never panics and never returns non-ASCII or empty.
        #[test]
        fn host_of_total(url in "https?://[!-~]{0,60}") {
            if let Ok(h) = host_of(&url) {
                assert!(!h.is_empty());
                assert!(h.is_ascii());
            }
        }
    }
}
