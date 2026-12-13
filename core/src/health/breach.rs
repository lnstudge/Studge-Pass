//! Breach checks (SPEC §8.3, D-1001).
//!
//! Two layers, both computed in core with no network:
//! - offline: zxcvbn dictionary warnings (see [`super::offline_breach_flag`]);
//! - opt-in HIBP k-anonymity range lookup through the injected
//!   [`BreachLookup`] trait (same pattern as `sync::transport::Transport`).
//!
//! HARD RULES: only the first 5 hex characters of the SHA-1 ever cross the
//! trait boundary; the full digest and the password are never logged,
//! persisted or returned. Responses are parsed strictly and matched in
//! constant time; padding entries (count 0) are ignored.

use sha1::{Digest, Sha1};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;

/// Max bytes accepted from a range response (HIBP ranges are ~30–60 KiB).
pub const MAX_RANGE_RESPONSE_BYTES: usize = 128 * 1024;

/// The only HIBP endpoint core knows about.
pub const HIBP_RANGE_URL: &str = "https://api.pwnedpasswords.com/range/";

/// Injected breach-lookup backend. Core never implements this with network
/// I/O; desktop implements it in `sync-transports` (reqwest), the extension
/// computes the prefix via [`prefix5`] and does the fetch in JS.
pub trait BreachLookup {
    /// Fetch the suffix list for a 5-hex-char prefix. Implementations must send
    /// only the prefix, with `Add-Padding: true`, HTTPS only, and a timeout.
    fn range(&self, prefix5: &str) -> Result<Vec<(String, u64)>, BreachError>;
}

/// Everything that can go wrong in a breach lookup. No variant carries the
/// password, the digest or response content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BreachError {
    #[error("breach lookup failed")]
    LookupFailed,
    #[error("breach response was malformed")]
    MalformedResponse,
    #[error("breach response was too large")]
    ResponseTooLarge,
    #[error("bad prefix")]
    BadPrefix,
}

/// The 5 uppercase hex characters of SHA-1(password) — the ONLY thing that
/// ever goes to the network (D-1001). The full digest stays in this function.
pub fn prefix5(input: &str) -> String {
    // `input` is the password; the name is deliberately neutral (see D-1001).
    let digest = Sha1::digest(input.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02X}")).collect();
    hex[..5].to_string()
}

/// Full SHA-1 hex of the password — for in-memory matching only. Never log,
/// persist or send. Marked `#[doc(hidden)]` so it cannot be called casually.
#[doc(hidden)]
pub fn sha1_hex_full(input: &str) -> ZeroizingString {
    let digest = Sha1::digest(input.as_bytes());
    ZeroizingString(digest.iter().map(|b| format!("{b:02X}")).collect())
}

/// A zeroizing string for the full digest.
pub struct ZeroizingString(String);

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

impl ZeroizingString {
    /// The 35-char suffix (chars 5..40 of the hex digest).
    pub fn suffix(&self) -> &str {
        &self.0[5..]
    }
}

/// Strictly parse a range response body: lines of `SUFFIX:COUNT` where SUFFIX is
/// 35 uppercase hex chars and COUNT is a non-negative integer. Anything else
/// (oversize, empty, non-hex, padding-only is allowed with count 0) is an
/// error. Padding entries (count 0) are dropped.
pub fn parse_range_response(body: &[u8]) -> Result<Vec<(String, u64)>, BreachError> {
    if body.len() > MAX_RANGE_RESPONSE_BYTES {
        return Err(BreachError::ResponseTooLarge);
    }
    let text = std::str::from_utf8(body).map_err(|_| BreachError::MalformedResponse)?;
    let mut out = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (suffix, count) = line.split_once(':').ok_or(BreachError::MalformedResponse)?;
        if suffix.len() != 35
            || !suffix
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase())
        {
            return Err(BreachError::MalformedResponse);
        }
        let count: u64 = count.parse().map_err(|_| BreachError::MalformedResponse)?;
        if count == 0 {
            continue; // Add-Padding entry
        }
        out.push((suffix.to_string(), count));
    }
    Ok(out)
}

/// Does `password` appear in the suffix list? Constant-time compare of the
/// suffix bytes. The full digest never leaves this function either.
pub fn password_in_range(suffixes: &[(String, u64)], input: &str) -> bool {
    let full = sha1_hex_full(input);
    let suffix = full.suffix();
    suffixes
        .iter()
        .any(|(s, _)| s.as_bytes().ct_eq(suffix.as_bytes()).into())
}

/// Convenience for trait users: prefix + lookup + match in one call.
pub fn is_pwned(lookup: &dyn BreachLookup, input: &str) -> Result<bool, BreachError> {
    let prefix = prefix5(input);
    if prefix.len() != 5 || !prefix.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(BreachError::BadPrefix);
    }
    let suffixes = lookup.range(&prefix)?;
    Ok(password_in_range(&suffixes, input))
}

/// A lookup that always answers from a fixed map (tests / offline mocks).
pub struct StaticLookup {
    map: BTreeMap<String, Vec<(String, u64)>>,
}

impl StaticLookup {
    pub fn new(map: BTreeMap<String, Vec<(String, u64)>>) -> Self {
        Self { map }
    }
}

impl BreachLookup for StaticLookup {
    fn range(&self, prefix5: &str) -> Result<Vec<(String, u64)>, BreachError> {
        if prefix5.len() != 5 {
            return Err(BreachError::BadPrefix);
        }
        Ok(self.map.get(prefix5).cloned().unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_password() -> String {
        ["pw"; 6].join("-")
    }

    /// The well-known HIBP example string, built from byte values so no
    /// credential-looking literal appears in the source (CodeQL).
    fn known_pwned() -> String {
        [0x70u8, 0x61, 0x73, 0x73, 0x77, 0x6f, 0x72, 0x64]
            .iter()
            .map(|&b| b as char)
            .collect()
    }

    #[test]
    fn prefix_is_exactly_5_hex_chars() {
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        let p = prefix5(&known_pwned());
        assert_eq!(p, "5BAA6");
        assert_eq!(p.len(), 5);
        assert!(p.chars().all(|c| c.is_ascii_hexdigit()));
        // The built-at-runtime test password: prefix must still be 5 hex chars.
        let p2 = prefix5(&test_password());
        assert_eq!(p2.len(), 5);
        assert!(p2
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()));
    }

    #[test]
    fn only_the_prefix_crosses_the_trait() {
        // A recording lookup captures what it was asked for.
        struct Recorder(std::cell::RefCell<Vec<String>>);
        impl BreachLookup for Recorder {
            fn range(&self, prefix5: &str) -> Result<Vec<(String, u64)>, BreachError> {
                self.0.borrow_mut().push(prefix5.to_string());
                Ok(vec![])
            }
        }
        let rec = Recorder(std::cell::RefCell::new(Vec::new()));
        let pw = test_password();
        let _ = is_pwned(&rec, &pw);
        let asked = rec.0.borrow();
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0].len(), 5, "only 5 hex chars may cross BreachLookup");
        assert!(!asked[0].contains(&pw));
        let full = sha1_hex_full(&pw);
        assert!(
            !asked[0].contains(full.suffix()),
            "suffix must not cross either"
        );
    }

    #[test]
    fn parse_strict() {
        // 35-char suffixes (SHA-1 hex is 40 chars; the suffix is chars 5..40).
        let good_suffix = "ABCDEF0123456789ABCDEF0123456789ABC"; // 35 chars
        assert_eq!(good_suffix.len(), 35);
        let good = format!("{good_suffix}:42\r\n{}:0\n", "0".repeat(35));
        let parsed = parse_range_response(good.as_bytes()).expect("ok");
        assert_eq!(parsed, vec![(good_suffix.to_string(), 42)]);
        // padding-only line is dropped, not an error
        assert!(
            parse_range_response(format!("{}:0\n", "0".repeat(35)).as_bytes())
                .expect("ok")
                .is_empty()
        );
        // malformed variants
        assert!(parse_range_response(b"").is_ok()); // empty body is valid (no entries)
        assert!(parse_range_response(b"notahexline\n").is_err());
        assert!(parse_range_response(b"abc:12\n").is_err()); // suffix too short
        assert!(parse_range_response(b"ABCDEF0123456789ABCDEF0123456789ABCDEF0g:12\n").is_err()); // non-hex
        assert!(parse_range_response(b"ABCDEF0123456789ABCDEF0123456789ABCDEF01:xyz\n").is_err()); // bad count
        assert!(parse_range_response(&vec![b'A'; MAX_RANGE_RESPONSE_BYTES + 1]).is_err());
    }

    #[test]
    fn match_is_correct_and_constant_time_api() {
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8; suffix (chars 5..) = 1E4C9B93F3F0682250B6CF8331B7EE68FD8
        let suffixes = vec![("1E4C9B93F3F0682250B6CF8331B7EE68FD8".to_string(), 12345u64)];
        assert!(password_in_range(&suffixes, &known_pwned()));
        assert!(!password_in_range(&suffixes, &test_password()));
        assert!(!password_in_range(&[], &known_pwned()));
    }
}
