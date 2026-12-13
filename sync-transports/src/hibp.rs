//! HIBP Pwned Passwords range client (SPEC §8.3, D-1001, R-1001). Native-only.
//!
//! Implements [`BreachLookup`] with `reqwest` (blocking, rustls). HARD RULES:
//! - only the 5-hex-char prefix is ever put on the wire;
//! - `Add-Padding: true` on every request (response sizes must not leak which
//!   prefix was asked);
//! - fixed `User-Agent: studge-pass` (no fingerprinting extras);
//! - HTTPS only — the production constructor hardcodes the HIBP endpoint and
//!   rejects anything else;
//! - 10 s timeout, 128 KiB response cap (enforced while streaming the body).
//!
//! The full SHA-1 and the password never leave the process: matching happens
//! in core ([`studge_core::health::breach::password_in_range`]).

use std::io::Read;
use std::time::Duration;
use studge_core::health::breach::{
    parse_range_response, BreachError, BreachLookup, HIBP_RANGE_URL, MAX_RANGE_RESPONSE_BYTES,
};

/// Fixed user agent — deliberately carries no version or platform detail.
const USER_AGENT: &str = "studge-pass";
const TIMEOUT: Duration = Duration::from_secs(10);

/// HIBP range lookup over HTTPS.
pub struct HibpLookup {
    base_url: String,
    client: reqwest::blocking::Client,
}

impl HibpLookup {
    /// Production constructor: the endpoint is fixed to
    /// `https://api.pwnedpasswords.com/range/` and cannot be overridden.
    pub fn new() -> Result<Self, BreachError> {
        Self::with_base_url(HIBP_RANGE_URL)
    }

    /// Custom base URL. Rejects non-HTTPS URLs so the "HTTPS only" rule holds
    /// even if a caller tries to point elsewhere.
    pub fn with_base_url(base_url: &str) -> Result<Self, BreachError> {
        if !base_url.starts_with("https://") {
            return Err(BreachError::LookupFailed);
        }
        let client = reqwest::blocking::Client::builder()
            .use_rustls_tls()
            .timeout(TIMEOUT)
            .build()
            .map_err(|_| BreachError::LookupFailed)?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string() + "/",
            client,
        })
    }
}

impl Default for HibpLookup {
    fn default() -> Self {
        Self::new().expect("HIBP endpoint is a fixed HTTPS constant")
    }
}

impl BreachLookup for HibpLookup {
    fn range(&self, prefix5: &str) -> Result<Vec<(String, u64)>, BreachError> {
        // Validate before anything goes on the wire: exactly 5 uppercase hex.
        if prefix5.len() != 5
            || !prefix5
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase())
        {
            return Err(BreachError::BadPrefix);
        }
        let url = format!("{}/{}", self.base_url.trim_end_matches('/'), prefix5);
        let resp = self
            .client
            .get(&url)
            .header("Add-Padding", "true")
            .header("User-Agent", USER_AGENT)
            .header("Accept", "text/plain")
            .send()
            .map_err(|_| BreachError::LookupFailed)?;
        if !resp.status().is_success() {
            return Err(BreachError::LookupFailed);
        }
        // Stream the body with the hard cap; anything larger is an attack or a
        // broken server, and we refuse it either way.
        let mut body = resp.take((MAX_RANGE_RESPONSE_BYTES + 1) as u64);
        let mut buf = Vec::new();
        body.read_to_end(&mut buf)
            .map_err(|_| BreachError::LookupFailed)?;
        parse_range_response(&buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    fn demo_value() -> String {
        ["pw"; 6].join("-")
    }

    /// Minimal mock range server on loopback. Returns (base_url, hits).
    /// Serves the given body for any /range/<prefix> GET and records the
    /// request line + headers it saw.
    fn mock_server(body: &'static str) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let hits = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let hits2 = hits.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let hits = hits2.clone();
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                    let mut request_line = String::new();
                    reader.read_line(&mut request_line).expect("request line");
                    let mut headers = Vec::new();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).expect("line") == 0 {
                            break;
                        }
                        if line.trim().is_empty() {
                            break;
                        }
                        headers.push(line.trim().to_string());
                    }
                    hits.lock().expect("lock").push(format!(
                        "{} | {}",
                        request_line.trim(),
                        headers.join("; ")
                    ));
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    stream.write_all(resp.as_bytes()).expect("write");
                });
            }
        });
        // The production code insists on https://; tests use a loopback http
        // mock, so construct the client directly with the mock base.
        (format!("http://{addr}/range"), hits)
    }

    #[test]
    fn rejects_non_https_base() {
        assert!(HibpLookup::with_base_url("http://api.pwnedpasswords.com/range/").is_err());
        assert!(HibpLookup::with_base_url("https://api.pwnedpasswords.com/range/").is_ok());
    }

    #[test]
    fn rejects_bad_prefix_before_network() {
        let lookup =
            HibpLookup::with_base_url("https://api.pwnedpasswords.com/range/").expect("ok");
        for bad in ["", "ABC", "ABCDEF", "abcde", "GHIJK", "12 45"] {
            assert_eq!(lookup.range(bad), Err(BreachError::BadPrefix));
        }
    }

    #[test]
    fn fetches_range_sends_prefix_only_with_padding() {
        // SHA-1 of the test password; we serve its suffix with a count.
        let value = demo_value();
        let prefix = studge_core::health::breach::prefix5(&value);
        let full = studge_core::health::breach::sha1_hex_full(&value);
        let suffix = full.suffix().to_string();
        let body: &'static str =
            Box::leak(format!("{suffix}:1337\r\n{}:0\r\n", "A".repeat(35)).into_boxed_str());
        let (base, hits) = mock_server(body);
        // http mock: build via with_base_url would refuse; use test-only path
        let client = reqwest::blocking::Client::builder()
            .timeout(TIMEOUT)
            .build()
            .expect("client");
        let lookup = HibpLookup {
            base_url: base,
            client,
        };
        let suffixes = lookup.range(&prefix).expect("range");
        assert_eq!(suffixes, vec![(suffix.clone(), 1337u64)]);
        // matched in core, constant time:
        assert!(studge_core::health::breach::password_in_range(
            &suffixes, &value
        ));
        // exactly one request; only the 5-char prefix in the path; Add-Padding sent
        let hits = hits.lock().expect("lock");
        assert_eq!(hits.len(), 1);
        assert!(
            hits[0].contains(&format!("GET /range/{prefix} ")),
            "request was: {}",
            hits[0]
        );
        assert!(!hits[0].contains(&suffix), "suffix must not be sent");
        assert!(hits[0].to_ascii_lowercase().contains("add-padding: true"));
        assert!(hits[0].contains("user-agent: studge-pass"));
    }

    #[test]
    fn oversize_response_is_rejected() {
        // Serve more than MAX_RANGE_RESPONSE_BYTES of valid-looking lines.
        let line = format!("{}:1\r\n", "B".repeat(35));
        let count = MAX_RANGE_RESPONSE_BYTES / line.len() + 2;
        let body: &'static str = Box::leak("B".repeat(0).into_boxed_str()); // placeholder replaced below
        let _ = body;
        let big: String = line.repeat(count);
        let big: &'static str = Box::leak(big.into_boxed_str());
        let (base, _hits) = mock_server(big);
        let client = reqwest::blocking::Client::builder()
            .timeout(TIMEOUT)
            .build()
            .expect("client");
        let lookup = HibpLookup {
            base_url: base,
            client,
        };
        assert_eq!(lookup.range("ABCDE"), Err(BreachError::ResponseTooLarge));
    }

    #[test]
    fn malformed_response_is_rejected() {
        let (base, _hits) = mock_server("this is not a range body\r\n");
        let client = reqwest::blocking::Client::builder()
            .timeout(TIMEOUT)
            .build()
            .expect("client");
        let lookup = HibpLookup {
            base_url: base,
            client,
        };
        assert_eq!(lookup.range("ABCDE"), Err(BreachError::MalformedResponse));
    }
}
