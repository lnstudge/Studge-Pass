//! HTTP relay transport (SPEC §7.1–§7.9).
//!
//! Uses `reqwest` (blocking client, `rustls-tls`) to talk to a `studge-relay`
//! instance.  The bearer token is stored in a `Zeroizing<String>` and never
//! logged.  `rustls-tls` only; native TLS is never used (AGENTS.md rule 1).
//!
//! This crate is native-only: it must not be compiled for
//! `wasm32-unknown-unknown`.  The browser extension uses a different transport
//! (fetch API through the background service worker, Phase 10/13).
//!
//! S1 (2026-12-24) — the transport now matches the relay exactly:
//! * `pull` reads the relay's CBOR map `{"ops": [...]}`, follows the
//!   `next-cursor` response header until it stops appearing, and refuses a
//!   cursor that repeats or makes no progress (error, never a loop).
//! * `push` sends ops in batches of at most [`MAX_OPS_PER_PUSH`], the relay's
//!   `max_ops_per_push` default.
//! * `get_head` reads the head as base64 text, the encoding the relay sends.
//! * HTTPS is required; plain HTTP is accepted only for loopback hosts via
//!   the explicit [`HttpRelayTransport::new_localhost_dev`] constructor.
//! * Redirects are refused, and connect/total timeouts and a response size
//!   cap are set.

use std::collections::HashSet;
use std::io::Read;
use std::time::Duration;

use studge_core::oplog::head::VaultHead;
use studge_core::oplog::op::StoredOp;
use studge_core::sync::transport::{SyncError, Transport, VaultOps, NO_HEAD};
use zeroize::Zeroizing;

fn hex_hash(hash: &[u8; 32]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_id(id: &[u8; 16]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// Strict hex decode for the relay's `next-cursor` header (32-byte hash).
fn hex_decode_32(text: &str) -> Result<[u8; 32], SyncError> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SyncError::MalformedPayload);
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)
            .map_err(|_| SyncError::MalformedPayload)?;
    }
    Ok(out)
}

/// The relay's `max_ops_per_push` default (`relay/src/config.rs`); pushes are
/// batched to this size so a large history never exceeds the relay limit.
pub const MAX_OPS_PER_PUSH: usize = 100;

/// Page size requested from the relay (`fetch_ops` clamps to 1..=1000).
const PULL_PAGE_LIMIT: usize = 100;

/// Largest response body accepted, per request. Ops pages and heads are far
/// below this; anything larger is refused instead of being read into memory.
const MAX_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(30);

/// One pull page: the ops, the relay's `next-cursor` header if any, and
/// whether the page was full (a full page means more may follow).
type PullPage = (Vec<StoredOp>, Option<[u8; 32]>, bool);

/// HTTP relay transport.
///
/// The bearer token is the raw 256-bit session token returned by
/// `POST /v1/login/finish`; it is sent once per request and never cached in
/// logs or error messages.
pub struct HttpRelayTransport {
    base_url: String,
    /// Bearer token — never logged, never formatted into errors.
    token: Zeroizing<String>,
    client: reqwest::blocking::Client,
}

impl HttpRelayTransport {
    /// Creates a transport for `base_url` using `token` as the bearer token.
    ///
    /// `base_url` must be an `https://` URL without a trailing slash, e.g.
    /// `https://relay.example.com`. Plain HTTP is refused here; loopback
    /// development servers use [`HttpRelayTransport::new_localhost_dev`].
    pub fn new(base_url: impl Into<String>, token: impl Into<String>) -> Result<Self, SyncError> {
        Self::build(base_url.into(), token.into(), false)
    }

    /// Explicit loopback-development constructor: allows `http://` **only**
    /// for loopback hosts (`localhost`, `127.0.0.1`, `::1`). Any other host,
    /// and any non-loopback plain-HTTP URL, is refused. HTTPS URLs are
    /// accepted here too. This is the only way plain HTTP ever reaches the
    /// relay, and it exists solely for local development and tests.
    pub fn new_localhost_dev(
        base_url: impl Into<String>,
        token: impl Into<String>,
    ) -> Result<Self, SyncError> {
        Self::build(base_url.into(), token.into(), true)
    }

    fn build(
        base_url: String,
        token: String,
        allow_loopback_http: bool,
    ) -> Result<Self, SyncError> {
        let parsed = reqwest::Url::parse(&base_url)
            .map_err(|_| SyncError::Io("relay URL is not a valid URL".into()))?;
        let scheme_ok = match parsed.scheme() {
            "https" => true,
            "http" => allow_loopback_http && host_is_loopback(&parsed),
            _ => false,
        };
        if !scheme_ok {
            return Err(SyncError::Io(
                "relay URL must be https (plain http is only allowed for loopback development via new_localhost_dev)".into(),
            ));
        }
        let base_url = base_url.trim_end_matches('/').to_string();
        let client = reqwest::blocking::Client::builder()
            .use_rustls_tls()
            // Refuse redirects: a 3xx is surfaced as a non-success status and
            // becomes an error instead of being followed to another host.
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(TOTAL_TIMEOUT)
            .build()
            .map_err(|e| SyncError::Io(e.to_string()))?;
        Ok(Self {
            base_url,
            token: Zeroizing::new(token),
            client,
        })
    }

    fn auth_header(&self) -> String {
        format!("Bearer {}", self.token.as_str())
    }

    /// Reads a response body with the size cap enforced three ways: the
    /// `Content-Length` header up front when present, a bounded read of at
    /// most cap+1 bytes from the socket, and the final byte count. The
    /// bounded read is what stops a chunked body with no Content-Length
    /// from being buffered whole before being refused.
    fn read_body(mut resp: reqwest::blocking::Response) -> Result<Vec<u8>, SyncError> {
        if let Some(len) = resp.content_length() {
            if len > MAX_RESPONSE_BYTES {
                return Err(SyncError::Io("response exceeds the size limit".into()));
            }
        }
        let mut buf = Vec::new();
        (&mut resp)
            .take(MAX_RESPONSE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| SyncError::Io(e.to_string()))?;
        if buf.len() as u64 > MAX_RESPONSE_BYTES {
            return Err(SyncError::Io("response exceeds the size limit".into()));
        }
        Ok(buf)
    }

    fn get_head(&mut self, vault_id: [u8; 16]) -> Result<Option<VaultHead>, SyncError> {
        let url = format!("{}/v1/vaults/{}/head", self.base_url, hex_id(&vault_id));
        let resp = self
            .client
            .get(&url)
            .header("Authorization", self.auth_header())
            .header("Accept", "application/cbor")
            .send()
            .map_err(|e| SyncError::Io(e.to_string()))?;
        if resp.status().as_u16() == 404 {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(SyncError::Io(format!("get_head: HTTP {}", resp.status())));
        }
        let body = Self::read_body(resp)?;
        let body: serde_json::Value =
            serde_json::from_slice(&body).map_err(|_| SyncError::MalformedPayload)?;
        // Agreed encoding (S1): the head is base64 text in the JSON string.
        let head_b64 = body
            .get("head")
            .and_then(|v| v.as_str())
            .ok_or(SyncError::MalformedPayload)?;
        let head_bytes =
            studge_core::codec::base64_decode(head_b64).map_err(|_| SyncError::MalformedPayload)?;
        let head = VaultHead::from_cbor(&head_bytes).map_err(|_| SyncError::MalformedPayload)?;
        Ok(Some(head))
    }

    /// One pull page: returns the ops and the relay's `next-cursor` header.
    fn pull_page(
        &mut self,
        vault_id: [u8; 16],
        cursor: Option<[u8; 32]>,
    ) -> Result<PullPage, SyncError> {
        let mut url = format!(
            "{}/v1/vaults/{}/ops?limit={}",
            self.base_url,
            hex_id(&vault_id),
            PULL_PAGE_LIMIT
        );
        if let Some(hash) = cursor {
            url.push_str(&format!("&since={}", hex_hash(&hash)));
        }
        let resp = self
            .client
            .get(&url)
            .header("Authorization", self.auth_header())
            .header("Accept", "application/cbor")
            .send()
            .map_err(|e| SyncError::Io(e.to_string()))?;

        let not_found = resp.status().as_u16() == 404;
        if !not_found && !resp.status().is_success() {
            return Err(SyncError::Io(format!("pull: HTTP {}", resp.status())));
        }
        let next_cursor = resp
            .headers()
            .get("next-cursor")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        if not_found {
            return Ok((Vec::new(), None, true));
        }
        let bytes = Self::read_body(resp)?;
        let mut cursor_r = std::io::Cursor::new(&bytes[..]);
        let value: ciborium::value::Value =
            ciborium::de::from_reader(&mut cursor_r).map_err(|_| SyncError::MalformedPayload)?;
        // The relay sends a CBOR map with exactly one key, "ops", whose value
        // is an array of op bytes (S1). Anything else is malformed.
        let map = match value {
            ciborium::value::Value::Map(m) => m,
            _ => return Err(SyncError::MalformedPayload),
        };
        if map.len() != 1 {
            return Err(SyncError::MalformedPayload);
        }
        let (key, val) = map.into_iter().next().ok_or(SyncError::MalformedPayload)?;
        match key {
            ciborium::value::Value::Text(t) if t == "ops" => {}
            _ => return Err(SyncError::MalformedPayload),
        }
        let arr = match val {
            ciborium::value::Value::Array(a) => a,
            _ => return Err(SyncError::MalformedPayload),
        };
        let mut ops = Vec::with_capacity(arr.len());
        for item in arr {
            let raw = match item {
                ciborium::value::Value::Bytes(b) => b,
                _ => return Err(SyncError::MalformedPayload),
            };
            let op = StoredOp::from_cbor(&raw).map_err(|_| SyncError::MalformedPayload)?;
            ops.push(op);
        }
        let next = match next_cursor {
            Some(hex) => Some(hex_decode_32(&hex)?),
            None => None,
        };
        Ok((ops, next, false))
    }
}

/// Loopback test on the PARSED host, never on the host string: a string
/// prefix match accepted `127.evil.com` and refused the bracketed `[::1]`.
/// Ipv4/Ipv6 use the standard-library loopback ranges (127.0.0.0/8, ::1);
/// a domain must be exactly `localhost` (case-insensitive).
fn host_is_loopback(url: &reqwest::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(addr)) => addr.is_loopback(),
        Some(url::Host::Ipv6(addr)) => addr.is_loopback(),
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

impl Transport for HttpRelayTransport {
    fn push(&mut self, vault_id: [u8; 16], ops: &[StoredOp]) -> Result<usize, SyncError> {
        if ops.is_empty() {
            return Ok(0);
        }
        let url = format!("{}/v1/vaults/{}/ops", self.base_url, hex_id(&vault_id));
        let mut total = 0usize;
        // Batch to the relay's per-push limit (S1); each batch must be
        // accepted in full or the unsent remainder stays queued by the caller.
        for chunk in ops.chunks(MAX_OPS_PER_PUSH) {
            let mut payload: Vec<u8> = Vec::new();
            let value = ciborium::value::Value::Array(
                chunk
                    .iter()
                    .map(|op| {
                        op.to_cbor()
                            .map(ciborium::value::Value::Bytes)
                            .map_err(|_| SyncError::MalformedPayload)
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            );
            ciborium::ser::into_writer(&value, &mut payload)
                .map_err(|_| SyncError::MalformedPayload)?;

            let resp = self
                .client
                .post(&url)
                .header("Authorization", self.auth_header())
                .header("Content-Type", "application/cbor")
                .body(payload)
                .send()
                .map_err(|e| SyncError::Io(e.to_string()))?;

            if !resp.status().is_success() {
                return Err(SyncError::Io(format!("push: HTTP {}", resp.status())));
            }
            let body = Self::read_body(resp)?;
            let body: serde_json::Value =
                serde_json::from_slice(&body).map_err(|_| SyncError::MalformedPayload)?;
            // The "accepted" field is mandatory: a relay that omits it is
            // malformed, and a count that does not match the batch we sent
            // means some ops are still pending and must stay queued.
            let accepted = body
                .get("accepted")
                .and_then(|v| v.as_u64())
                .ok_or(SyncError::MalformedPayload)? as usize;
            if accepted != chunk.len() {
                return Err(SyncError::MalformedPayload);
            }
            total += accepted;
        }
        Ok(total)
    }

    fn pull(
        &mut self,
        vault_id: [u8; 16],
        cursor: Option<[u8; 32]>,
    ) -> Result<VaultOps, SyncError> {
        // Follow the relay's next-cursor header until it stops appearing (S1).
        // A cursor that repeats, or a page that claims a next cursor but
        // returns no ops, is an error — never a loop.
        let mut ops: Vec<StoredOp> = Vec::new();
        let mut seen: HashSet<[u8; 32]> = HashSet::new();
        let mut page_cursor = cursor;
        let mut first = true;
        loop {
            let (page_ops, next, not_found) = self.pull_page(vault_id, page_cursor)?;
            if not_found {
                if first {
                    return Ok(VaultOps {
                        ops: Vec::new(),
                        head: None,
                    });
                }
                return Err(SyncError::Io(
                    "pull: vault disappeared mid-pagination".into(),
                ));
            }
            first = false;
            let page_len = page_ops.len();
            ops.extend(page_ops);
            match next {
                None => break,
                Some(hash) => {
                    if page_len == 0 {
                        return Err(SyncError::Io(
                            "pull: next-cursor with an empty page (cursor never ends)".into(),
                        ));
                    }
                    if !seen.insert(hash) {
                        return Err(SyncError::Io(
                            "pull: next-cursor repeated (cursor loop)".into(),
                        ));
                    }
                    page_cursor = Some(hash);
                }
            }
        }
        let head = self.get_head(vault_id)?;
        Ok(VaultOps { ops, head })
    }

    fn put_head(
        &mut self,
        vault_id: [u8; 16],
        head: &VaultHead,
        expected_hash: [u8; 32],
    ) -> Result<(), SyncError> {
        let head_bytes = head.to_cbor().map_err(|_| SyncError::MalformedPayload)?;
        let if_match = if expected_hash == NO_HEAD {
            "*".to_string()
        } else {
            hex_hash(&expected_hash)
        };
        let url = format!("{}/v1/vaults/{}/head", self.base_url, hex_id(&vault_id));
        let resp = self
            .client
            .put(&url)
            .header("Authorization", self.auth_header())
            .header("Content-Type", "application/cbor")
            .header("If-Match", if_match)
            .body(head_bytes)
            .send()
            .map_err(|e| SyncError::Io(e.to_string()))?;

        match resp.status().as_u16() {
            200 => Ok(()),
            409 => Err(SyncError::ForkDetected),
            s => Err(SyncError::Io(format!("put_head: HTTP {s}"))),
        }
    }
}

// Base64 and hex coding use studge_core::codec (the project's single codec).
