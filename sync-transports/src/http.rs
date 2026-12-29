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
//!   cursor that repeats, makes no progress, does not match the last op of
//!   its page, or is not valid text (error, never a loop or a silent end).
//!   An op that appears twice within one pull is refused. Per-pull limits
//!   on pages, ops and bytes stop a pull early with `more = true` so a
//!   dishonest server cannot keep a client busy forever; the caller
//!   continues from the advanced cursor on the next sync.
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
/// batched to this count so a large history never exceeds the relay limit.
pub const MAX_OPS_PER_PUSH: usize = 100;

/// Largest encoded size of one push request body. The relay's default
/// request body limit is 8 MiB (`max_body_bytes`); batches stay under it
/// with margin for CBOR array overhead. Ops are batched by encoded bytes as
/// well as by count, so near-maximum-size ops (the relay accepts op bodies
/// up to 1 MiB + 4 KiB) still sync instead of failing with 413.
const MAX_PUSH_BYTES: usize = 7 * 1024 * 1024;

/// CBOR slack budgeted per array item (byte-string header) plus the array
/// header, so the packed batch stays under [`MAX_PUSH_BYTES`] on the wire.
const PUSH_CBOR_SLACK: usize = 16;

/// Page size requested from the relay (`fetch_ops` clamps to 1..=1000).
const PULL_PAGE_LIMIT: usize = 100;

/// Per-pull safety limits (S1 hardening). A pull that reaches any of these
/// stops early and returns `VaultOps { more: true, head: None }`: the ops
/// pulled so far are committed, the cursor advances to the last op, and the
/// engine's pull loop continues from there. The limits are checked before
/// fetching another page and never before the first, so a truncated pull
/// always contains at least one op and always makes progress. They bound
/// the work — and the memory — of one round: a round holds the decoded ops
/// plus a staged DAG clone, so 8 MiB of CBOR keeps peak round memory in the
/// tens of MB, which matters on Android. An honest vault of any size syncs
/// over as many rounds as it needs.
const MAX_PAGES_PER_PULL: usize = 100;
const MAX_OPS_PER_PULL: usize = 10_000;
const MAX_PULL_BYTES: u64 = 8 * 1024 * 1024;

/// Largest response body accepted, per request. Ops pages and heads are far
/// below this; anything larger is refused instead of being read into memory.
const MAX_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(30);

/// One pull page: the ops, the relay's `next-cursor` header if any, whether
/// the vault was not found, and the response body size in bytes.
type PullPage = (Vec<StoredOp>, Option<[u8; 32]>, bool, u64);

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
    /// The relay's `Date` header from the last response (S2-B.4). Used only
    /// for the clock-skew warning; never to change any date.
    last_server_time: Option<studge_core::crypto::signing::Timestamp>,
    /// S2 review 1.4: ops acknowledged by the last push call, including
    /// batches that succeeded before a later batch failed.
    last_push_accepted: usize,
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
            last_server_time: None,
            last_push_accepted: 0,
        })
    }

    fn auth_header(&self) -> String {
        format!("Bearer {}", self.token.as_str())
    }

    /// Records the relay's `Date` header (S2-B.4). A missing or unparseable
    /// header simply leaves the previous value — the warning is advisory and
    /// a relay that omits Date must not break sync.
    fn note_server_time(&mut self, resp: &reqwest::blocking::Response) {
        let Some(value) = resp.headers().get(reqwest::header::DATE) else {
            return;
        };
        let Ok(text) = value.to_str() else { return };
        let Ok(system_time) = httpdate::parse_http_date(text) else {
            return;
        };
        let Ok(since_epoch) = system_time.duration_since(std::time::UNIX_EPOCH) else {
            return;
        };
        self.last_server_time = studge_core::crypto::signing::Timestamp::from_unix_seconds(
            since_epoch.as_secs() as i64,
        )
        .ok();
    }

    /// S2-C.5: maps an HTTP 429 to `SyncError::RateLimited`, carrying the
    /// relay's `Retry-After` header (seconds) so the caller waits instead
    /// of retrying blindly. A missing or unparsable header yields None.
    fn rate_limited(resp: &reqwest::blocking::Response) -> SyncError {
        let retry_after_secs = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|text| text.trim().parse::<u64>().ok());
        SyncError::RateLimited { retry_after_secs }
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
        self.note_server_time(&resp);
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
        self.note_server_time(&resp);

        let not_found = resp.status().as_u16() == 404;
        if not_found {
            return Ok((Vec::new(), None, true, 0));
        }
        if !resp.status().is_success() {
            // A.4: a cursor the relay does not know carries its own error
            // code so the engine can retry once without a cursor.
            let status = resp.status();
            let body = Self::read_body(resp).unwrap_or_default();
            let code = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_owned));
            if code.as_deref() == Some("unknown_cursor") {
                return Err(SyncError::UnknownCursor);
            }
            return Err(SyncError::Io(format!("pull: HTTP {status}")));
        }
        // A present `next-cursor` header that is not valid text or not a
        // 32-byte hex hash is an error, never a silent "end of list".
        let next = match resp.headers().get("next-cursor") {
            None => None,
            Some(v) => {
                let text = v.to_str().map_err(|_| SyncError::MalformedPayload)?;
                Some(hex_decode_32(text)?)
            }
        };
        let bytes = Self::read_body(resp)?;
        let page_bytes = bytes.len() as u64;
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
        Ok((ops, next, false, page_bytes))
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
        // Pre-encode each op once, then pack batches by encoded bytes as
        // well as by count: a count-only batch of near-maximum-size ops
        // would exceed the relay's request body limit and fail with 413.
        let mut encoded: Vec<Vec<u8>> = Vec::with_capacity(ops.len());
        for op in ops {
            encoded.push(op.to_cbor().map_err(|_| SyncError::MalformedPayload)?);
        }
        let mut total = 0usize;
        self.last_push_accepted = 0;
        let mut start = 0usize;
        while start < encoded.len() {
            let mut end = start;
            let mut bytes = PUSH_CBOR_SLACK;
            while end < encoded.len()
                && end - start < MAX_OPS_PER_PUSH
                && bytes + encoded[end].len() + PUSH_CBOR_SLACK <= MAX_PUSH_BYTES
            {
                bytes += encoded[end].len() + PUSH_CBOR_SLACK;
                end += 1;
            }
            if end == start {
                // A single op alone exceeds the byte budget: send it alone.
                // The relay's per-op body limit (1 MiB + 4 KiB) is far below
                // this budget, so an honest relay always accepts it; a
                // dishonest one answers 413, which surfaces as an error.
                end = start + 1;
            }
            let chunk = &encoded[start..end];
            let mut payload: Vec<u8> = Vec::with_capacity(bytes);
            let value = ciborium::value::Value::Array(
                chunk
                    .iter()
                    .map(|b| ciborium::value::Value::Bytes(b.clone()))
                    .collect(),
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
            self.note_server_time(&resp);

            if !resp.status().is_success() {
                // S2-B.5: a batch containing ops dated too far in the future
                // is refused whole, with the refused op hashes named in the
                // error body so the engine can hold back exactly those ops
                // and their dependents. Any other failure stays a plain
                // status error.
                let status = resp.status();
                if status.as_u16() == 429 {
                    return Err(Self::rate_limited(&resp));
                }
                let body = Self::read_body(resp).unwrap_or_default();
                if let Ok(json) = serde_json::from_slice::<serde_json::Value>(&body) {
                    if json.get("error").and_then(|e| e.as_str()) == Some("op_too_far_in_future") {
                        let hashes = json
                            .get("ops")
                            .and_then(|v| v.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_str())
                                    .map(hex_decode_32)
                                    .collect::<Result<Vec<_>, _>>()
                            })
                            .transpose()?
                            .unwrap_or_default();
                        return Err(SyncError::OpsTooFarInFuture(hashes));
                    }
                }
                return Err(SyncError::Io(format!("push: HTTP {status}")));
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
            self.last_push_accepted = total;
            start = end;
        }
        Ok(total)
    }

    fn pull(
        &mut self,
        vault_id: [u8; 16],
        cursor: Option<[u8; 32]>,
    ) -> Result<VaultOps, SyncError> {
        // Follow the relay's next-cursor header until it stops appearing (S1).
        // A cursor that repeats, a page that claims a next cursor but returns
        // no ops, an op that appears twice, or a next-cursor that does not
        // point at the last op of its page are all errors — never a loop.
        // Per-pull limits stop the pull early with more=true instead; the
        // caller continues from the advanced cursor on the next sync.
        let mut ops: Vec<StoredOp> = Vec::new();
        let mut seen_ops: HashSet<[u8; 32]> = HashSet::new();
        let mut seen_cursors: HashSet<[u8; 32]> = HashSet::new();
        if let Some(c) = cursor {
            seen_cursors.insert(c);
        }
        let mut page_cursor = cursor;
        let mut first = true;
        let mut pages = 0usize;
        let mut total_bytes = 0u64;
        loop {
            // Checked before fetching another page, never before the first:
            // a truncated pull always holds at least one op, so the engine's
            // cursor advances and the next sync makes progress.
            if !first
                && (pages >= MAX_PAGES_PER_PULL
                    || ops.len() >= MAX_OPS_PER_PULL
                    || total_bytes >= MAX_PULL_BYTES)
            {
                return Ok(VaultOps {
                    ops,
                    head: None,
                    more: true,
                });
            }
            let (page_ops, next, not_found, page_bytes) = self.pull_page(vault_id, page_cursor)?;
            if not_found {
                if first {
                    return Ok(VaultOps {
                        ops: Vec::new(),
                        head: None,
                        more: false,
                    });
                }
                return Err(SyncError::Io(
                    "pull: vault disappeared mid-pagination".into(),
                ));
            }
            first = false;
            pages += 1;
            total_bytes += page_bytes;
            if page_ops.is_empty() && next.is_some() {
                return Err(SyncError::Io(
                    "pull: next-cursor with an empty page (cursor never ends)".into(),
                ));
            }
            for op in &page_ops {
                let hash = op.hash().map_err(|_| SyncError::MalformedPayload)?;
                if !seen_ops.insert(hash) {
                    return Err(SyncError::Io(
                        "pull: the same op appeared twice within one pull".into(),
                    ));
                }
            }
            ops.extend(page_ops);
            match next {
                None => break,
                Some(hash) => {
                    // The relay's cursor is the (lamport, op_hash) position
                    // of the last row it sent, so next-cursor must equal the
                    // hash of the last op on this page. Anything else means
                    // the server is not making honest progress.
                    let last_hash = ops
                        .last()
                        .and_then(|op| op.hash().ok())
                        .ok_or(SyncError::MalformedPayload)?;
                    if last_hash != hash {
                        return Err(SyncError::Io(
                            "pull: next-cursor does not match the last op on the page".into(),
                        ));
                    }
                    if !seen_cursors.insert(hash) {
                        return Err(SyncError::Io(
                            "pull: next-cursor repeated (cursor loop)".into(),
                        ));
                    }
                    page_cursor = Some(hash);
                }
            }
        }
        let head = self.get_head(vault_id)?;
        Ok(VaultOps {
            ops,
            head,
            more: false,
        })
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
        self.note_server_time(&resp);

        match resp.status().as_u16() {
            200 => Ok(()),
            409 => Err(SyncError::ForkDetected),
            429 => Err(Self::rate_limited(&resp)),
            s => Err(SyncError::Io(format!("put_head: HTTP {s}"))),
        }
    }

    fn server_time(&self) -> Option<studge_core::crypto::signing::Timestamp> {
        self.last_server_time.clone()
    }

    fn push_accepted(&self) -> usize {
        self.last_push_accepted
    }
}

// Base64 and hex coding use studge_core::codec (the project's single codec).
