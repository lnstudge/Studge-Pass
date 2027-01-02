# Studge Pass threat model

> **Status:** Phase 1, 2026-11-05. This file is normative alongside
> `docs/SPEC.md`: every mitigation names the SPEC section that implements it, and
> every gap ends up in **Open risks** with an id (R-01xx) so later phases can
> close it or accept it explicitly.

## 1. How to read this

The security promise is narrow and testable: **the relay is treated as an
attacker, and it must not be able to read, modify, reorder, roll back or
substitute data without clients detecting it.** Everything below is either an
argument that a promise holds, or an honest statement of where it stops.

Each adversary section is a table of *asset at risk → attack → mitigation →
residual risk*. "Residual" is what remains after the mitigation, not something
the next section fixes. Residual risks are numbered and repeated in §13.

## 2. Assets

| Asset | Why it matters | Where it lives |
| --- | --- | --- |
| Vault plaintext (passwords, notes, URLs, TOTP seeds) | The whole point of the product | Encrypted on the relay; plaintext only in device memory while unlocked |
| Key material (MUK, AK, VK, IK, device keys) | Reading or forging anything | Device memory and OS keystore; wrapped copies on the relay |
| Secret Key and recovery kit | Unlocking without a device; recovery | Printed paper, OS keystore; never the relay |
| History integrity (nothing silently changed, reordered, dropped) | Trust in the vault | Signed op DAG + heads |
| Availability of the sync service | Multi-device use | Relay and transports |
| Metadata (who, when, how much) | Correlation, targeting | Relay (unavoidable, see R-0101) |
| User intent (what they meant to click or approve) | Phishing, clickjacking | Browser and OS UI surfaces |

## 3. Adversaries at a glance

| Id | Adversary | Capability assumed | In scope |
| --- | --- | --- | --- |
| A1 | Fully malicious relay | Reads, writes, reorders, withholds, forks, rolls back, colludes | Yes |
| A2 | Network attacker | Observes and modifies traffic, replays requests | Yes |
| A3 | Malicious sharee or removed member | Valid account, valid device keys, inside a shared vault | Yes |
| A4 | Malicious web page | Full control of a page the user visits | Yes |
| A5 | Thief with a locked device | Physical possession, offline attacks | Yes |
| A6 | Malware on an unlocked device | Code execution as the user while unlocked | **No**, by design (§9) |
| A7 | Supply-chain attacker | Compromised dependency, action or build | Yes |
| A8 | Hostile browser extension | Another extension with page access | Partly (§11) |

## 4. A1 — Fully malicious relay

The relay is the primary adversary. It stores every ciphertext, sees every
request, and can lie about anything it returns.

| Asset at risk | Attack | Mitigation (SPEC) | Residual |
| --- | --- | --- | --- |
| Vault plaintext, keys | Read stored data, dump the database | Everything is AEAD under client-held keys; the relay never receives a password, the Secret Key, the MUK, AK, VK, IK or plaintext (§3.2, §7.11) | None for confidentiality of stored data; metadata remains (R-0101) |
| Record integrity | Flip bytes, swap two fields, move a field to another item, replay an old record | AAD binds suite, account/vault id, item id, record type, field name and schema version (§5.3); any mismatch is a hard error (§5.8) | None |
| Op key labelling | Re-label an op with a different `key_id`, or strip it, to make clients open an op with the wrong key | `key_id` is part of the signed canonical bytes (§6.1a); changing it changes the op hash and breaks the signature (§6.3); a v2 op without `key_id` or a v1 op with one is refused as malformed | None |
| Vault history | Delete an op, reorder ops, splice two histories | Hash-chained DAG with signed ops (§6.2–6.3); missing parents are a hard error (§6.4) | Withholding is detectable but not preventable (R-0106) |
| Freshness | Serve an old head or an old op set (rollback) | Clients pin the last verified head and require descent (§6.9, checks 2–4) | A device with no pin yet is TOFU (R-0102) |
| Single view of history | Show two different valid histories (split view / equivocation) | Head pinning, fork detection, multi-device heads, key-transparency consistency proofs (§6.9, §9.3) | A single device talking to a single relay can be shown one consistent lie; the safety code is the cross-device check (R-0110) |
| Account substitution | Serve another account's record, swap identity keys | `account_id` in the AK AAD (§4.5); identity keys pinned and published in the transparency log (§9.3); safety codes (§9.4) | First contact before verification (R-0104) |
| Sharing | Substitute a member's public key and receive the wrapped vault key | Key transparency inclusion proofs + safety codes (§9.3–9.4) | Unverified first contact (R-0104) |
| Sessions | Steal or replay tokens | Tokens are 256 random bits, stored only as SHA-256, 24 h expiry, device-bound, revoked with the device (§7.3) | A token stolen in transit from a compromised TLS endpoint is usable until expiry |
| Availability | Delete data, refuse service | Offline-first clients; folder transport; self-hosting (§7.10) | Availability is the relay's to give (out of cryptographic scope) |

## 5. A2 — Network attacker

| Asset at risk | Attack | Mitigation (SPEC) | Residual |
| --- | --- | --- | --- |
| Session token | Read it from the wire, replay it | TLS for the HTTP transport; bearer token only in a header (§7.1); 24 h expiry and device binding (§7.3) | Traffic analysis; a TLS-terminating proxy sees metadata |
| Request/response integrity | Modify JSON or CBOR in flight, downgrade to plain HTTP | Every object is end-to-end authenticated (AEAD + signatures); correctness never depends on TLS (§3.1) | None for content integrity |
| Plaintext | Capture plaintext | No plaintext ever crosses the wire (§7.11) | None |
| Causality | Replay an old response | Ops are content-addressed; heads are pinned; duplicate `op_id` rejected (§7.4) | None |

## 6. A3 — Malicious sharee or removed member

| Asset at risk | Attack | Mitigation (SPEC) | Residual |
| --- | --- | --- | --- |
| Vault they were granted | Read everything, forever | They were granted the vault key; nothing can un-share what they already saw | R-0105 |
| Future vault data | Keep reading after removal | VK rotation on removal; every new op names the key that sealed it via `key_id` (§6.1a, §9.5), so ops written after the rotation open only with the new key | Old epochs stay readable to them (R-0105) |
| Membership | Add themselves back, invite others, escalate | Membership ops require an authorised device and are visible in history (§9.1); the owner can revoke devices (§4.8) | A member with write access can make changes within their rights; the history shows exactly what they did |
| Other members' keys | Read wrapped keys meant for others | Per-member HPKE wrapping with `member_id` in the info (§9.2) | None |
| Identity | Impersonate the owner in the key log | Log entries are signed by the identity key; a sharee does not have it (§9.3) | None |

## 7. A4 — Malicious web page

This is the adversary that attacks the *user*, not the cryptography: look-alike
domains, invisible overlays, fake fill prompts, fake WebAuthn requests.

| Asset at risk | Attack | Mitigation (SPEC / AGENTS.md rule 11) | Residual |
| --- | --- | --- | --- |
| Credentials | Trick the user into typing them into a look-alike page | The extension never types into a page on its own; fill requires an explicit user action on a page whose origin the browser reports; the UI shows the full origin, not a favicon | User approves a homograph domain; the UI shows punycode and the full ASCII origin to make that harder |
| Fill/save prompts | Render a fake prompt inside page-controlled DOM (the DEF CON 33 class) | All prompts live in extension-owned surfaces (popup, sidebar, in-page *browser* overlay that pages cannot style or move); nothing is injected as page DOM | See §12.2 |
| User intent | Overlay a transparent element so a click lands on “allow” | Extension UI is not part of the page's stacking context; the browser draws it; clicks on it cannot be intercepted by page CSS | None for extension-drawn UI |
| Passkeys | Fake WebAuthn request, origin confusion | WebAuthn RP IDs are enforced by the browser; the extension never proxies a page's assertion without the browser's origin binding | None at the protocol level |
| Session | Page reads the extension's storage or messages | Extension storage is origin-isolated; no `externally_connectable`; no page-accessible resources | A hostile *extension* is A8 |

## 8. A5 — Stolen locked device

| Asset at risk | Attack | Mitigation (SPEC) | Residual |
| --- | --- | --- | --- |
| Vault at rest | Read the disk, copy the profile | Vault data is ciphertext under AK-derived keys; the MUK is never stored (§4.3) | A weak master password plus a stolen Secret Key can be guessed offline (R-0108) |
| Secret Key | Extract it from the OS keystore | Stored in the platform keystore when available, protected by the OS lock; Argon2id still gates the MUK | OS-level extraction on a rooted/jailbroken device |
| Recovery kit | Photograph the printed sheet | Kit holds the Secret Key but not the password; both are needed | R-0109 |
| Unlock oracle | Repeated guesses against the device | Argon2id at 64 MiB / t=3 per attempt; OS-level rate limiting | Offline guessing if the ciphertext and Secret Key are both extracted (R-0108) |

## 9. A6 — Malware on an unlocked device (out of scope)

**Why out of scope.** While the vault is unlocked, the plaintext has to be in
the process's memory to be shown, copied and edited, and the keys have to be
usable. Any code running as the same user — a keylogger, a screen recorder, a
memory scraper, a malicious accessibility service — can read all of it. No
client-side design fixes that: the OS gives no trusted display or trusted input
path to an ordinary application. Pretending otherwise would be a security claim
this design cannot back.

What the design *does* do, and tests:

- zeroize keys on lock, on error and on drop (§11.4);
- never write plaintext to disk, swap files or logs;
- reveal one field at a time, with the clipboard cleared after a timeout;
- keep secrets out of crash reports and telemetry (there is no telemetry).

What would actually help is OS-level: secure boot, EDR, least-privilege user
accounts, hardware-backed keystores. That is a product boundary, stated plainly
in the UI rather than hidden.

## 10. A7 — Supply-chain attacker

| Asset at risk | Attack | Mitigation (SPEC / repo) | Residual |
| --- | --- | --- | --- |
| Build integrity | Malicious crate or npm postinstall script | Approved crypto crates only (§11.1); `ignore-scripts=true`; lockfiles committed; `cargo deny` (advisories, licences, bans, sources); `pnpm audit --audit-level high` | An approved crate can still be compromised upstream (R-0112) |
| CI | Hijacked action tag, over-privileged token | Every action pinned to a commit SHA; `permissions: contents: read`; no `pull_request_target`; policy tests enforce it | A compromised pinned SHA is still a compromise (R-0112) |
| Secrets | Committed key or token | gitleaks on every push/PR; manual staged-diff scan before every commit | Novel formats (R-0004) |
| Releases | Tampered binary | Builds from source; lockfiles; signed tags planned in Phase 15 | No reproducible builds yet |

## 11. A8 — Hostile browser extension

| Asset at risk | Attack | Mitigation | Residual |
| --- | --- | --- | --- |
| Page content, keystrokes | Another extension reads pages and passwords | Browser extension isolation; Studge requests minimal permissions; no page-accessible resources | A hostile extension with page access can still phish the user; we cannot detect it |
| Studge's own UI | Impersonate the Studge popup | The browser draws extension UI; a page cannot fake it, another extension cannot draw inside ours | User confusion between a fake *web page* and the real popup — addressed by the calm, origin-first UI |
| Clipboard | Read passwords copied by the user | Clipboard is OS-wide by design; auto-clear after a timeout; no background clipboard reads by Studge | The OS clipboard manager may retain history |

## 12. Attack-class mappings

### 12.1 ETH Zurich 2026 malicious-server classes

These are the four classes that paper names for password managers whose server
is honest-but-compromised-then-malicious. Each maps to a concrete control here.

| Class | How it works | Our mitigation | Residual |
| --- | --- | --- | --- |
| **Unauthenticated metadata and field swapping** | The server moves ciphertext between fields, items or records, or changes associated metadata the client does not authenticate | Every ciphertext carries AAD binding suite, scope id, item id, record type, field name and schema version (§5.3); ops are signed over their full header and payload hash (§6.2–6.3); a mismatch is a hard error (§5.8) | None for stored records |
| **Key substitution during sharing and org joining** | The server hands out its own public key as the contact's, receives the wrapped vault key, and decrypts | Key-transparency log with inclusion and consistency proofs (§9.3); safety codes compared out of band (§9.4); per-member `info` binding so a wrap cannot be replayed (§9.2) | Unverified first contact (R-0104) |
| **Legacy-crypto downgrade** | The server claims the client must use an older, weaker suite or KDF parameters | Exactly one suite, `v1`; unknown versions rejected (§11.2); `kdf.version` forward-only with hard minimums (§4.3, §11.3); no “compatibility mode” | None |
| **Rollback** | The server serves an older but internally valid state | Signed heads with `op_count`/`lamport_max` (§6.8); clients pin the last verified head and require every new head to descend from it (§6.9); a fresh device uses the bundle hint and is TOFU (R-0102) | R-0102 for a device with no pin |

### 12.2 DEF CON 33 DOM-based extension clickjacking

The attack: a page styles or overlays elements that an extension has injected
into the page's own DOM — for example with `opacity: 0`, `pointer-events`, or a
stacking-context trick — so that a click the user aims at the page activates an
extension control (a fill button, a “save password” prompt), or a look-alike
overlay sits where the extension's UI is expected.

| Requirement | Our control |
| --- | --- |
| Never render fill or save prompts inside page-controlled DOM | AGENTS.md rule 11. Prompts live in browser-drawn surfaces: the extension popup, the sidebar, or a browser-level overlay outside the page's document. Nothing the page can style is part of a security decision. |
| Take the origin from the browser, never from page data | `sender.origin`/`sender.tab.url` from the browser's message metadata; page-provided strings are display-only and never used for matching. |
| No silent fill | Filling requires an explicit user action in extension UI; there is no auto-fill on page load and no programmatic fill triggered by page script. |
| Passkeys | WebAuthn origin and RP ID binding is enforced by the browser; the extension never forwards a page's request without that binding. |
| Visual honesty | The prompt shows the full ASCII origin (punycode where relevant), not a favicon fetched from the site (AGENTS.md privacy rule). |

Residual: a page can still present a convincing *web* login form; that is
phishing (A4), mitigated by the origin display and user education, not by DOM
isolation.

## 13. Open risks

Ids are stable; later phases close them by referencing the id in a commit and
moving the status. Severity is about impact × likelihood for a real user, not
about how interesting the bug is.

| Id | Risk | Severity | Status | Mitigation / what closes it |
| --- | --- | --- | --- | --- |
| R-0001 | CodeQL code scanning skipped while the repository is private (no GHAS) | medium | Open (#23) | Make the repo public or enable GHAS |
| R-0002 | Link targets in `status.json` are trusted from the repository | low | Accepted | Reviewed in every PR; revisit if the file becomes writable by anything else |
| R-0003 | Preview dev server needs `style-src 'unsafe-inline'` for Vite HMR | low | Accepted | Loopback only, no third-party data; must not be copied into product UI |
| R-0004 | gitleaks can miss novel secret formats | low | Accepted | Manual staged-diff scan before every commit |
| R-0005 | `minimatch` advisory in dev-only ESLint tooling | low | Accepted | CI fails on high/critical; Dependabot tracks the fix |
| R-0101 | The relay learns metadata: ids, ciphertext sizes, op counts, timing, IP | low | Accepted | Padding and cover traffic are out of scope for v1; self-hosting removes the third party |
| R-0102 | A device with no pinned head can be rolled back before its first verification (TOFU) | medium | Accepted | Head pins in the key bundle (§4.5) narrow the window; a second device or a safety-code check closes it. Phase 5 tests the exact behaviour |
| R-0103 | A cloned VM snapshot or broken RNG could repeat a 24-byte nonce | low | Accepted | `OsRng` only, no software fallback; nonce reuse under XChaCha20-Poly1305 is catastrophic but requires an RNG failure the OS should prevent |
| R-0104 | Key substitution on first contact before a safety code is verified | medium | Accepted | Safety codes (§9.4) and transparency proofs (§9.3); the first contact is explicitly marked unverified in the UI |
| R-0105 | A removed member keeps history they already saw; rotation only protects future data | medium | Accepted by design | Stated in the UI at removal time; the alternative (re-encrypting all history per member) is not affordable |
| R-0106 | A malicious relay can withhold ops — or freeze a vault by serving the pinned head forever; clients detect a gap but cannot obtain missing data | low | Accepted | Missing-parent error (§6.4) catches withholding; freeze is indistinguishable from “no changes” without a second channel (a second device or the folder transport), documented in §6.9 |
| R-0107 | Device revocation is time-based: the client check compares the op's `created_at` with `revoked_at`, so a stolen device with a dishonest relay can add ops backdated before the revocation — unbounded since the relay's past `created_at` limit was removed (2026-12-24). Backdated ops can change a login's URL or password on every device. | **high** (raised from medium, 2026-12-24, founder decision: a dishonest relay is assumed, so a stolen device is the only other condition — and that is exactly what removal is for) | **Open — control REQUIRED before real users** (not an accepted residual) | Revoke from another device immediately; history shows what happened. No ±5 min client rule exists in the verify path (the old text cited one). REQUIRED before real users: a client-side control — a signed revocation record pinning the last accepted ops of the removed device, so its later ops are refused regardless of `created_at` and shown to the user — designed with S5/S9 (device removal must not ship without it). S2 adds the honest-case mitigation: an op this device already verified and accepted is never re-judged by revocation time (C.6). Behaviour documented by `a_backdated_op_from_a_revoked_device_still_verifies` |
| R-0108 | A weak master password plus a stolen Secret Key allows offline guessing | medium | Accepted | Argon2id 64 MiB/t=3/p=1, zxcvbn warnings, and the Secret Key requirement; password policy is a product decision in Phase 7 |
| R-0109 | The printed recovery kit can be photographed or stolen | medium | Accepted | It holds the Secret Key but not the password; both are required to unlock |
| R-0110 | The key-transparency log is run by the same untrusted relay, so a split view or withholding is possible | medium | Mitigated (Phase 11) | Append-only RFC 6962 log with STHs signed by a relay log key pinned in clients; inclusion + consistency proofs on every lookup; STH pinned in the encrypted bundle with rollback refusal; devices cross-check via the bundle; safety codes as the out-of-band check (D-1105). Withholding remains detectable-but-unpreventable (DoS only) |
| R-0111 | The 72-hour recovery window is enforced by the relay, which could shorten it | low | Mitigated (Phase 12a) | `GET /v1/recovery/pending` checked on unlock and every sync with a blocking banner + Cancel, signed cancellations honoured, post-recovery blocking alert on old devices (SPEC §10.3/§10.11); desktop/extension banner UI lands in Phase 12b. Residual R-1202: a malicious relay can still release early or hide the request — detectable, not preventable |
| R-0112 | An approved crate or a pinned action SHA can still be compromised upstream | medium | Accepted | `cargo deny`, `cargo audit`, Dependabot, pinned SHAs, review of every diff; no auto-merge |
| R-0113 | A “view only” sharee could publish ops (v1 was write-or-nothing) | medium | Mitigated (Phase 11) | Owner-signed capabilities with roles owner/editor/viewer (D-1102, SPEC §9.1); clients reject content ops from viewers and non-owner-signed membership/rotation ops; plain statement kept: a viewer still holds the VK and can read everything — honest clients refuse viewer writes (R-1104 test `viewer_write_rejected`) |
| R-0114 | A malicious member can name an extra field with a look-alike label (for example a Cyrillic “о” in “password”) to phish another member | low | Open | Clients render labels from item templates and quote unknown field names (§5.6); a test in Phase 3 covers the rendering rule |
| R-0115 | An attacker can talk the owner into approving *their* device during enrolment; the possession proof does not stop social engineering | medium | Open | Enrolment UI must show device name, platform and key fingerprint, and require an explicit confirmation on the already-trusted device (§4.7); Phase 7/8 implement and test it |
| R-0116 | Vault-key wrapping was X25519-only | low | Closed (Phase 11) | Share-wraps now use X-Wing (X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem-06) via hpke 0.15.1 / x-wing 0.1.1, suite id `v1-xw-d06` bound to the draft, KAT-pinned to the draft vectors (D-1101) |
| R-0117 | The `test-vectors` feature exposes fixed-nonce sealing; enabling it in a release build would weaken nonce handling | low | Accepted | The feature is documented test-only, `seal` has no nonce parameter, and CI enables it only in a dedicated test step |
| R-0118 | The Secret Key check character is 5 bits: a typo that stays inside the alphabet has a 1-in-32 chance of passing and then surfaces as a wrong MUK | low | Accepted | The failure is safe (no data loss, the recovery flow aborts with a clear error); a longer check would cost another printed character |
| R-0119 | HPKE base mode gives no sender authentication; anyone holding a public key can seal to it | low | Accepted | Correct for wrapping a vault key to a member — the recipient does not need to know who wrapped it. Phase 11 must not present it as authentication |
| R-0120 | Vault member removal does not revoke the member's device: an op written by a removed member AFTER the removal (honestly dated, sealed with the old vault key the member still holds) still verifies and decrypts for the remaining members — vault membership and account device revocation are separate, and old keys stay readable by design (K2) | **high** | **Open — control REQUIRED before member removal ships** (K6 probe, 2026-12-28) | Documented by `k6_probe_a_removed_members_post_removal_op_still_verifies_and_opens_today` (core/src/share/ops.rs): the post-removal op enters the owner's DAG and opens with the old key. The fix is the same signed revocation record as R-0107 (naming the removed device's last accepted ops; all other ops from that device refused whatever their date, and shown to the user), designed with S5/S9. Until it lands, member removal stays OFF (K8) — the public removal entries answer "not available yet". Design proposal for everything required before removal is turned on: `docs/proposals/member-removal.md` (2026-12-29) |
| R-0301 | A plaintext CSV or JSON export opened in a spreadsheet can execute a value: a password beginning with `=`, `+`, `-` or `@` is a formula (CSV injection). Our own importer reads raw CSV, so silently prefixing cells would corrupt round-trips | medium | Open | Export is opt-in, labelled `PLAINTEXT` and documented; a later export format that cannot execute (or an explicit “safe for spreadsheets” mode) closes it. Tracked as a follow-up issue |
| R-0302 | The KeePass XML importer ignores elements it does not recognise, so a foreign extension field is dropped rather than reported | low | Accepted | Only the KeePass 2.x element set is read and an unknown element is never turned into a field name (which would be R-0114); a dropped custom extension is the safer failure |
| R-0303 | A vault containing an op kind this build does not implement (`move`, `membership`, `key_rotation`) cannot be materialised at all | low | Accepted by design | Fail-closed: refusing the whole history beats silently ignoring an access-control or key-rotation op (D-0305). Phase 11 introduces the kinds with their payloads |
| R-0304 | The local SQLite file holds no plaintext, but its size, row counts and file times reveal how many items and ops a vault has | low | Accepted | The same metadata class as R-0101, on a device the attacker already had to access; nothing readable is stored (tested) |
| R-0305 | An importer that assembles a value piecewise (for example one that overwrites the field on every XML text event) silently truncates or rewrites it — a data-loss bug that looks like a successful import. Found in the PR #41 review: `<Value>p&lt;a&amp;s&gt;s"1</Value>` imported as `1` | medium | Fixed | Importers must be byte-exact and round-trip tested: KeePass XML values are accumulated (text + resolved entity references) and committed when the element closes, and export→import round-trip tests exist for the KeePass XML, JSON and CSV paths; every future importer ships with one too. Finding filed as issue #42 |

## 14. Phase 1 self-attack review (design level)

Attacking the document rather than a running system: for each vector, either a
named clause blocks it, or it is a recorded risk that later phases must close.

| # | Attack on the design | Where it lands | Verdict |
| --- | --- | --- | --- |
| 1 | Swap ciphertext between two fields of the same item | AAD carries `field_name` (§5.3) | Blocked |
| 2 | Move a field to another item that has the same field name | AAD carries `item_id` (§5.3) | Blocked |
| 3 | Copy an op into another vault | `vault_id` is signed and inside the AAD (§6.1–6.3) | Blocked |
| 4 | Modify an op and re-sign it | Requires the device's Ed25519 key (§6.3) | Blocked |
| 5 | Inflate the Lamport clock to win a conflict | `lamport = 1 + max(parents)` is mandatory (§6.5); a *member* can still win last-writer-wins by chaining ops they are allowed to make (§9.1) | Partly — R-0113 context |
| 6 | Serve an older head (rollback) | Descent from the pinned head is mandatory (§6.9) | Blocked, except first sync (R-0102) |
| 7 | Freeze: serve the pinned head forever while newer ops exist | Indistinguishable from “no changes” without a second channel (§6.9) | R-0106 |
| 8 | Truncate the tail of history | Head descent plus `op_count`/`lamport_max` counters (§6.9 checks 2–4), enforced in `check_head_update` and tested by `a_rollback_is_detected`, `counters_may_not_regress`, `a_head_naming_an_unknown_op_fails` (core/src/oplog/head.rs) and `rollback_is_rejected` (core/src/sync/engine.rs) | Blocked once a head is pinned; the first sync is trust-on-first-use (R-0102), as row 6 |
| 9 | Substitute a contact's public key during sharing | Transparency log + safety codes (§9.3–9.4) | Blocked after verification (R-0104) |
| 10 | Replay a recovery or emergency grant | Context binding via HPKE `info` and `key_epoch` (§9.2, §10.4) | Blocked; the relay can still shorten the wait (R-0111) |
| 11 | Brute-force the password from a stolen relay database | Needs the Secret Key to form the MUK (§4.3) | Blocked; kit theft changes that (R-0108) |
| 12 | Smuggle a non-canonical CBOR encoding past a signature check | Strict deterministic parsing and hashing (§1.4, §6.2) | Blocked |
| 13 | Spoof a field label in a shared vault with a look-alike name | Template labels, quoted unknown names (§5.6) | R-0114 |
| 14 | Talk the owner into approving the attacker's device | Possession proof only proves key possession, not intent (§4.7) | R-0115 |
| 15 | A “view only” sharee publishes ops | No read-only roles in v1 (§9.1) | R-0113 / D-0117 |

## 15. Appendix — Phase 0 self-attack review (historical)
Recorded during Phase 0 against the repository, CI and the preview dashboard.
Full detail and test names: `docs/PROGRESS.md` (Phase 0) and the Phase 0 PR.

| # | Vector | Control | Status |
| --- | --- | --- | --- |
| 1 | Stored XSS through `status.json` | `textContent`-only rendering, ESLint sink bans, static-scan tests, CSP without `unsafe-eval` | Blocked |
| 2 | Screenshot path traversal / other origins | Schema pattern + `screenshotUrl()` allowlist + existence check | Blocked |
| 3 | npm install-script RCE | `ignore-scripts=true`, policy test | Blocked |
| 4 | Hijacked action tag | Every `uses:` pinned to a 40-char SHA, policy test | Blocked |
| 5 | `pull_request_target` / write-token escalation | No target, `contents: read`, policy tests | Blocked |
| 6 | Committed secret | gitleaks on every push/PR + manual diff scan | Blocked (one false positive triaged) |
| 7 | Vulnerable or yanked crate | `cargo deny` (advisories, yanked), weekly `cargo audit` | Blocked |
| 8 | Licence contamination | `cargo deny` licence allowlist | Blocked |
| 9 | LAN exposure of relay/dashboard | Constant `127.0.0.1` binds, tests | Blocked |
| 10 | `unwrap`/`expect`/`panic!` on future input paths | Production-source scan test + clippy `-D warnings` | Blocked |
| 11 | Hostile link in `status.json` | PR review | R-0002 (accepted) |
| 12 | Reading files outside `docs/` via the dev server | `server.fs.allow` limited to the repo, loopback only | R-0003 (accepted) |
| 13 | `pnpm shot` pointed at a hostile page | Helper only renders and screenshots; no credentials | Accepted |
| 14 | Secret format gitleaks does not know | Manual diff review | R-0004 (accepted) |
| 15 | High-severity npm advisory | `pnpm audit --audit-level high` in CI | Blocked (moderate tracked as R-0005) |

## 16. Phase 2 self-attack review (crypto module)

Attacking `core/src/crypto` the way a malicious relay or a malicious member
would. Every "blocked" row names the test that fails if the protection is
removed; the rest are the three new risks above.

| # | Attack | Where it lands | Verdict |
| --- | --- | --- | --- |
| 1 | Flip any byte of the ciphertext | AEAD tag (`tamper::flipping_any_ciphertext_byte_fails`) | Blocked |
| 2 | Flip any byte of the 16-byte tag | AEAD tag (`flipping_any_tag_byte_fails`) | Blocked |
| 3 | Flip any byte of the nonce | AEAD tag (`flipping_any_nonce_byte_fails`) | Blocked |
| 4 | Truncate the ciphertext | Length check + tag (`truncating_the_ciphertext_fails`) | Blocked |
| 5 | Open a password field as the username field | AAD field name (`swapping_two_fields_of_the_same_item_fails`) | Blocked |
| 6 | Move a field to another item, vault or record type | AAD (`changing_any_aad_field_fails`) | Blocked |
| 7 | Open with the wrong key | AEAD (`wrong_key_fails`, property `a_wrong_key_never_opens`) | Blocked |
| 8 | Claim an older or unknown suite | Suite check (`unknown_suite_fails_at_parse`) | Blocked |
| 9 | Smuggle non-canonical CBOR past the parser | Strict re-encode (`non_canonical_envelope_fails_at_parse`, `strict_parser_rejects_non_canonical_maps`) | Blocked |
| 10 | Move a wrapped vault key to another vault or account | AAD + per-object salt (`wrapping_a_key_into_another_slot_fails`) | Blocked |
| 11 | Type the Secret Key with one wrong character | 5-bit checksum (`rejects_a_bad_checksum`); padding (`rejects_set_padding_bits`) | Blocked, with a 1-in-32 escape (R-0118) |
| 12 | Downgrade the KDF parameters recorded with an account | `derive_muk` minimums (`rejects_weak_parameters_and_unknown_versions`) | Blocked |
| 13 | Present a certificate for another account, in the future, or after revocation | Signing checks (`certificate_rejects_wrong_identity_account_and_time`, `certificate_respects_revocation_cutoff`) | Blocked |
| 14 | Open an HPKE seal with another recipient, info or AAD; tamper `enc` or `ct` | HPKE binding (`wrong_recipient_fails`, `wrong_info_or_aad_fails`, `tampered_enc_or_ciphertext_fails`) | Blocked |
| 15 | Read a secret out of a `Debug` print | Manual redaction on every key type (`debug_redacts_every_key_type`, `debug_never_prints_the_key`) | Blocked |
| 16 | Use fixed-nonce sealing in a release build | Opt-in feature only, `seal` always random (D-0203) | R-0117 |
| 17 | Forge a Secret Key typo into a working key | 5-bit check character | R-0118 |
| 18 | Treat HPKE sealing as proof of who sent it | Base mode has no sender auth | R-0119 |

## 17. Phase 3 self-attack review (vault, op log, storage, import/export)

Attacking the phase the way a malicious relay, a malicious member and a hostile
file would. Each "blocked" row names the test that fails if the protection is
removed; the rest are the four new risks above.

| # | Attack | Where it lands | Verdict |
| --- | --- | --- | --- |
| 1 | Edit a stored op payload and let the relay serve it | The payload is inside the signed op, so the hash changes (`oplog::materialise::tests::editing_the_payload_breaks_the_signature`) | Blocked |
| 2 | Publish a valid ciphertext under another item id (a malicious member with the vault key) | AAD binds vault and item (`a_tampered_payload_fails_materialisation`) | Blocked |
| 3 | Drop an op from the middle of the history | Missing parent is a hard error (`a_dropped_parent_is_a_hard_error`) | Blocked |
| 4 | Reorder ops or inflate the Lamport clock to win a conflict | `lamport = 1 + max(parents)` is enforced on insert (`rejects_a_wrong_lamport_clock`) | Blocked |
| 5 | Reuse an `op_id` with different content | Duplicate id with a different hash is refused (`rejects_a_replayed_op_id_with_new_content`) | Blocked |
| 6 | Serve an older head (rollback) | Descent from the pinned head is required (`a_rollback_is_detected`) | Blocked, except a device with no pin (R-0102) |
| 7 | Show two valid histories for one vault (fork) | Same counters and no descent is a fork (`a_fork_is_detected`) | Blocked |
| 8 | Sign ops with a revoked device | The registry refuses anything at or after `revoked_at` (`an_op_from_a_revoked_device_is_rejected`, `a_certified_device_is_usable_before_its_revocation`) | Blocked at/after `revoked_at`; ops backdated before it still verify (R-0107) |
| 9 | Present a head signed by an uncertified device | Device key lookup before signature (`a_head_from_an_unknown_device_fails`) | Blocked |
| 10 | Inject a look-alike field name into an item (R-0114) | Field names are validated against the template on build and on parse (`rejects_unknown_and_look_alike_field_names`) | Blocked |
| 11 | Make a change disappear from the history | Losing ops stay in the DAG; the winner is only a display choice (`the_higher_lamport_wins_a_conflict`, `the_higher_device_id_breaks_a_lamport_tie`) | Blocked |
| 12 | Read plaintext from the local database of a locked device | The store has no plaintext column; a test greps the database file (`the_database_file_contains_no_plaintext`) | Blocked |
| 13 | Read plaintext from a `.studgevault` backup | Every record in it is already ciphertext (`the_file_contains_no_plaintext`) | Blocked |
| 14 | Swap two key-bundle entries, or drop one | Each entry has its own AAD (`every_bundle_entry_is_bound_to_its_name`, `a_dropped_entry_is_rejected`) | Blocked |
| 15 | Downgrade the KDF parameters recorded with an account | `derive_muk` refuses anything below the floor (`a_downgraded_kdf_is_rejected_at_unlock`) | Blocked |
| 16 | XML external entity, entity expansion or a deeply nested document in a KeePass import | DOCTYPE/entity/PI refused, depth capped at 64, value at 1 MiB (`rejects_doctype_and_entities`, `refuses_deep_nesting`) | Blocked |
| 17 | Memory bomb: a huge CSV, JSON or XML file | Size, row, column, depth and item caps (`check_input_size`, reader limits) | Blocked |
| 18 | Smuggle a non-canonical CBOR op past the parser | Strict re-encode and compare (`rejects_non_canonical_or_unknown_keys`) | Blocked |
| 19 | Executable value in a plaintext CSV opened in a spreadsheet | Nothing in core prevents it | R-0301 |
| 20 | Unsupported op kind used to smuggle an ACL change | Rejected with `UnsupportedOpKind` (D-0305) | R-0303 |
| 21 | An XML entity reference splits a value so the last piece wins (found in review: `p&lt;a&amp;s&gt;s"1` imported as `1`) | Values accumulate across `Text` and `GeneralRef` events and commit on the element close; round trips are byte-exact (`entity_references_no_longer_truncate_values`, `keepass_export_import_round_trip_is_byte_exact`) | Blocked (was R-0305, now fixed) |

## 18. Phase 4 self-attack review (relay server)

Attacking the relay as a malicious client and as a malicious relay operator.
Each "Blocked" row names the test that verifies it.

| # | Vector | Attacker | Mitigation | Verdict |
| --- | --- | --- | --- | --- |
| 1 | Send a `POST /v1/login/finish` before doing `POST /v1/login/start`, or replay a finalization | Malicious client | `take_login_state` is atomic DELETE-RETURNING; a replayed or orphaned finalization finds no state and returns 401 (`logout_and_token_revocation`, integration test) | Blocked |
| 2 | Brute-force passwords from different IPs to avoid per-account limits | Malicious client | Per-IP rate limit (60/hour) is enforced independently from per-account limit (10/hour); both fire (`state::tests::rate_counters_refuse_after_the_limit`) | Blocked, residual R-0401 (no lockout email) |
| 3 | Register with a fake `account_id` and certificate pointing to a different identity key, to impersonate another account | Malicious client | `register/finish` verifies the certificate against `identity_keys.ed25519` from the same request; a mismatch is 400 (`the_account_record_rejects_every_wrong_field`) | Blocked |
| 4 | Push ops to another account's vault (`account_id A` with `vault_id` of `account_id B`) | Malicious client | Vault ownership is checked before every op; a missing or foreign vault is 404, indistinguishable (`another_accounts_vault_is_404`) | Blocked |
| 5 | Send a `PUT /v1/vaults/:id/head` with `If-Match: *` to overwrite an existing head silently | Malicious client | `*` is only accepted when no head row exists; an existing head with a non-matching hash is 409 (`head_compare_and_swap_conflict`) | Blocked |
| 6 | Inject a token in a query string or URL to capture it in server logs | Malicious client | Bearer token is only accepted in the `Authorization` header; the relay never logs headers (SPEC §7.8); query string tokens are not parsed | Blocked |
| 7 | Submit an op with a `created_at` in the past to slip under revocation cut-offs | Malicious client (stolen device) with a dishonest relay | **Corrected 2026-12-24 (sync S1 review):** the relay's past `created_at` limit was removed so existing vaults and long-offline devices can upload old ops. Client verification compares the op's `created_at` with the device's `revoked_at` (`DeviceRegistry::key_at`) — an op backdated before the revocation still verifies, no matter how far back it is dated (`a_backdated_op_from_a_revoked_device_still_verifies`). An honest relay blocks the revoked device's session, but a stolen device together with a dishonest relay can add backdated ops, and no time limit bounds this any more. **REQUIRED before real users:** a client-side control — e.g. a revocation record that pins the last accepted head of the revoked device, so its later ops are refused regardless of `created_at` — designed with S5/S9, not built in S1. Residual R-0107 (**high**, Open — control REQUIRED before real users) | Open; client-side control REQUIRED before real users |
| 8 | Submit an op with a future `created_at` to survive a later revocation | Malicious client (stolen device) with a dishonest relay | **Corrected 2026-12-27 (sync A5):** the previous note said SPEC §4.7/§6.11 describe a ±5 min client skew rule that the code does not enforce. That was true before S2-B.1 and is no longer — the SPEC was amended to match the code, deliberately: enforcing a local-clock check would let one device with a fast clock make every other device reject its ops and everything built on them. SPEC §4.7/§6.11 now state that `created_at` on ops and heads is **advisory** (a client never rejects, delays or reorders an object because of its date), that the 5-minute check applies only when a device approves a NEW certificate, and that the relay keeps its own 24 h future sanity limit (§7.6, `parse_ops`). Code and SPEC agree; no unenforced check remains. The residual risk is R-0107 (row 7): an op accepted before its device was removed stays valid on the devices that accepted it (S2-C.6 acceptance marks), and backdated ops from a stolen device verify — the signed revocation-record control (naming the removed device's last accepted ops) is REQUIRED before device removal ships and before real users | Open — R-0107 (**high**, control REQUIRED before real users) |
| 9 | Replay a valid `op_id` with different bytes to corrupt a vault | Malicious client | `op_hash_for_id` compares hashes; different bytes for the same `op_id` is 409 (`idempotent_op_push_is_accepted`) | Blocked |
| 10 | Send a non-canonical CBOR op body to exploit a differential parser | Malicious client | `StoredOp::from_cbor` uses a strict re-encode check; any deviation is 400 | Blocked |
| 11 | Serve a stale (old) head to a client to roll back its view | Malicious relay operator | A client that pins its last verified head detects rollback via `check_head_update` (§6.9); recorded as R-0106 | Partially blocked (requires client enforcement; relay side cannot prevent it) |
| 12 | Serve a subset of ops (withhold some) to hide an edit | Malicious relay operator | Missing parents are detected by the client on the next sync; the relay cannot make a missing parent invisible | Blocked at client layer |
| 13 | Delete the OPAQUE password file and reset a user's credential | Malicious relay operator | The relay controls the OPAQUE file; clients have no way to detect this without out-of-band notification | R-0403 (open) |
| 14 | Forge the account record to change `identity_keys.ed25519` and revoke all devices | Malicious relay operator | New devices verify the certificate chain; a forged key would fail certificate verification on any future `POST /v1/devices`. Existing sessions still work until they expire or are revoked | R-0404 (open, low — requires relay to simultaneously forge and the user to notice) |

### New risks recorded

| Risk | Severity | Status |
| --- | --- | --- |
| R-0401 — No email notification on account lockout (2.2.3) | low | Open — Phase 8 |
| R-0402 — No sliding inactivity timeout; 24-hour hard expiry only (D-0112) | low | Accepted |
| R-0403 — A malicious relay operator can delete the OPAQUE password file, forcing re-registration or account abandonment | medium | Open — Phase 13 (OPAQUE credential transparency) |
| R-0404 — A malicious relay operator can serve a forged account record with a different identity key; new device enrolments would fail, but existing sessions continue | low | Mitigated — Phase 11 (key transparency, D-1105) | KT log entries signed by the identity key; clients require the KT entry's ed25519 to equal the pinned account-record key, verify inclusion + consistency proofs, and pin the STH in the encrypted bundle; harness test `key_substitution_in_kt_is_detected` (test-harness/tests/sharing_attacks.rs) |
| R-0405 — `crypto-bigint v0.5.5` (transitive via `opaque-ke v4.0.1`) has a timing side-channel in big-integer arithmetic (RUSTSEC-2026-0387). Not a plaintext-exposure flaw. For our ristretto255 suite the hot cryptographic paths go through `curve25519-dalek`, not `crypto-bigint`; see D-0402. Ignored in `deny.toml` with justification. | low | Open — upgrade when opaque-ke ships fix |

## 19. Phase 5 self-attack review (sync engine and evil-relay harness)

Attacking the sync engine as a malicious relay that controls the bytes returned
from `pull`.  Every row names the test in `test-harness/tests/evil_relay_tests.rs`
that verifies the claim.

| # | Vector | Attacker | Transport-layer behaviour | Detection mechanism | Test | Verdict |
|---|---|---|---|---|---|---|
| 1 | Rollback the head to a previous snapshot after new ops exist | Malicious relay | Serve an old (signed) `VaultHead` with all ops | `check_head_update` detects the rollback (new head is an ancestor of pinned) | `evil_relay_rollback_is_detected` | **Blocked** |
| 2 | Ghost tip: head references an op hash the client has never seen | Malicious relay | Return honest ops + head pointing to `0xEE…EE` | Engine checks every tip in the head against the staged DAG | `evil_relay_ghost_head_entry_is_detected` | **Blocked** |
| 3 | Reorder ops (children before parents) | Malicious relay | Reverse the op list | DAG `add` rejects an op whose parent is not yet in the DAG → `MissingParent` | `evil_relay_reordered_ops_cause_missing_parent` | **Blocked** |
| 4 | Drop all ops but return the honest head | Malicious relay | Return empty op list + current head | Head references ops we don't have → `HeadReferencesUnknownOp` | `evil_relay_drop_ops_is_detected` | **Blocked** |
| 5 | Truncate op list (return only first n ops) | Malicious relay | Return ops[0..n] + honest head | Head references ops beyond n → `HeadReferencesUnknownOp` | `evil_relay_truncate_ops_is_detected` | **Blocked** |
| 6 | Swap the CBOR bytes of two ops | Malicious relay | ops[0] ← raw(op[1]), ops[1] ← raw(op[0]) | CBOR re-encode check: op_id / vault_id fields disagree with body → `MalformedPayload`; or child arrives before parent → `MissingParent` | `evil_relay_swapped_ciphertext_is_detected` | **Blocked** |
| 7 | Flip a bit in an op's payload (AEAD ciphertext) | Malicious relay | Flip a byte near end of raw CBOR | Re-encode check detects modified bytes → `MalformedPayload`; or AEAD decryption fails | `evil_relay_flipped_bit_is_detected` | **Blocked** |
| 8 | Strip the Ed25519 signature (zero all 64 sig bytes) | Malicious relay | Zero sig bytes in raw CBOR | Re-encode check catches the discrepancy, or `verify()` fails on the zeroed sig | `evil_relay_stripped_signature_is_detected` | **Blocked** |
| 9 | Substitute device certificate (flip head sig byte) | Malicious relay | Flip byte 40 in the head's raw CBOR (inside the Ed25519 signature) | `VaultHead::verify()` fails → `OpVerificationFailed` | `evil_relay_substitute_device_cert_is_detected` | **Blocked** |
| 10 | Replace vault_id in op bodies (cross-vault substitution) | Malicious relay | Replace 16-byte vault_id in raw CBOR of every op | Re-encode check: vault_id in AAD disagrees with body bytes → `MalformedPayload` | `evil_relay_wrong_vault_id_is_detected` | **Blocked** |
| 11 | Downgrade the suite id (`v1` → `v0`) in the head | Malicious relay | Replace CBOR text `"v1"` with `"v0"` in head bytes | `VaultHead::from_cbor` rejects unknown suite → `MalformedPayload` | `evil_relay_downgrade_suite_is_detected` | **Blocked** |
| 12 | Replay an old op (append it again after the stream) | Malicious relay | Append ops[0] again at the end of the op list | DAG `add` is idempotent: duplicate hash is silently ignored; client state unchanged | `evil_relay_replay_old_op_is_harmless` | **Harmless** (idempotent) |
| 13 | Withhold the head when a pin exists | Malicious relay | Return `None` head after client has a pin | Engine detects no-head-with-pin as a rollback → `RollbackDetected` | `evil_relay_withheld_head_is_detected` | **Blocked** |
| 14 | Withhold a subset of ops from one device to cause a fork | Malicious relay | Return ops[0..k] only + honest head | Missing parents → `MissingParent`; head references unknown ops → `HeadReferencesUnknownOp` | `evil_relay_truncate_ops_is_detected` | **Blocked** |
| 15 | ForkHead: head references ghost op hash | Malicious relay | Return honest ops + a head whose first tip is a ghost hash | Engine checks all tips against staged DAG → `HeadReferencesUnknownOp` | `evil_relay_fork_head_is_detected` | **Blocked** |
| 16 | Staged ops discarded on bad head (DAG atomicity) | Malicious relay | Inject a valid-sig op with unknown parent, plus a head pointing to it | Staged DAG rejects the op at step 2 (MissingParent); committed DAG unchanged | `fork_in_staged_ops_leaves_dag_unchanged` | **Blocked** |
| 17 | Push failure loses pending ops | n/a (I/O error) | `transport.push()` returns `Io` error | Engine restores `pending` queue before returning the error | `pending_ops_restored_on_push_failure` | **Fixed** |
| 18 | TOFU vault accepted without second-device confirmation | Malicious relay (or logic bug) | First sync pins the head but `is_tofu` stays true until `confirm_head()` | UI must call `confirm_head()` after verification; engine never auto-clears | `is_tofu_true_until_confirm_head_is_called` | **Fixed** |

### Phase 5 Review Fixes (2026-11-15)

The following bugs were found in the PR review and fixed before merge:

| Fix | Description | Named test |
|---|---|---|
| Fix 1 | `pub use folder::FolderTransport` in mod.rs was unconditional, breaking the wasm build | (build check) |
| Fix 2 | `FolderTransport` / `HttpRelayTransport` moved to `studge-sync-transports`; `reqwest` removed from core; `sync()` takes `now: Timestamp` parameter | (build check + all tests) |
| Fix 3a | Pending ops were drained before `transport.push()` and lost on `Io` error | `pending_ops_restored_on_push_failure` |
| Fix 3b | Withheld head (None) was silently accepted when a pin exists | `withheld_head_is_detected_when_pin_exists`, `evil_relay_withheld_head_is_detected` |
| Fix 3c | Pulled ops merged into the committed DAG before head checks | `fork_in_staged_ops_leaves_dag_unchanged` |
| Fix 3d | TOFU flag cleared on first sync instead of requiring `confirm_head()` | `is_tofu_true_until_confirm_head_is_called` |
| Fix 3e | Pull cursor used only the first DAG head, missing concurrent branches | `sync_with_two_concurrent_heads_fetches_all_ops` |
| Fix 4 | `ForkHead`, `DropOps`, `WrongVaultId` had no named evil-relay tests | `evil_relay_fork_head_is_detected`, `evil_relay_drop_ops_is_detected`, `evil_relay_wrong_vault_id_is_detected` |
| Fix 5 | D-0501 incorrectly said "Approved by founder" | `docs/DECISIONS.md` updated to "Status: Proposed" |

### Risks

| Risk | Severity | Status |
|---|---|---|
| R-0501 — A malicious relay that withholds ops indefinitely can delay convergence, but cannot forge or corrupt data; a future Phase 13 pull-proof mechanism is the mitigation | low | Open — Phase 13 |
| R-0502 — `FolderTransport` conflicted-copy files accumulate on disk if two writers collide; the engine tolerates them but disk quota can fill | low | Accepted (no production use until Phase 9) |
| R-0503 — `HttpRelayTransport` does not retry on transient network errors; the engine retries on the next sync cycle, which may be minutes later | low | Accepted (offline-first design handles this) |

### Phase 6 security fixes (relay hardening, 2026-11-15)

| Id | Risk | Severity | Status | Mitigation / what closes it |
| --- | --- | --- | --- | --- |
| R-0601 | Cross-account vault access: a vault id must be globally owned; otherwise account B can push one op to account A's vault and then read/inject into its stream | high | Fixed | Vault ids globally unique; push refuses foreign owner with 404; every op query scoped to (account_id, vault_id); migration 0003; tests cross_account_* |
| R-0602 | Vaults-per-account quota not enforced (SPEC §7.7): an attacker can create unbounded vaults | medium | Fixed | 100-vault cap with 413/quota_exceeded; checked before claim_vault |
| R-0603 | Rate-limit audit rows never expire and keys include client-chosen identities, allowing table growth and key injection | medium | Fixed | Old buckets purged and table cap run in the 10-minute sweeper (off the request path) and only evict expired windows (never active limits); per-identity bucket cap (8, exact PK range) bounds a single flooder; `login/start` checks the per-IP limit before the per-account one so a rotating flood gets 429 before inserting account buckets — `the_table_cap_never_evicts_active_limits`, `per_identity_cap_bounds_one_identity_only`, `the_per_identity_cap_range_is_exact`, `ip_rate_limit_fires_before_account_buckets_are_created` |
| R-0604 | HttpRelayTransport treats a missing "accepted" field as full success, dropping pending ops | medium | Fixed | Require "accepted"; error when accepted != ops sent |
| R-0605 | Hand-rolled base64, lenient hex_to_bytes, Null on corrupt account record, and a log_ip_addresses setting that implies IP logging | low | Fixed | Use studge_core codec; strict hex; error on corrupt record; setting removed |
| R-0606 | Unbounded device enrolment per account exhausts storage and sessions | medium | Proposed | D-0601: 100-device cap with 413 (status Proposed) |
| R-0608 | Per-account login limit bypassable by upper/lowercasing the hex account id (separate rate-limit buckets) | high | Fixed | Account id parsed and canonicalised to lowercase hex before the rate-limit lookup in `login/start`; `login_rate_limit_ignores_account_id_case` |
| R-0609 | Half-finished OPAQUE login states never expire: unbounded `login_states` growth and stale states finishable much later | medium | Fixed | TTL (`login_state_ttl_seconds`, default 900 s) enforced on read in `take_login_state` and by the 10-minute sweeper; `expired_login_states_are_rejected_and_purged` |

| R-0701 | Tauri webview renders app UI; XSS in the frontend could reach `invoke` and read secrets | high | Mitigated | Isolation pattern (`app.security.pattern` + `desktop/isolation/`): the frontend runs in a sandboxed iframe and every IPC message passes through `__TAURI_ISOLATION_HOOK__`, which forwards only the 7 app commands; strict CSP (`default-src 'self'`, no unsafe-inline/eval, `connect-src 'self'`, frame-ancestors 'self' only so the same-origin isolation page can embed the app), assetProtocol disabled, capability limited to core defaults |
| R-0702 | Secrets held in JS/React state after reveal/copy | high | Mitigated | `reveal_item`/`copy_item` are the only commands returning plaintext; React state cleared on lock and on the 30 s clipboard countdown (vitest: `state.test.ts`); Rust session zeroizes the account key on drop. Residual: Tauri IPC serializes the reveal result into a plain JS string, so the webview holds one plaintext copy until the frontend clears it (documented in commands.rs) |
| R-0703 | OS keyring compromise yields the stored Secret Key + password | medium | Accepted | Keyring is the OS-trust boundary (same as CLI); no plaintext on disk; recorded as accepted risk |
| R-0704 | Decrypted item field strings freed but not zeroized on lock | low | Mitigated | `Item` fields/urls/custom/history/tags and `to_payload_bytes` are `Zeroizing`; parsed CBOR trees are moved (not cloned) out of `parse_map` and wiped on every exit path by `cbor::WipedEntries`; `Session::drop` comment now states the residual copies honestly: the decrypted payload buffer in the AEAD open path and the JS strings after reveal/copy. Tests: `cbor::tests::wipe_value_zeroizes_nested_text_and_bytes`, item round-trip, `second_unlock_is_refused_without_reading_the_store` |
| R-0705 | Compromised/XSS'd frontend could invoke arbitrary Rust or plugin commands | high | Mitigated | Tauri 2 isolation pattern: `tauri.conf.json` sets `app.security.pattern = isolation` with `dir: ../isolation`; `desktop/isolation/isolation.js` defines `window.__TAURI_ISOLATION_HOOK__` allowlisting exactly `init_account, unlock, lock, status, list_items, reveal_item, copy_item` and throws on anything else; `tauri`/`tauri-build` built with the `isolation` feature. Verified by build (tauri-build rejects the config without the feature) and by the frontend only ever invoking those 7 commands (`desktop/src/lib/api.ts`) |
| R-0706 | CSP allowed `connect-src http://127.0.0.1:8787` (the local relay) although the desktop shell never fetches it | medium | Fixed | CSP in `tauri.conf.json` and `desktop/index.html` is now `connect-src 'self'`; `frame-ancestors` relaxed from `'none'` to `'self'` only because the isolation page must embed the same-origin app iframe — external sites still cannot frame the app |
| R-0707 | DevTools in a release build could be used to read IPC traffic and React state | low | Mitigated | Tauri 2 enables DevTools only in debug builds; `tauri.conf.json` sets no `devtools` flag (verified by absence) and the release profile does not enable it; noted in `desktop/README.md` |
| R-0708 | XSS through attacker-controlled item fields (title, notes, URLs) in the design-system components | high | Mitigated | All components render values as React text only; `dangerouslySetInnerHTML`/`innerHTML`/`insertAdjacentHTML`/`document.write` are banned by eslint and scanned in every source file (`design/tests/no-raw-html.test.ts`); vitest XSS tests feed `<img src=x onerror=...>` payloads into VaultListRow/PasswordField/MonogramAvatar/Badge/Banner/EmptyState and assert no element is created (`design/tests/xss.test.tsx`); Playwright axe runs on all 48 story/theme combos with zero serious/critical violations |
| R-0709 | Clickjacking / UI redressing of the app window | medium | Mitigated | CSP `frame-ancestors 'self'` (isolation iframe is same-origin; external sites cannot frame the app), `base-uri 'self'`, `form-action 'none'`, assetProtocol disabled; Tauri isolation pattern keeps page-controlled DOM out of the IPC bridge |
| R-0710 | Secrets leaked into the DOM or browser logs by the UI | medium | Mitigated | Reveal/copy are the only plaintext bridges; revealed values render once and React state is wiped on lock and on the 30 s countdown (vitest `state.test.ts`); no component logs values; monogram avatars are generated locally (no third-party favicon requests, so no URL leak to network) |
| R-0711 | Compromised/XSS'd frontend invokes commands outside the registered app command set | high | Mitigated | `desktop/isolation/isolation.js` allowlist is exactly the 39 commands registered in `src-tauri/src/lib.rs` (Phase 7 set + health_report from Phase 10 + the 8 share_* commands from Phase 11b + the 12 recovery_*/emergency_* commands from Phase 12b); any other command name throws before reaching Rust. Frontend wrappers exist only in `desktop/src/lib/api.ts`. Drift is blocked by `desktop/tests/isolation.test.ts`, which parses both files and asserts the two sets are equal. Related Phase 12b finding (self-attack item 5, arbitrary-path kit write via an allowlisted command): **closed** — `recovery_kit_write` no longer accepts a frontend-supplied path; the Rust side opens the OS save dialog (see Phase 12b self-attack item 5) |
| R-0712 | Malicious import file (CSV/JSON from another manager) parsed in the webview | high | Mitigated | The webview never reads the filesystem (no fs permission in capabilities); the file content is passed as a string to the `import_items` command and parsed in Rust by the strict core importers in `core/src/import/`, which reject unknown fields and oversize inputs; results are encrypted item-by-item before any storage; only a count summary crosses back to JS |
| R-0713 | TOTP secret crossing IPC or computed in JS | medium | Mitigated | `totp_code` computes the RFC 6238 code in Rust (`TotpConfig::from_field` + `code_at`); only the 6-digit code and seconds-remaining cross the bridge, on a 30 s timer, and the code is wiped from state on lock; the secret stays inside the encrypted item |
| R-0714 | i18n files or settings leaking secrets or enabling injection | low | Mitigated | `desktop/src/i18n/*.json` are static, local-only translation resources (no network fetch); all UI text renders as React text (R-0708 covers the components); `get/set_settings` persist only non-secret preferences (theme, language, clipboard seconds) to `config.json` — never keys, seeds or passwords |
| R-0715 | Device seed exposed via the devices screen | medium | Mitigated | `list_devices` returns device id + label + added-at only; the per-device seed lives in the OS keyring (`keystore.rs`), is loaded into the Rust session at unlock and zeroized on lock; it never crosses IPC |
| R-0801 | Malicious page/extension sends crafted runtime messages to the background worker | high | Mitigated | One `onMessage` listener validates `sender.id === runtime.id` on every message; content-script messages additionally require a browser-reported `tab.id`, `frameId` and http(s) `origin` (`isValidSender`); extension-page messages must come from a `chrome-extension://` URL. Unit-tested in `extension/tests/messaging.test.ts` |
| R-0802 | Page tricks the extension into filling a look-alike origin (phishing) | high | Mitigated | Origin matching runs in Rust core (`core::vault::matching`) with the statically embedded PSL (`psl` crate, D-0801): exact-host default, base-domain via registrable domain, scheme equality required; secrets are sent only to a frame whose browser-reported origin matches the item; UI shows the full ASCII (punycode) host, monogram avatars only, no network favicons. E2E: `localhost` vs `127.0.0.1` gets zero matches; proptest: base-domain never crosses a suffix boundary |
| R-0803 | Secret Key / device seed at rest in the browser profile | medium | Accepted-with-mitigation | They live in `chrome.storage.local` (per-extension, not web-accessible, no `externally_connectable`) — the same trust class as the desktop's OS keyring — and only when "remember on this device" is on; the master password is never stored. The encrypted vault store there is ciphertext-only (`export_store`) |
| R-0804 | Secrets leak to page DOM, logs or other frames | high | Mitigated | No fill/save UI is ever rendered in page DOM (Phase 8 ships zero in-page UI; DEF CON 33 class covered by the clickjack E2E: opacity-0 overlay, fields stay empty); fill secrets go content-script-bound per validated frame only; TOTP computed in Rust, only the 6-digit code crosses; reveal values are one-shot and cleared on expire/lock; no `externally_connectable`, no remote code, CSP `script-src 'self' 'wasm-unsafe-eval'; object-src 'none'` |
| R-0805 | Service-worker lifecycle leaks a session | medium | Mitigated | The worker holds the unlocked session only in memory (Zeroizing in wasm); browser kill = locked; auto-lock via `chrome.idle` + 1-min `alarms` tick against a configurable threshold + manual lock; persisted state is ciphertext-only |
| R-0806 | Cross-origin iframe fill without user confirmation | high | Mitigated | A non-top frame whose origin differs from the tab's origin requires `confirmCrossOrigin` (the UI names the iframe origin); otherwise `fillIntoFrame` refuses. Fill itself is always user-initiated (popup button, context menu, keyboard command) — never on page load |

| R-0901 | Page fakes or replays a WebAuthn request; extension signs for the wrong origin | critical | Mitigated | MAIN-world wrapper forwards only the request; the background builds clientDataJSON itself with the origin from the browser's sender info (never page data); rpId re-validated in Rust core (`webauthn::rp_id_allowed`: https-only with loopback exception, registrable-suffix rule via the embedded PSL); stored credential's rpId must equal the requested one exactly; E2E: rpId "localhost" from a 127.0.0.1 page is rejected with NotAllowedError and no picker opens (`visual/passkey.spec.ts`) |
| R-0902 | Page tricks the user into approving a passkey ceremony for another site (UI phishing) | high | Mitigated | Approval happens in an extension-owned window (`popup.html?picker=1`, chrome-extension:// origin — never page DOM); the picker names the full origin and rpId; pending requests expire after 120 s and are wiped on the 1-min alarm tick |
| R-0903 | Passkey private keys or PRF secrets leak from the wasm session | high | Mitigated | Keys live only inside encrypted vault items at rest; in memory they are zeroized PKCS#8 in `PasskeyKeyPair`; the background receives only base64url response fields (attestation/assertion), never the key; PRF output is HMAC-SHA-256 of a per-credential random secret (D-0904), computed in Rust; the page gets only the 32-byte PRF output. Unit test verifies the assertion signature against the stored key |
| R-0904 | Cloned-key false positives from the WebAuthn signature counter across synced devices | low | Accepted | signCount is always 0 for synced keys (D-0903); RPs requiring a monotonic counter will reject these credentials — documented RP policy, not faked |
| R-0905 | UV-required ceremonies silently downgraded | high | Mitigated | `userVerification: "required"` falls back to the browser's platform authenticator; our authenticator never sets the UV flag (create flags are UP|BE|BS|AT) |
| R-0906 | CXF export file leaks plaintext credentials | high | Mitigated | Export is HPKE-sealed (X25519+ChaCha20-Poly1305) to the account identity key before leaving core; the CBOR envelope binds suite/record-type/account-id and the account id is in the HPKE AAD; import rejects envelopes for another account; tamper test flips a ciphertext byte and expects AEAD failure (D-0905) |
| R-0907 | CXF import of a malicious file injects crafted items | medium | Mitigated | Strict JSON (`deny_unknown_fields`, closed credential-type set, version check, 64 MiB cap); passkey PKCS#8 keys are validated with p256 before entering the vault; everything maps through `ParsedItem` template validation (R-0114) |

| R-1001 | HIBP range lookup leaks password info or metadata to the network | medium | Mitigated-if-enabled | Off by default in all settings and fixtures; only the 5-hex-char SHA-1 prefix leaves the device (k-anonymity), with `Add-Padding: true`, fixed `User-Agent: studge-pass`, no account id/URL/item data; the operator still learns prefix + timing + client IP, which is why it is opt-in with a pre-enable explanation; responses parsed strictly (hex `SUFFIX:COUNT` lines only, size cap, constant-time compare) and cached AEAD-encrypted for 7 days; the extension requests the `api.pwnedpasswords.com` host permission only while enabled; unit test pins that only 5 hex chars cross the BreachLookup boundary; full SHA-1 and password never logged or persisted |

| R-1002 | Signed site-capability dataset is tampered, unsigned or downgraded | high | Mitigated | Dataset compiled from pinned 2factorauth @ 04cbdd2 (MIT, D-1002) by tools/build-sites.mjs, Ed25519-signed; private key only in STUDGE_SITES_SIGNING_KEY outside the repo; core verifies on every load with a hard error (never falls back to unsigned data); canonical bytes pinned cross-language by a unit test; CI verifies the embedded file against the constant (no private key needed); public key is a constant in core/src/health/sites.rs. Dev key is used until the founder's real key ships — flagged in code and D-1002 |
| R-1003 | Health report leaks secrets (passwords, reuse hashes) to UI/logs/IPC | high | Mitigated | Report contains only ids/titles/urls/scores/findings; reuse hashes are keyed BLAKE3 with a per-unlock random key, memory-only; desktop test asserts the serialized report does not contain the password; Debug impls redact; report never sent over network |
| R-1004 | HIBP cache leaks which prefixes were queried if stored plaintext | medium | Mitigated | Cache is one AEAD envelope (record type `hibp-cache`, vault-derived key) in LocalStore meta; 7-day TTL, pruned on read; wiped when the setting is switched off; tamper is a hard error; tests cover roundtrip/expiry/tamper/clear |
| R-1005 | Extension fetch leaks more than the prefix (URL, headers, UA) | medium | Mitigated-if-enabled | Only `GET /range/<5 hex>` with `Add-Padding: true`, 10 s timeout, 128 KiB cap; body parsed strictly in Rust core; fetch() cannot set User-Agent so the browser UA is sent — documented, padding is the mitigation; vitest stubs fetch and asserts the URL shape and header |
| R-1006 | Malicious CXF import plants XSS via item titles/urls in the dashboard | high | Mitigated | All rendering is React text nodes (escaped); XSS vitest (desktop) + Playwright hostile-title story assert no live img/script; CSP unchanged (no unsafe-inline/eval) |
| R-1007 | Reuse detection keyed hash enables cross-account correlation if the key leaks | low | Mitigated | Key is per-unlock OsRng, Zeroizing, never persisted; hashes never leave the process; report carries only booleans |
| R-1008 | Breach-check DoS: many unique prefixes cause many requests | low | Accepted | One sequential request per unique prefix per run, cached 7 days; a 40-item vault means ≤40 requests per manual refresh; timeout 10 s each; no background polling |

| R-1101 | Relay substitutes a member's identity keys in the KT lookup so the owner wraps the VK to the attacker | high | Mitigated | KT entries are signed by the account identity key and anchored to the account-record ed25519 (TOFU pin); inclusion proof vs a relay-signed STH (log key pinned in clients) + consistency proof vs the pinned STH on every lookup; fail closed; harness test `key_substitution_in_kt_is_detected` (test-harness/tests/sharing_attacks.rs) |
| R-1102 | Relay serves a forked/split-view KT log to one device | high | Mitigated | Consistency proofs between the pinned STH and any fresh STH; the bundle refuses a pinned STH with a smaller tree size (stale-bundle rollback); devices cross-check STHs through the encrypted bundle; tests `forked_log_split_view_is_detected`, `stale_bundle_cannot_roll_back_sth` (sharing_attacks.rs) |
| R-1103 | Safety-code comparison subverted (order-dependent or ambiguous encoding) | medium | Mitigated | Exact symmetric encoding in SPEC §9.4/D-1106: sort pairs by account_id, fixed-length fields, BLAKE3-XOF 60 bytes, 12 groups of 5 decimal digits (BE uint mod 100000); known-answer vector pinned in core and the SPEC; tests `safety_code_known_answer_vector`, `safety_code_is_symmetric` |
| R-1104 | A viewer member publishes ops that peers accept | high | Mitigated | Clients reject content ops from accounts whose current capability role is viewer, and reject membership/rotation ops not carrying owner-signed capabilities (D-1102); test `membership_rules_reject_abuse` (viewer-write case). Plain limit stated: a malicious viewer still reads (VK holder) — that is R-0105's rotation cut-off |
| R-1105 | Relay adds itself (or anyone) as a vault member | high | Mitigated | `vault_members` is written only from accepted owner membership ops and is access control only (D-1104); clients derive membership solely from verified ops and reject ops from non-members; tests `relay_cannot_add_member_via_forged_capability`, `membership_rules_reject_abuse` (non-member case) + relay HTTP test `members_list_requires_owner_signature_and_grants_access` |
| R-1106 | Removed member reads items written after rotation | high | Mitigated | `key_rotation` moves to `key_epoch + 1`; new ops are sealed under the new epoch's op-payload key; the removed member has no wrap of the new VK; epoch ≤ current rejected; test `removed_member_cannot_read_post_rotation` (sharing_attacks.rs) |
| R-1107 | Invite code brute-forced, or the relay learns/stores it | high | Mitigated | 256-bit code, never sent to the relay (MAC design, D-1107): the relay stores no code-derived data, enforces single use + 5 attempts per invite tied to a session; only the owner's client verifies the MAC (constant time); code authenticates the invitee to the owner only — key substitution is caught by KT + safety codes; tests `invite_wrong_code_and_cross_invite_mac_are_rejected` (sharing_attacks.rs) + relay HTTP `invite_accept_attempt_limit_single_use_and_no_code_stored` (5-attempt 429, single-use 410, raw code absent from stored rows) |
| R-1108 | Membership rollback: an old membership view re-adds a removed member | high | Mitigated | key_epoch monotonicity: a membership view with a lower epoch than one already applied is rejected; ops are hash-chained so reordering is caught by the DAG; test `membership_rules_reject_abuse` (rollback case, sharing_attacks.rs) |
| R-1109 | Stale account bundle rolls the pinned KT STH back to a smaller tree | high | Mitigated | The bundle refuses a pinned STH whose tree_size is smaller than the one already pinned (SPEC §9.3); evil-relay test `stale_bundle_cannot_roll_back_sth` |
| R-1110 | Relay withholds ops or KT entries (silent gap) | medium | Accepted | Withholding produces a detectable error (missing parent / failed proof), never a silent gap; clients re-fetch from the beginning and re-verify; same class as R-0110, kept open for an independent log operator |
| R-1111 | X-Wing implementation drift (draft version mismatch) silently changes the wrap format | medium | Mitigated | Suite id `v1-xw-d06` is bound to draft-connolly-cfrg-xwing-kem-06 (D-1101); the draft's published test vectors are pinned in a core KAT (dev-only dep on x-wing 0.1.1); unknown suite ids are rejected, never defaulted |
| R-1112 | Cross-member / cross-epoch replay of a vk-share wrap | high | Mitigated | HPKE `info` = CBOR{suite, vault_id, record_type:"vk-share", member_id, key_epoch} plus vault-scoped AEAD AAD; rotation to epoch ≤ current rejected; tests `removed_member_cannot_read_post_rotation` (cross-member and cross-epoch open failures) and `rotation_epoch_replay_is_rejected` (sharing_attacks.rs) |
| R-1113 | XSS through attacker-controlled sharing strings (member labels, invite text, KT entry/account fields) rendered in desktop, extension or preview UI | high | Mitigated (Phase 11b) | All sharing components render values as React text only; the no-raw-html scan covers `design/src` and `desktop/src`; `design/tests/sharing.test.tsx` and `desktop/tests/share-xss.test.tsx` feed `<img onerror>`/script payloads into SafetyCodePanel, InviteCard, MembersList, KtLogViewer and the Share screens and assert no element is created |
| R-1114 | Invite QR encodes link and code together, so both travel the same channel and the two-channel invite design collapses | high | Mitigated (Phase 11b) | `QrCode` in @studge/design renders the module matrix as SVG rects only and the InviteCard QR encodes the code alone; the link is text-only; `sharing.test.tsx` spies on the qrcode import and asserts the encoded payload equals the code and never contains the link (D-1109) |
| R-1115 | Copied invite or safety code lingers in the OS clipboard / clipboard history | medium | Mitigated (Phase 11b) | Codes copy through the same CopyButton as passwords with the 30 s auto-clear (CLIPBOARD_SECONDS); `sharing.test.tsx` uses fake timers to assert the clipboard is cleared after 30 s |
| R-1116 | Accept-invite proceeds without the safety code being verified (key substitution via invite) | high | Mitigated (Phase 11b) | The accept action is disabled until the user explicitly confirms the safety code, with a blocking warning; never auto-accept; extension test `accept disabled until safety code confirmed` + desktop Share screen test |
| R-1117 | Desktop/extension cannot submit invites or KT entries to the relay yet | medium | Open (#80) | Phase 11b UIs produce and consume the payloads locally; the CLI does the full relay round-trip; relay submission from desktop/extension is follow-up issue #80 |
| R-1118 | Safety-code comparison subverted or leaked in the UI layer | medium | Mitigated (Phase 11b) | The comparison itself lives in core (symmetric, SPEC §9.4 KAT); the UI only displays the two codes side by side and reports match/mismatch — it never decides membership |
| R-1119 | Caretaker/family template spoofed by a look-alike template name to phish the vault owner | low | Mitigated (Phase 11b) | Templates come only from compiled-in core data (`core/src/vault/templates.rs`, FAMILY_CARETAKER via the `templates` command), never from user or network input; labels render as React text (R-1113) |
| R-1120 | Preview demo page injects fetched JSON strings as HTML | medium | Mitigated (Phase 11b) | `tools/preview/src/share-demo.ts` builds DOM with textContent-only helpers and draws the QR as rects; preview vitest covers the demo render |
| R-1121 | Isolation allowlist drifts from the Rust command set (a new command registered but blocked, or an old one left open) | high | Mitigated (Phase 11b) | Found in this phase: the 8 share commands were registered in Rust but missing from `isolation.js`. Fixed, and `desktop/tests/isolation.test.ts` now parses both `lib.rs` and `isolation.js` and asserts the allowlist equals the registered set exactly, plus allow/throw behaviour |
| R-1201 | A malicious relay forges a recovery request (or swaps `request_pubkey`) and collects two guardian shares; with the stored `k_rec` envelope that is the account key | critical | Mitigated (Phase 12 design) | 10-digit confirmation code derived locally from the canonical request (D-1203, SPEC §10.7), read to guardians out of band; the guardian's client refuses to approve without the matching typed code (constant time); the code is never sent to the relay; no auto-approve. Tests: relay-created request and pubkey-swap are refused without the code (`relay_forged_request_is_refused_without_code`) |
| R-1202 | The relay shortens the window, releases approvals early, or hides the request from the owner's devices | high | Mitigated (Phase 12 design) | Window enforced by the relay AND clients; `GET /v1/recovery/pending` checked on unlock and every sync with a blocking banner + Cancel (SPEC §10.3, R-0111); requester refuses to finish on a valid cancellation even if the relay released early; post-recovery blocking alert on old devices via the signed "recovered" event and new device certificate. Residual: a relay can still release early/hide the request — detectable, not preventable without a second channel |
| R-1203 | Two colluding guardians recover the account — by design; and two OLD guardians plus a relay-kept old envelope can recover even after a guardian change (AK is not rotated on guardian change) | medium | Accepted | Stated in SPEC §10.2/§10.5; §10.9 re-arms with a fresh `S` at `recovery_epoch+1` after every completed recovery; test `old_epoch_shares_cannot_open_new_envelope` |
| R-1204 | A replayed approval (old request, old recovery_epoch, or duplicate share_index) is accepted | high | Mitigated (Phase 12 design) | Approval `info` binds request_id + BLAKE3(request) + share_index + recovery_epoch; requester refuses other requests/epochs and duplicate share_index; requires two distinct guardians; tests `replayed_approval_is_rejected`, `one_approval_is_not_enough` |
| R-1205 | Guardian key substitution at setup or approval (relay serves a different X-Wing key) | high | Mitigated (Phase 12 design) | Guardian keys resolved only through KT entries with inclusion proofs against the pinned STH; fail-closed on any proof failure; test `guardian_key_substitution_is_detected` |
| R-1206 | Emergency contact colludes with the relay to release vault keys before the waiting period | medium | Accepted | Pre-wrapping makes the relay the time lock (SPEC §10.4, D-1205); drand-style beacons out of scope for v1; an honest relay refuses early release (test `honest_relay_refuses_early_release`) |
| R-1207 | A stale emergency grant survives a vault-key rotation and opens the new epoch | high | Mitigated (Phase 12 design) | VK rotation re-wraps every active grant for that vault to the new epoch (SPEC §10.4); grant info binds vault_id + key_epoch + grant_id; test `stale_grant_cannot_open_new_epoch` |
| R-1208 | The recovery kit file is left on disk or in a cloud-synced folder and leaks the Secret Key | medium | Accepted | Kit is written only to a user-picked path with a cloud-folder warning (SPEC §10.1, D-1207); kit holds the Secret Key but not the password (R-0109); `studge init` no longer writes `recovery-kit.txt` implicitly |
| R-1209 | Unauthenticated recovery-request endpoint abused for storage exhaustion or account enumeration | medium | Mitigated (Phase 12 design) | Per-IP + per-account rate limits, one active request per account, request expiry, body size caps, uniform response shape/timing for unknown accounts (SPEC §10.11); tests `recovery_request_unknown_account_looks_the_same`, rate-limit test |
| R-1210 | OPAQUE re-registration for an existing account without a completed recovery (account takeover via the register path) | critical | Mitigated (Phase 12 design) | Relay accepts `register/finish` for an existing account only with a completed, uncancelled recovery and an identity-key-signed record; old sessions revoked (SPEC §7.4/§10.9); test `re_registration_without_recovery_is_refused` |
| R-1211 | The local backup file is stolen together with the computer | high | Accepted (S3) | The backup holds only ciphertext (the same tables as the vault DB, D-0306) with the vault's own permissions, in the same folder; it is exactly as strong as the vault file itself — a thief who gets both gets nothing they could not get from the vault file alone (A5). Off-device recovery stays the recovery kit (SPEC §10.1, §10.12) |
| R-1212 | A disk failure or accidental deletion takes the vault AND the backup (same folder) | medium | Accepted (S3) | Stated limit of a local backup (SPEC §10.12): it protects against a broken or replaced vault file, not against loss of the whole disk; the recovery kit is the off-device path. Cloud/USB backup is a separate decision (D-0607) |
| R-1213 | A cut-off or tampered backup file is restored as if intact | high | Mitigated (S3) | Restore re-verifies on a working copy: integrity check, schema version, bundle unwrap (same account), vault-id set, every op signature, vault keys, item decryption, signed local head; a changed file fails signature/AEAD verification, a cut-off file fails open/integrity; tests `restore_refuses_a_cut_off_backup_and_keeps_the_present_vault`, `restore_refuses_a_changed_backup_and_keeps_the_present_vault` |
| R-1214 | A restore makes the client forget the newest server head, so a rollback server is accepted afterwards | high | Mitigated (S3) | The newest verified `pinned_head` is merged into the restored sync state, separate from the local head (D-0613); unordered pins refuse the restore; after a complete pull, missing pinned-head ops are `RollbackDetected` in the engine — core tests `b5_restored_client_old_server_reports_rollback`, `b5_restored_client_honest_server_fast_forwards`, `b5_restored_client_server_with_no_head_reports_rollback`, `b5_fork_detection_is_not_weakened`; desktop test `server_rollback_after_a_restore_is_still_detected` |
| R-1215 | A restore failure mid-restore leaves the vault unusable, or a save during the restore is silently lost | high | Mitigated (S3) | The restore holds SQLite's own EXCLUSIVE lock on the live database for the whole critical window and overwrites its CONTENT via the backup API (no rename — D-0616): every writer is refused with `VaultBusy` or lands in the kept copy / active vault; a failed overwrite leaves the live DB unchanged; a post-overwrite failure rolls back from the kept copy and a failed rollback returns `RollbackFailed` naming the kept file; tests `a_failure_at_every_restore_step_leaves_the_present_vault_usable` (12 injected failure points), `a_save_between_kept_copy_and_overwrite_is_refused_clearly`, `saves_during_the_whole_restore_are_never_lost`, `a_second_process_cannot_write_during_the_restore_window`, `a_failed_rollback_returns_an_error_naming_the_kept_file` |
| R-1216 | The first sync or a vault replacement proceeds without a verified backup that covers the current vault | high | Mitigated (S3, backend only) | `require_verified_backup` refuses unless a recorded backup of this vault re-verifies standalone against its record AND contains every op now in the live vault (`NewBackupNeeded` otherwise); nothing calls sync yet — the later sync code (S4+) must call it (D-0614); test `guard_refuses_without_a_backup_and_detects_a_changed_file` |
| R-1217 | Backup/restore messages or logs leak secrets, item text or account ids | medium | Mitigated (S3) | `BackupInfo`/`RestoreInfo`/`ApiError` carry no secret material and the backup path logs nothing; tests `backup_messages_contain_no_secrets`, `backup_file_contains_no_plaintext` |
| R-1218 | A restore brings back an OLDER account bundle and accepted-ops list: a removed device is trusted again, an older master password is valid again, and previously accepted ops are re-judged | high | Open — must be solved before S5 (member removal) ships | Text only (B7, no code yet): restoring an older file restores the account bundle as of the backup — device certificates revoked after the backup verify again (a removed device's ops would be accepted), and the bundle's older KDF parameters make an older master password valid again; the accepted-ops list is also older, so ops accepted after the backup are re-judged by revocation time on the next open. Before S5 turns member removal on, the restore path must re-check device revocations and password changes against newer evidence (e.g. refuse to restore a bundle older than the newest known revocation, or re-seal the bundle at restore time). Tracked here and in D-0613; no code in this PR |
| R-1219 | A writer basing a new op on history a restore REPLACED (stale parents) — the write silently lost or a fork created; any caller that bypasses `commit_sync_point` is unprotected | high | Mitigated (S3 B1 2026-12-30c, D-0623) | The CAS guard lives INSIDE the store: `put_op` checks every parent exists in the same transaction as the insert, `put_head` checks every named op, `commit_sync_point` checks batched parents and head tips — SQLite and memory stores; a violating write fails with `UnknownParent` (`VaultChangedUnderneath` at the edges) and writes nothing. All 7 production writers (CLI add_login/share, desktop share_add_member, core-ffi commit_op/import_store_into, core-wasm commit_op/import_store_inner) write op+head through `commit_sync_point` in ONE transaction. Race tests with a real second writer seen failing pre-fix: CLI binary `add_login_refuses_a_write_based_on_replaced_history`, desktop `share_add_refuses_a_write_based_on_replaced_history`, core-ffi `commit_op_refuses_a_write_based_on_replaced_history` + `import_store_refuses_a_snapshot_with_an_orphan_op`, core-wasm `commit_op_refuses_a_write_based_on_replaced_history`, store-level guard tests. By design NOT guarded: the core-internal atomic replace primitives `replace_rebuilt_ops` (sync-engine clock-held rebuild) and `commit_removal` (K3 member removal, OFF, no production caller) |
| R-1220 | Orphan ops (parents missing from the store) make EVERY backup fail verification forever — the user's only safety net is refused even after new items are added | medium | Mitigated (S3 B2 2026-12-30c, D-0619) | An op whose parents are absent from the store no longer fails backup verification: the backup COMPLETES and reports the orphan ids (hash hex only, never contents) in `BackupInfo`/`RestoreInfo`/the verification record; the orphan stays in the live vault and the backup file, never dropped or deleted; any OTHER rejection (bad signature, unknown device, rejected parent) still fails. Test `backup_reports_orphan_ops_and_still_completes` seen failing pre-fix (`BackupVerificationFailed`) |
| R-1221 | A second handle on the live file during the locked restore window drops the process's POSIX fcntl locks on close — a concurrent writer's save lands mid-restore and is lost | high | Mitigated (S3 B3 2026-12-30c, D-0620) | While the restore holds SQLite's exclusive lock, NO code path opens the live file (or -wal/-shm) through a second handle — not `std::fs`, not a second connection. The kept copy of a damaged present vault is the snapshot made through the locked connection, reported `SnapshotUnverified` (content not verified, said so); if even that fails the restore is refused before touching anything (`PresentVaultUncopyable`). The `std::fs` byte copy remains only where no lock is held. Test `a_second_process_cannot_write_during_the_restore_of_a_damaged_vault` (real second process) seen failing pre-fix (kept `ByteCopy` → lock lost → child writes succeeded) |
| R-1222 | With the vault file missing or unopenable there is NO restore path (permanent lockout); `init` overwrites a configured account and orphans the vault; `unlock` silently creates an empty database; a damaged file surfaces a bare `Internal` | high | Mitigated (S3 B4 2026-12-30c, D-0621, D-0618 amended) | `restore_backup_without_vault` needs no openable vault (backup file + master password + Secret Key): full verification on a working copy BEFORE any change (integrity, schema, account match vs the config, credential unwrap, full history with the derived key), refuses an openable present vault (`PresentVaultOpenable`) and a newer-schema file, keeps a byte copy of any existing file named in the result, installs by atomic rename, and states newest-ness is unprovable (`newest_proven: false`). `init` refuses when the config names an account (`AccountExists`, desktop + CLI); `unlock` never creates an empty vault and maps open failures to clear errors (`VaultFileNewerSchema`/`VaultBusy`/`VaultFileUnreadable`, never `Internal`); error texts name only ways out that really exist. 11 desktop tests + 2 CLI tests seen failing pre-fix (skeleton `Internal`; second init succeeded; unlock created an empty db → "no account bundle in store") |
| R-1223 | A session-refresh failure AFTER a finished restore is reported as a generic failure and leaves a stale in-memory session against the replaced file | medium | Mitigated (S3 B5 2026-12-30c, D-0622) | Once the overwrite and post-verify succeeded the live vault IS the restored backup; a refresh failure now returns `RestoredUnlockAgain` ("restored, please unlock again") and locks the session (`state.session = None`, secrets zeroized on drop). Test `restore_reports_restored_unlock_again_when_the_session_refresh_fails` seen failing pre-fix with the generic `Err(Internal)` |
| R-1301 | A malicious app requests autofill for a phishing origin and harvests credentials | critical | Mitigated (13b security fix, D-1318) | CORRECTED 2026-12-30: the web scheme/domain strings in the fill structure ARE app-provided — any app can call `ViewStructure.setWebDomain()` on its own views, and AOSP parses both the scheme and the domain out of that one string (`AssistStructure.ViewNode.setWebDomain`); the previous 'never app- or page-provided' claim was wrong and the old mitigation was ineffective. Current mitigation: (1) caller verification — the system-stamped `structure.activityComponent` package must be on the bundled browser allowlist (D-1318) with a matching signing-certificate SHA-256, checked in the service on fill AND save and re-checked in `AutofillAuthActivity`; (2) per-field origin resolution — all username+password fields must resolve to the same origin from the nearest node carrying a domain (A3); (3) the origin is matched in Rust core (`matches_for_url`, PSL-aware and scheme-bound, D-0801) so `example.com.evil.io` never matches an `example.com` entry and an `https://` entry never fills on an `http://` page; (4) missing origin, non-http(s) scheme or unverified caller → fail closed, no fill (compat mode included); (5) locked vault → auth-intent dataset only, no secrets before unlock; (6) per-request one-shot immutable PendingIntents for auth and save (A4); (7) proven by the debug-only instrumented attack test `AutofillHostileAppTest` (ordinary views, no WebView, `setWebDomain` claiming a saved login's origin, asserts nothing is offered) with a positive control; pre-fix (CI run 52664817737 on 57042b3) that test FAILED with the hostile app offered FILL_DATASET (unlocked) and AUTH_ROW (locked) — the attack reproduced — and with the caller gate (5ac489b) the same test passes; inline suggestions carry the same label text as the classic picker (no secrets in slice metadata) |
| R-1302 | A malicious app calls the credential provider with a spoofed `callingAppInfo` to create/get passkeys for a rival origin | critical | Draft (Phase 13) | `callingAppInfo` origin + package signature verified against the bundled privileged-browser allowlist (SPEC §12.4, D-1304); the system mediates all provider calls |
| R-1303 | Secrets leak via screenshots, recents or screen sharing | high | Mitigated (13a app shell M1) | `FLAG_SECURE` on the whole activity window in `MainActivity` (every screen can show secrets, SPEC §12.1); docs screenshots use a debug-only `-PscreenshotMode=true` opt-in, release is hard-coded off (D-1309) |
| R-1304 | The vault is exfiltrated through cloud backup or device transfer | high | Mitigated (13a app shell M1) | `allowBackup=false` + `fullBackupContent` + `dataExtractionRules` exclude every domain from cloud backup and device transfer; the store file and the Keystore blob live in app-private storage only (SPEC §12.2) |
| R-1305 | Another app reads copied passwords from the clipboard | medium | Mitigated (13a app shell M1), platform-limited (13a M2) | `SensitiveClipboard` marks clips `EXTRA_IS_SENSITIVE` and clears after 30 s, only while our clip is still the primary clip (SPEC §12.5; content-compared after the M2 test found reference equality never holds across Android's parcel round-trip). Platform limitation probed on the API 34 emulator during M2: Android 14 denies clipboard reads to apps without window focus, so the timed clear can be skipped while Studge is backgrounded (the normal paste-into-another-app flow) — the clip then persists until replaced. Foreground clears work; no app-side workaround exists without wiping the user's newer clipboard content |
| R-1306 | A malicious app invokes exported components directly | high | Mitigated (13a M1 + 13b) | Exported components: `MainActivity` (system launcher) and the 13b `StudgeAutofillService`, guarded by the system signature permission `BIND_AUTOFILL_SERVICE` so only the Android system can bind (verified by the instrumented wiring test); `SaveConfirmActivity` and `AutofillAuthActivity` are not exported — the auth activity can only be launched by the service's immutable `PendingIntent`, so no app can start it with forged extras and harvest the returned `FillResponse`; the debug-only `TestBrowserActivity` is non-exported and absent from release APKs (D-1315); the 13c credential-provider service will be the only other exported component, guarded by its system permission (SPEC §12.3/§12.4) |
| R-1307 | Biometric unlock is bypassed or survives biometric enrollment changes | high | Mitigated (13a app shell M1) | `SecretsStore` wraps the Secret Key + device seed with a non-exportable Keystore AES-GCM key (StrongBox when available), `setInvalidatedByBiometricEnrollment(true)`, BiometricPrompt gate with a 30 s Keystore auth window (D-1307); an enrollment change invalidates the key and the owner recovers via the Phase 12 kit |
| R-1308 | The UniFFI boundary panics or corrupts memory across the FFI | medium | Mitigated (13a core-ffi, PR #93) | `core-ffi` keeps `#![forbid(unsafe_code)]` where the UniFFI macros allow; a panic aborts the call, never silently continues (D-1301) |
| R-1309 | A tampered or sideloaded app build reads the vault | medium | Accepted (Phase 13 draft) | Play Integrity / app-signing verification out of scope for v1; recorded as residual |
| R-1310 | The bundled browser allowlist drifts from Google's published list | low | Draft (Phase 13) | Bundled + signed like the sites dataset (D-1304); refresh is a reviewed repo change, never a runtime fetch |
| R-1311 | A device with no biometric and no device credential enrolled gets no user-auth gate on the Secret Key blob | medium | Open (13a app shell M1) | The Keystore still wraps the blob with a non-exportable key, but no BiometricPrompt is possible on such a device; settings shows a warning (SPEC §12.1 degraded path, D-1307); prompting a re-key when the user later enrolls a biometric is a follow-up |
| R-1312 | User assumes the Android vault is backed up or synced when it is local-only | medium | Mitigated (13a M2) | Vault is local-only until issue #100 (sync deferred: no core-ffi surface, +4.0 MiB/ABI measured for the HTTP transport); Settings shows a visible "Sync coming later" note — no dead sync button; off-device backup before sync lands goes through the Phase 12 recovery kit; SPEC §12.2 and D-1311 amended to match |
| R-1313 | Secrets linger in Kotlin memory (revealed fields, editor draft, generated password) after the user navigates away | medium | Mitigated (13a M2) | Revealed values, the editor draft, the TOTP code and the generated password are cleared on navigation, save, cancel and lock (unit-tested); FLAG_SECURE covers the whole window (R-1303); accepted residual: while a screen is open the values live in Compose state, same as desktop. Honest limitation (13b): a Kotlin `String` is GC-managed and immutable — clearing the reference does NOT wipe the characters from the heap, and no Kotlin-side API can guarantee erasure. The Rust side zeroizes its copies (R-0704); the Kotlin copies are minimized (cleared on navigation/lock/stop, never persisted, never logged) but cannot be proven wiped |
| R-1314 | Save drafts (user-typed credentials) leak via Intent extras, logs or persisted state on the way to the save confirmation | high | Mitigated (13b) | Drafts hand off in-process through `SaveRequestRegistry` — bounded (4), expiring (5 min), single-use, keyed by an opaque id in the launch intent; never in Intent extras, never persisted, never logged; the confirmation activity performs the save itself and returns `RESULT_OK` (API 28 `SaveCallback.onSuccess(IntentSender)` contract); process death loses the draft (safe failure: user re-submits) (D-1315) |
| R-1315 | A crash or failed rename during a store save destroys the only vault copy (data loss) | high | Mitigated (#107) | Store writes are crash-atomic (`StoreFile.write`): temp file in the same directory, fsync, atomic replace move, then a best-effort fsync of the containing directory (`android.system.Os` on Android, where Linux allows opening a directory O_RDONLY and fsyncing it; guarded no-op on the host JVM). The old delete-then-rename left a crash window with no store at all, and a failed rename after a successful delete destroyed the only remaining copy. A leftover temp from a crash is never read as the vault and is truncated and removed by the next write. Proven by `StoreFileTest` (host JVM, runs in CI: a failed write leaves the previous store byte-identical, a stale/partial temp is never read, no temp remains after a successful write) and `VaultPersistenceRegressionTest` (emulator, real FFI/Keystore/store file: mutations survive rebuilding the repository from disk, a leftover partial temp is never loaded as the vault; red check on unfixed main failed with `VaultError.Locked` at the first add and `expected:<[Beta Edited]> but was:<[]>` after the rebuild) |
| R-1316 | The master password is written into Android's saved screen state (the saved-state Bundle lives in the system task record, readable from recents/root and surviving process death) | high | Mitigated (13b) | `UnlockScreen`, `UnlockForm` (autofill auth + save confirmation) and `OnboardingScreen` held the password in `rememberSaveable`, which persists it across recreation and process death. Fixed: plain `remember` (never saved), the field is cleared on `ON_STOP` (background, close, lock) and after use, and the IME Done action is gated on a non-empty password with no unlock running. Proven by `PasswordSavedStateTest` (emulator: after typing, `ActivityScenario.recreate()` leaves the field empty and Unlock disabled on all three screens — with `rememberSaveable` the value survived) and `UnlockFormDoneActionTest` (Done submits the exact typed value once, never with an empty password or mid-unlock, never with a line break). Residual: the Kotlin String limitation of R-1313 applies — the value exists in the heap while typed, but it is never persisted to disk or the system task record |
| R-1319 | A browser that rotated its signing key is wrongly refused, or a package whose current key is unlisted is accepted via a rotated-away listed key | high | Mitigated (A2, D-0627) | The gate read `signingCertificateHistory[0]` as the "newest" certificate; Android documents index 0 as the ORIGINAL and the last entry as the CURRENT signer. Fixed: only the current signer (last history entry) is verified; multiple signers must ALL be listed (fail closed); `hasSigningCertificate` is not used for acceptance (it matches past certificates too). Proven by `BrowserVerifierTest.rotationVerifiesTheCurrentSignerNotTheOriginal` (failed pre-fix, returned the original cert's fingerprint — log D:/dev/tmp/a2-red.log), `multipleSignersReturnsAllCurrentSignersAndAllMustBeListed`, `wrongCertificateIsNotVerified`, `emptyOrNullSigningInfoFailsClosed`. Residual: if the upstream list still carries a rotated-away fingerprint, a fresh-install app signed with that old key passes (current = old) — upstream list hygiene, recorded in D-0627 |
| R-1320 | Backup/restore limits before real users: a backup cannot yet be restored on a new computer (config.json is needed to name the account and vault), and error texts say "restore a backup" although no restore screen exists yet (backend-only path, no UI wiring) | high | Open (2027-01-01b B4) | Recorded limits, nothing built yet: restore_backup_without_vault requires the config naming the account; the restore path has no screen. Both must be solved before real users rely on backups (SPEC §10 known limits). |
| R-1324 | The no-openable-vault restore replaces a vault that unlock can still open (one rejected op beside healthy ones), or a vault another process is using | high | Mitigated (B1, D-0631) | `classify_present_vault` now judges with unlock's own load sequence (rejected ops tolerated, as `Status.rejected_ops` surfaces them): if the load succeeds the restore refuses with `PresentVaultOpenable`; environmental errors (busy, full, missing, unopenable, newer schema) refuse, only content damage proceeds. Before install, `SqliteStore::probe_write_lock` refuses when another process holds a WRITE lock on the live file (raw open, no initialise, BEGIN IMMEDIATE+ROLLBACK writes nothing; only SQLITE_BUSY refuses). Tests: `restore_without_vault_refuses_a_vault_unlock_can_still_open` (red pre-fix: restore went through, log D:/dev/tmp/b1-red-desktop.log), `restore_without_vault_refuses_a_busy_present_vault` (red pre-fix), `classify_present_vault_refuses_a_busy_probe`, `classify_present_vault_refuses_environmental_probe_errors`, `classify_open_error_refuses_everything_that_is_not_damage`, `judgment_env_refuses_environmental_errors_only`; the six open-but-useless cases still proceed. Residual: an I/O error mid-load (SQLITE_IOERR) is indistinguishable from content damage in the current CoreError taxonomy and would proceed — recorded, not fixed here |
| R-1325 | A vault file that exists but cannot be opened (permissions, a directory in its place) is reported as missing or treated as damage, so the user is told to restore — and the no-openable-vault restore could replace it | high | Mitigated (B2, D-0632) | `open_existing` maps CANTOPEN to `VaultFileMissing` only when the file is really absent; a present-but-unopenable file gives `CoreError::VaultFileUnreadable` -> `ApiError::VaultFileNotOpenable` ("exists but cannot be opened; check its permissions; nothing was changed"), and `classify_present_vault` refuses environmental probe errors instead of proceeding. Tests: core `open_existing_reports_unreadable_for_a_directory` (red pre-fix: got VaultFileMissing, log D:/dev/tmp/b2-red-core.log), `open_existing_reports_unreadable_not_missing_for_a_read_only_file` (cfg(unix) — the read-only attribute does not block the open on Windows, verified empirically), desktop `unlock_gives_a_clear_error_for_an_unopenable_vault_file` (cfg(unix)), `classify_present_vault_refuses_environmental_probe_errors` |
<!-- THREAT-END -->

## Phase 6 self-attack review

1. Secret printed in logs: CLI never logs passwords/secret keys; Debug redacted in core. Tested by code review.
2. Clipboard not cleared: get spawns a thread clearing clipboard after 30s. Mitigation present.
3. Password accepted as argv: only rpassword/TTY or STUDGE_PASSWORD with warning. Tested by argument parsing.
4. Secret Key in config file: stored in OS keyring, not config.json. Config stores only account id etc.
5. Wrong password unlock: unlock calls core unlock which fails on wrong password. Tested by integration (manual).
6. Relay cap_audit reset: fixed; active counters preserved, RateLimited returned.
7. Malformed hex account id: hex_decode errors. 
8. Path traversal in home: STUDGE_HOME user-controlled; acceptable for local user.
9. Clipboard thread panic: ignored.
10. Device key seed stored as hex in config: config file on disk contains device signing seed; this is a secret at rest. Risk recorded: future work should move device key to OS keyring.
## Phase 6 review fixes

R-0601: Master password never stored; only a random session key and a sealed
Account Key with authenticated expiry. Verified by design.
R-0602: Clipboard cleared by detached child process comparing a blake3 hash;
value never on command line or in env.
R-0603: STUDGE_PASSWORD removed; --password-stdin added.
R-0604: Rate-limit purge window shortened to 1 hour; cap raised to 100,000.
R-0605: keyring uses platform-native backends; no zbus/zvariant compiled.
R-0606: CodeQL alert in status.rs: account_id is not secret (SPEC section 3).

## Phase 7 self-attack review

1. XSS'd frontend invokes a non-allowlisted command: isolation hook throws before IPC; allowlist is exactly the 19 commands in `desktop/isolation/isolation.js` (R-0711).
2. Webview reads an import file directly from disk: no fs/scope permission in the capability; content arrives as a command argument (R-0712).
3. Malicious CSV/JSON import crashes or overflows the parser: parsing happens in Rust core importers with strict field/size validation; failures return an error count, never partial plaintext storage (R-0712).
4. TOTP secret extracted via repeated `totp_code` calls: only the 6-digit code + TTL crosses IPC; the secret never leaves the encrypted item (R-0713).
5. `generate_password` weak or logged: delegates to core's OsRng-based generator; never logged (command returns the value once to the caller's state, wiped on navigation).
6. Settings file used to smuggle a secret: `set_settings` accepts only a fixed schema of non-secret preferences, serialized to `config.json`; keys/seeds stay in the keyring (R-0714/R-0715).
7. i18n resource fetched from network or containing markup: static local JSON, rendered as React text (R-0708/R-0714).
8. Search filter leaks item data to logs/analytics: filter runs in JS on already-decrypted list metadata; no network calls exist in the frontend (CSP `connect-src 'self'`).
9. Auto-lock timer bypassable by keeping the window busy: lock is enforced in Rust `Session` state, not only the UI timer; `status` reflects the real state.
10. Device list leaks the device seed: `list_devices` returns id/label/created-at only (R-0715).

## Phase 8 self-attack review

1. Page sends `fill` with a forged origin field: origin is read from `sender.origin`/tab URL (browser-reported), never from message data; `isValidSender` rejects missing fields. Tested in messaging.test.ts.
2. Hostile extension sends messages: `sender.id !== runtime.id` → dropped. Tested.
3. `example.com.evil.io` fills an `example.com` entry: base-domain compares PSL registrable domains; proptest `base_domain_never_crosses_suffix` plus E2E phishing test.
4. Unicode homograph host matches: `host_of` rejects non-ASCII hosts; UI shows punycode.
5. Clickjacked "Fill" via opacity-0 overlay: no in-page UI exists in Phase 8; E2E clicks the overlay 5x and asserts the password field stays empty.
6. Save prompt forged by page script: save is committed only from the popup's explicit confirm; the submitted password travels content-script → worker only, never to the popup or page.
7. Worker killed mid-session: session is in-memory only; restart = locked; store on disk is ciphertext.
8. `chrome.storage.local` read by another extension: extension storage is per-extension isolated and not web-accessible; no `externally_connectable`.
9. wasm module tampered on disk: extension packages are verified by the browser's extension store / load-time signature on Chrome Web Store & AMO; unpacked dev builds are out of scope.
10. Content script compromised via XSS in isolated world: it can only receive fill payloads for its own validated origin and report form shapes; it holds no keys (wasm lives only in the worker).

## Phase 9 self-attack review

1. **Page replays another site's create options on our origin** — clientDataJSON is rebuilt from the sender origin; the challenge is echoed but bound into the signed clientDataJSON, so a replayed challenge signs for the attacker's own origin only. Blocked by construction; E2E covers the rpId-mismatch rejection.
2. **Page calls get() with allowCredentials for a victim's credential id** — we only sign with a credential whose stored rpId equals the validated rpId of *this* origin; a cross-site credential id never matches. Covered by `sign_assertion_inner` rpId equality + core `rp_id_allowed` unit tests.
3. **Page wraps navigator.credentials again after us** — our wrapper marks the container (`__studgePassWrapped`) and the MAIN-world script runs at document_start before page scripts; a page could still call the original via a saved reference — that only gives the page the *browser's* authenticator, not our keys.
4. **Message injection into window.postMessage bridge** — content accepts only `event.source === window`, `event.origin === location.origin`, and the `studge-pass` source tag; responses go back only to the same window/origin; runtime messages still pass `isValidSender` in the worker.
5. **Picker window spoofing** — the picker is an extension page; its messages must come from a `chrome-extension://` sender (existing rule); the worker only accepts picks for ids in `pendingWA` and closes the window after.
6. **PRF oracle** — PRF output is HMAC of a per-credential random secret over the clientDataJSON hash/salt; it reveals nothing about the ES256 key (D-0904); the secret never leaves the vault.
7. **Service worker killed mid-ceremony** — the pending request dies with the worker; the page's promise stays pending until the RP timeout, which is the same UX as a hardware key being unplugged.
8. **CXF envelope swap between accounts** — rejected by the account-id check plus HPKE AAD binding; tamper test proves AEAD failure.
9. **CXF import of a huge file** — 64 MiB / 100k-item caps from `import::check_input_size` path (`parse_cxf` checks `MAX_IMPORT_BYTES`).
10. **MAIN-world script injection via page CSP** — injected.js uses no eval/Function/innerHTML (eslint-enforced), only postMessage and promise plumbing; it carries no secrets.

## Phase 10 self-attack review

1. HIBP sends more than the prefix: blocked by construction — the URL is built only from the 5-char prefix; test `only_the_prefix_crosses_the_trait` (core) and the vitest fetch stub assert the wire shape; Add-Padding always set.
2. Full SHA-1 or password logged/persisted: `sha1_hex_full` is doc(hidden), Zeroizing, never serialized; cache stores prefixes+suffix lists only; desktop test asserts the report JSON lacks the password.
3. Tampered/unsigned site dataset accepted: `verify_dataset` hard-errors; `embedded_dataset_verifies_against_constant` runs in CI; wrong-key and flipped-byte tests pass.
4. Cache tampering "repaired" silently: AEAD failure is a hard error (test `tamper_and_wrong_vault_are_hard_errors`).
5. XSS'd frontend calls new command: isolation allowlist now 19 commands incl. health_report; anything else throws (R-0711 updated).
6. Hostile imported title executes in the dashboard: escaped by React; desktop XSS vitest + Playwright hostile-title story + `no-raw-html` policy test.
7. HIBP enabled silently in fixtures/defaults: default is false in desktop Settings, extension DEFAULT_SETTINGS and the demo story uses hibp="off" except the explicitly-labelled story.
8. Extension background fetch without permission: `hibpPermissionGranted()` gates the network; permission requested only from the popup's user gesture.
9. Oversize/malformed HIBP response crashes or is trusted: 128 KiB streamed cap + strict parse in core; mock-server tests for oversize, malformed, 429.
10. Dataset build tool signs with a wrong/future SHA: `--expect-sha` must match the checkout HEAD; mismatch aborts.
11. zxcvbn wasm bloat: wasm grew 2.64 → 5.73 MiB (zxcvbn lists + dataset); recorded in PROGRESS.md; acceptable for v1, revisit if it hurts load time.
12. Reuse-hash key persisted: it is not — HealthContext is created per unlock, Zeroizing, dropped on lock.

## Phase 11 self-attack review (sharing, KT, invites)

1. Relay substitutes a member's KT entry (key substitution to receive the VK wrap): entry signature fails against the account-record ed25519 pin, and the safety code changes — `key_substitution_in_kt_is_detected`.
2. Stale account bundle rolls the pinned STH back to a smaller tree: `PinnedSth::accept_with` refuses `SthRollbackRejected` — `stale_bundle_cannot_roll_back_sth`.
3. Forked/split-view KT log served to one device: consistency proof against the fork root fails — `forked_log_split_view_is_detected`.
4. Relay grants itself membership: `vault_members` is written only from an owner-signed list verified against the account record; forged capability fails signature — `relay_cannot_add_member_via_forged_capability` + HTTP `members_list_requires_owner_signature_and_grants_access`.
5. Non-member pushes ops: `enforce_op` returns `NotAMember`; relay `vault_access` 404s non-members — `membership_rules_reject_abuse` + HTTP stranger-404 assertions.
6. Viewer publishes content ops: `RoleViolation` — `membership_rules_reject_abuse`.
7. Editor changes membership or rotates: `RoleViolation` — `membership_rules_reject_abuse`.
8. Membership rollback re-adds a removed member: lower key_epoch rejected `MembershipRollback`, same-epoch-different-content rejected — `membership_rules_reject_abuse`.
9. Removed member reads post-rotation items: no wrap addressed to them; cross-member/cross-epoch opens fail on info+AAD — `removed_member_cannot_read_post_rotation`.
10. Replayed/skipped rotation op: epoch must be exactly current+1 — `rotation_epoch_replay_is_rejected`.
11. Invite code brute force: 256-bit code never sent to the relay; relay caps 5 attempts (429) and single use (410); MAC verified only by the owner in constant time; wrong code / cross-invite salt → `InviteRejected` — `invite_wrong_code_and_cross_invite_mac_are_rejected` + HTTP `invite_accept_attempt_limit_single_use_and_no_code_stored` (asserts raw code bytes absent from stored rows).
12. Forged or expired invite accepted by the relay: owner signature verified against the account record; expired → 410 — HTTP `invite_accept_rejects_forged_and_expired_invites`.
13. X-Wing wrap format drift: suite `v1-xw-d06` bound to draft-connolly-cfrg-xwing-kem-06; draft KAT pinned in core (`xwing_matches_draft06_published_vector`); cargo deny/audit show no new advisories vs main.
14. KT append abuse (one account flooding the log): per-account hourly cap + entry signature + 8 KiB cap per entry; foreign-account entries 400 — HTTP `kt_append_rejects_foreign_account_and_bad_signature`.

## Phase 11b self-attack review (sharing UI: desktop, extension, preview)

1. Member/invite/KT strings carry `<img onerror>` / script payloads into the Share screens: React renders text only and the no-raw-html scan covers all component sources — `desktop/tests/share-xss.test.tsx` (13 tests), `design/tests/sharing.test.tsx` XSS cases.
2. Invite QR encodes link + code in one image so both leak through one channel: QR encodes the code only, link stays text — `sharing.test.tsx` asserts via a mocked qrcode import that the payload equals the code and never contains the link (R-1114).
3. QR renderer injects script/SVG foreign content: `QrCode` emits only `<rect>` elements from the module matrix — asserted by counting element types in `sharing.test.tsx`.
4. Copied code lingers in clipboard history: copies go through the 30 s auto-clear CopyButton — fake-timer test in `sharing.test.tsx` (R-1115).
5. Accept-invite auto-accepts or skips safety-code verification: accept is disabled until the explicit confirmation checkbox; blocking warning otherwise — extension `share-panel.test.tsx` + desktop Share test (R-1116). Never auto-accept.
6. Invitee tampers with the invite link (different host/id) to redirect acceptance: the MAC salt is the invite_id, so a cross-invite acceptance fails verification — core `invite_wrong_code_and_cross_invite_mac_are_rejected`.
7. Acceptance replayed to the relay: single-use 410 after first consume — relay HTTP `invite_accept_attempt_limit_single_use_and_no_code_stored`.
8. Safety code mismatch treated as match: comparison is in core with the §9.4 KAT; UI shows mismatch as a blocking state — `safety_code_known_answer_vector`, `safety_code_is_symmetric`.
9. Look-alike caretaker template phishes the owner: templates come only from compiled-in core data, rendered as text (R-1119, R-1113).
10. XSS'd frontend invokes a share command not in the isolation allowlist (or any non-registered command): found in this phase — the 8 share commands were registered in Rust but missing from `isolation.js`; fixed and now locked by `desktop/tests/isolation.test.ts`, which asserts the JS allowlist equals the `commands::*` set in `lib.rs` one-to-one (R-1121, R-0711).
11. Preview demo page renders fetched JSON as HTML: textContent-only helpers + rect QR; preview vitest (R-1120).
12. Extension worker handles a share message with page-controlled data: message origin is the extension's own popup; values are passed as opaque hex strings to wasm, never into DOM outside React text (R-1113).

## Phase 12a self-attack review (recovery + emergency protocol)

1. Relay forges a recovery request or swaps `request_pubkey` and collects two guardian shares: the 10-digit code is derived locally from the canonical request and typed out of band, so `Approval::build` fails with `ConfirmationCodeMismatch` against the forged request, and honest approvals fail the AEAD open at finish because the approval info binds `BLAKE3(request)` — `relay_forged_request_is_refused_without_code` (R-1201).
2. Relay shortens the 72 h window or releases approvals early: release requires `approved` status + elapsed window + no cancellation; clients also refuse to finish on a valid cancellation — relay HTTP `recovery_window_approvals_and_cancel` (403 before the window via clock override, 200 after) (R-1202).
3. Two old guardians plus a relay-kept old envelope recover after a guardian change: re-arm mints a fresh `S` and envelope at epoch+1; old shares are bound to the old epoch (open fails) and old pads do not open the new envelope (AEAD hard error) — `old_epoch_shares_cannot_open_new_envelope` (R-1203).
4. Replayed approval (other request, wrong epoch, duplicate guardian/index): finish rejects on request_id mismatch, epoch mismatch, duplicate guardian and duplicate index; `combine` refuses a share paired with itself — `replayed_approval_is_rejected`, `one_approval_is_not_enough` (R-1204).
5. Guardian key substitution at setup/approval (relay serves a different X-Wing or Ed25519 key): finish resolves guardians only through KT entries checked against the pinned STH and verifies each approval signature; a substituted entry fails — `guardian_key_substitution_is_detected` (R-1205).
6. Emergency contact + relay release before the waiting period: the only release path checks `release_at <= now` and open status; rejected requests stay rejected forever — relay HTTP `honest_relay_refuses_early_release` (grant null before, released after, rejected never) (R-1206).
7. Stale emergency grant after VK rotation: grant info binds vault_id + key_epoch + grant_id; tampering the epoch breaks the AEAD; re-wrap bumps the epoch and rejects regression; the old grant still opens only the old VK — `stale_grant_cannot_open_new_epoch` (R-1207).
8. Recovery kit file leaks the Secret Key from disk/cloud sync: `studge init` no longer writes `recovery-kit.txt`; the kit is written only to an explicit `--out` path as a self-contained CSP-locked HTML page and never contains the password (R-1208, R-0109).
9. Unauthenticated request endpoint abused for storage exhaustion or enumeration: per-IP (10/h) + per-account (5/h) limits, one active request per account, 16 KiB blob cap, 7-day TTL sweeper, uniform `202` for unknown accounts with nothing stored — relay HTTP `recovery_request_unknown_account_looks_the_same`, `recovery_request_rate_limit_per_ip` (R-1209).
10. OPAQUE re-registration takeover of an existing account via register/finish: requires a signed `RecoveryCompletion` for a completed, uncancelled request; then credentials are replaced and all sessions revoked — relay HTTP `re_registration_without_recovery_is_refused` (409 no proof, 400 malformed, 403 unbacked, 200 + old session 401) (R-1210).
11. Relay stores plaintext somewhere in the new tables: migration 0005 columns are all BLOB ciphertext/CBOR or non-secret metadata (ids, epochs, ISO timestamps, status); the confirmation code is never stored anywhere — `grep`-checked against `recovery_requests` schema, and the code derivation is local-only (D-1203).
12. `delete_emergency_grant` FK violation leaves a half-revoked grant: found in this phase — the grant row was deleted before its referencing rows; fixed to delete access rows, then requests, then the grant (relay HTTP `honest_relay_refuses_early_release` DELETE path).
13. Release-path SQL type mismatch (`contact_id` read as TEXT from a BLOB column) 503s the release: found in this phase — fixed to read BLOB; covered by the same test's released-GET assertion (R-1206).

## Phase 12b self-attack review (recovery + emergency UI)

1. XSS'd frontend invokes a recovery/emergency command outside the registered set: the isolation hook allowlist is exactly the 39 commands registered in `lib.rs` (12 new `recovery_*`/`emergency_*` this phase); anything else throws before IPC — `desktop/tests/isolation.test.ts` parses both files and asserts the sets are equal (R-0711).
2. Hostile device name, grant contact or KT entry rendered as markup: every dynamic value renders as React text; `desktop/tests/recovery-xss.test.tsx` mounts the screen with `<img src=x onerror=…>` grant data and asserts inert escaped text, no execution, and no raw hostile markup in SSR output.
3. Recovery-kit HTML injection through account id, relay URL or timestamps: `buildKitHtml` passes every interpolated value through `escapeHtml`, and the kit page carries a CSP meta `default-src 'none'` with no external resources; the QR encodes the Secret Key only (D-1207).
4. Kit written into a cloud-synced folder (Secret Key leaking into sync): `recovery_kit_write` requires an absolute path, caps the write at 256 KiB, and returns `cloud_warning` for OneDrive/Dropbox/Google Drive/iCloud/Box/MEGAsync paths; the UI shows a critical warning banner (R-1208). Accepted residual: the warning does not block the confirm step (D-1207 says “warning”).
5. Compromised frontend abuses `recovery_kit_write` as an arbitrary-file-write primitive (frontend supplies path + HTML): **found in the Phase 12b self-attack review — now CLOSED (founder fix, same phase).** The command no longer takes a path: `commands::recovery_kit_write` opens the native OS save dialog on the Rust side (`tauri-plugin-dialog` 2.9.0, registered in `lib.rs`; no frontend capability added — the dialog is invoked from Rust only) and writes to the user-picked path via `api::write_kit_file`, which keeps the 256 KiB cap, the `<!DOCTYPE html>` check, the absolute-path requirement and the cloud-folder warning. The frontend sends only the HTML; cancelling the dialog returns `None` (no error). Tests: `api.rs` unit tests (cap, DOCTYPE, relative path, cloud detection, write) and `desktop/tests/recovery-xss.test.tsx` (the invoke carries exactly one argument — the HTML; cancel shows no banner and no error). Residual, accepted: the frontend still supplies the HTML content, so a compromised frontend can ask the user to save attacker-chosen HTML wherever the user picks in the dialog — the user sees the native dialog and the destination, and the Secret Key still reaches the frontend only through the password-gated `recovery_kit_data`.
6. Guardian approval without the out-of-band code, or auto-approve: the approve button stays disabled until a 10-digit code is typed (tested) and Rust rebuilds the approval through `Approval::build`, which refuses a wrong code; the UI never auto-submits anything (R-1201 gate preserved end to end).
7. New Secret Key exposed over IPC or left in JS memory after finish: `recovery_finish` generates and stores the new SK directly in the OS keyring inside Rust; only the recovery proof and a `new_key_stored` bool cross the IPC boundary (D-1204).
8. Emergency grant created for a vault other than the unlocked session's: `emergency_grant` refuses when the requested vault id differs from the session vault (D-1205 binding kept in the UI layer).
9. Lockout guard ignored outside the Recovery screen: `LockoutGuardBanner` surfaces `lockout_warn` on the home and health screens (tested both ways); the keystore device counts only when the Secret Key is actually present in the OS keyring (R-1208).
10. Confirmation code retained on screen/clipboard: **partially CLOSED (founder fix, same phase).** `CopyButton` gained `clearOnExpire`: when set, the OS clipboard is cleared (`writeText("")`) when the 30 s countdown ends, in addition to the caller's DOM wipe. It is enabled for the recovery confirmation code and for the invite/safety codes (which previously wiped only the DOM — the OS clipboard was never cleared anywhere in the app, passwords included). The code itself stays readable on screen across the 72 h out-of-band window (no DOM wipe — that would break the flow). Tests: `design/tests/copybutton.test.tsx` (clear fires, no clear without the prop, refused writes handled) and `desktop/tests/recovery-xss.test.tsx` (the confirmation-code copy clears the OS clipboard after the countdown). Residual, accepted: other copyable values (request seed, ciphertext blobs, links) do not clear the OS clipboard; the password flow's countdown still wipes only JS state. Open question for the founder: extend `clearOnExpire` to the request seed and the password copy flow.
11. Preview demo XSS or secret leakage: `tools/preview/src/recovery-demo.ts` builds DOM with `textContent` only (the repo-policy vitest forbids `innerHTML`), renders only the DEMO ONLY patterned JSON from `recovery_tour --json`, and the preview server binds 127.0.0.1 with `fs.allow` limited to the repo.
12. Pending-recovery banner on the home screen (plan item): **not implemented — blocked by follow-up #80.** Pending requests live on the relay and the desktop cannot see them until relay submission exists; recorded in PROGRESS known gaps rather than faked locally.

## Phase 13 preview — A9: malicious app on the device (draft)

Android adds a caller class the browser threat model only partially covers:
other apps on the same device. A9 can invoke the exported autofill and
credential provider services (the system mediates and permission-gates every
call), read the clipboard, take screenshots, and attempt backup/transfer
exfiltration. A9 cannot read app-private storage, cannot bypass the system
signature permissions on the two exported services, and — like A6 malware on
an unlocked desktop — is out of scope once it runs as the user with full
device access. Rows R-1301..R-1310 (table above) cover the in-scope paths;
R-1309 records the accepted residual (store/Play Integrity verification is
out of scope for v1).

## Strict-parser hardening note (fix/aad-deserialization, D-1306)

CodeQL `rust/unsafe-deserialization` flagged `parse_strict`'s
`ciborium::de::from_reader` on user-provided bytes (core/src/crypto/aad.rs) —
the one alert #92 did not close, because a length check is not a recognized
barrier for that query. Investigation of the query source and its model data
found no recognized guard/sanitizer shape at all (zero barrier models exist),
so the fix is validate-then-materialize: a hand-rolled structural validator
runs before any deserialize call (definite-length top-level map or array —
the SPEC §7 ops push is a bare array, founder-approved after the relay
integration tests caught the map-only oversight — text keys in every map, no
duplicate keys, no indefinite lengths, no tags, depth cap 32,
no trailing bytes, truncation/reserved-encoding rejection), the decode reads
the validated slice with an explicit recursion limit (128, half the library
default of 256; ciborium has no `from_slice`), and the canonical re-encode
equality check is unchanged. Negative tests cover oversize input,
indefinite-length items, duplicate and non-text keys, excess depth, tags,
trailing bytes, truncation, reserved encodings and non-canonical forms;
`core/tests/strict_parser.rs` proves every payload type (AAD, envelopes,
op-log, CXF, backups, recovery/sharing/KT/emergency blobs) still round-trips,
and that typed decoders still reject unknown keys above the generic
validator. Residual, accepted and documented in D-1306: the query cannot
recognize the validator, so the alert clears because the exact modeled free
function is no longer invoked — recorded here rather than suppressed.
Related: `account.rs`'s private `ciborium_value` helper still calls
`from_reader`, but only on AEAD-decrypted bundle entries (authenticated
plaintext), so no untrusted source reaches it; out of scope, agreed with the
founder.

## Phase 13a M2 self-attack review (vault features)

1. Health report leaks plaintext across the FFI: `health_report()` returns ids and machine names only; `health_report_flags_weak_and_reused_without_leaking_secrets` asserts the view's Debug output contains neither test password.
2. Secrets rendered without explicit user action: detail rows mask secret fields; values cross only via `revealField`/`totpCode`, and a repeated reveal of the same field does not cross the FFI again (unit-tested).
3. Clipboard persistence after copy: `SensitiveClipboard` marks the clip sensitive (`EXTRA_IS_SENSITIVE`) and clears it after 30 s, only while it is still the primary clip — content-compared after the M2 instrumented test found the original reference-equality check never fires across Android's parcel round-trip (bug fixed this phase; `clipboardAutoClearMechanism` proves the foreground clear). Platform limitation probed on the API 34 emulator: Android 14 denies clipboard reads to unfocused apps, so the timed clear can be skipped while backgrounded (R-1305 row updated).
4. Screenshots/recents capture secrets: FLAG_SECURE on the whole window (R-1303); screenshot mode is debug-only with a configuration-time release guard (M1, R-1303).
5. Auto-lock bypassed by rotation or in-app navigation: background detection is app-level via `ProcessLifecycleOwner`, not per-Activity `onStop` (founder rule); `AutoLockPolicyTest` covers every idle/grace/screen-off branch and the instrumented smoke test covers idle (1 min), both sides of the 30 s background grace (5 s vs 35 s) and screen off.
6. Idle timer fires while the app is backgrounded (locking during copy-paste): the idle runnable skips while backgrounded; the background-grace path locks on return instead.
7. Editor draft secrets survive cancel/save/lock: draft, revealed map, TOTP code and generated password are cleared on every exit path (unit-tested `lockClearsEveryDecryptedState`, `cancelEditorDropsDraftWithoutSaving`).
8. Edit silently drops data (secret history, custom fields, linked passkeys, URL match rules, created_at): **found in the M2 self-review — CLOSED (founder-approved fix, D-1313).** `apply_update` edits on top of the existing item; unit tests prove history/custom/passkeys/match-rules survival and the rejections (kind change, unknown fields, required-field removal).
9. Kind change or unknown fields smuggled through update: rejected in `apply_update`, never silently re-interpreted (unit-tested).
10. Required field removed through update: rejected in core-ffi and pre-validated in the ViewModel (`MISSING_REQUIRED`, unit-tested).
11. TOTP secret logged or captured: never logged; the editor masks secret fields (`PasswordVisualTransformation`); the detail screen shows only the current 6-digit code, and the smoke test asserts the copied code is 6 digits.
12. Search query or item data leaves the device: core makes no network calls (repo rule 9); the Android vault is local-only until issue #100 (R-1312).
13. Backup/transfer exfiltration of the store file: `allowBackup=false` + `dataExtractionRules` (M1 baseline, unchanged).
14. A dead sync button misleads the user: no sync UI exists; Settings shows a visible "Sync coming later" note (R-1312, D-1311 amendment).
15. Test secrets committed as literals (CodeQL/gitleaks): all test passwords and the TOTP secret are built at run time from fragments (`testPassword()`/`testTotpSecret()` pattern); gitleaks runs over the full branch range before push.

## S3 self-attack review (verified local backup, desktop backend)

1. Torn snapshot from copying an open DB: uses SQLite's online backup API; a write between steps is re-copied by SQLite — tests `snapshot_includes_a_write_made_between_steps` (core), `a_write_during_the_backup_yields_a_consistent_verified_snapshot` (desktop).
2. Overwriting an older backup: unique names + exists-check + `snapshot_to` refuses non-empty targets — tests `a_second_backup_never_overwrites_the_first`, `snapshot_refuses_a_target_that_already_holds_data`.
3. Reporting success on a failed verification: every check failure removes the file and returns a clear error; no record is written — tests `a_backup_that_no_longer_matches_the_live_vault_is_refused`, `backup_requires_the_confirmed_recovery_kit`.
4. Restoring a tampered file: signature/AEAD/integrity verification on a working copy — tests `restore_refuses_a_changed_backup_and_keeps_the_present_vault`, `restore_refuses_a_cut_off_backup_and_keeps_the_present_vault` (R-1213).
5. Restoring another account's or vault's file: bundle unwrap + vault-id set checks — tests `restore_refuses_a_backup_of_a_different_account`, `restore_refuses_a_backup_containing_a_different_vault`.
6. A newer-schema file downgrading the vault: refused at open; an older schema upgrades on the working copy — test `restore_upgrades_an_older_schema_and_refuses_a_newer_one`.
7. A crash mid-restore bricking the vault, or a save during the restore being silently lost: the restore holds SQLite's own EXCLUSIVE lock and overwrites content via the backup API (D-0616) — tests `a_failure_at_every_restore_step_leaves_the_present_vault_usable` (12 injected failure points), `a_save_between_kept_copy_and_overwrite_is_refused_clearly`, `saves_during_the_whole_restore_are_never_lost`, `a_second_process_cannot_write_during_the_restore_window`, `a_failed_rollback_returns_an_error_naming_the_kept_file` (R-1215).
8. A restore forgetting the server head, so a rollback server is accepted: pin merge + engine `RollbackDetected` when pinned ops are missing after a complete pull — core tests `b5_restored_client_*`, `b5_fork_detection_is_not_weakened`; desktop test `server_rollback_after_a_restore_is_still_detected` (R-1214).
9. Sync starting with no backup, or with a backup that no longer covers the live vault: the B5 guard with the every-op rule (`NewBackupNeeded`) — test `guard_refuses_without_a_backup_and_detects_a_changed_file` (R-1216). Open: nothing calls sync yet; the S4+ code must call the guard (D-0614).
10. Path traversal via the file-name input: bare-name + pattern + exists checks — test `restore_refuses_names_that_are_not_plain_backup_files`.
11. Secrets in files, messages or logs: ciphertext-only file, secret-free views and errors, no logging in the backup path — tests `backup_file_contains_no_plaintext`, `backup_messages_contain_no_secrets` (R-1217).
12. Backup file permissions looser than the vault: the temp file is pre-created with the vault's own permissions before any data is written (D-0610).
13. A backup that verifies today but not after an app upgrade (older schema): guard and restore verify on a migrating working copy — test `restore_upgrades_an_older_schema_and_refuses_a_newer_one`.
14. A stale in-memory session after a restore or rollback: the session is refreshed from the locked live connection after the overwrite and from the normal open path after a rollback — covered by the round-trip and failure-injection tests.
15. A full disk mid-backup or mid-restore corrupting the vault or reporting success: SQLITE_FULL maps to `StorageFull`; a failed overwrite leaves the live DB unchanged — tests `a_full_disk_during_the_backup_snapshot_is_a_clean_error`, `a_full_disk_during_the_restore_overwrite_leaves_the_present_vault_usable`, core `a_failed_backup_into_leaves_the_destination_unchanged`.
16. An unreadable pinned head silently treated as "none" (rollback protection lost without a word): `RestoreInfo.server_head` reports `LostUnreadable` — test `restore_reports_an_unreadable_present_pin_as_lost` (D-0617).
17. A restore bringing back an older account bundle (removed device trusted again, older master password valid again) and an older accepted-ops list: OPEN — must be solved before S5 ships; text recorded in R-1218 (B7, no code in this PR).
18. A writer basing a new op on history a restore replaced (found 2026-12-30c, B1): the guard is inside the store (`put_op`/`put_head`/`commit_sync_point` check parents and head tips in the same transaction, both stores) and all 7 production writers write op+head through `commit_sync_point` in one transaction — race tests with a real second writer seen failing pre-fix: CLI binary `add_login_refuses_a_write_based_on_replaced_history`, desktop `share_add_refuses_a_write_based_on_replaced_history`, core-ffi `commit_op_refuses_a_write_based_on_replaced_history` + `import_store_refuses_a_snapshot_with_an_orphan_op`, core-wasm `commit_op_refuses_a_write_based_on_replaced_history`, store-level guard tests (R-1219, D-0623).
19. Orphan ops blocking every backup forever (B2): the backup completes and reports the orphan ids by hash hex in the result and the verification record; any other rejection still fails — `backup_reports_orphan_ops_and_still_completes` seen failing pre-fix (R-1220, D-0619).
20. A second handle on the live file during the locked restore window (POSIX fcntl lock loss on close, B3): no second handle while the lock is held; a damaged present vault keeps the snapshot through the locked connection reported `SnapshotUnverified`; refusal before touching if even that fails — `a_second_process_cannot_write_during_the_restore_of_a_damaged_vault` (real second process) seen failing pre-fix (R-1221, D-0620).
21. No restore path when the vault file is missing or unopenable, `init` overwriting a configured account, `unlock` creating an empty vault, bare `Internal` on a damaged file (B4): `restore_backup_without_vault` (no openable vault needed; full verification before any change; account match; byte copy kept and named; newest-ness stated unprovable), `init` refuses (`AccountExists`) on desktop and CLI, `unlock` refuses empty-vault creation and maps open errors to clear texts — 11 desktop tests + 2 CLI tests seen failing pre-fix (R-1222, D-0621, D-0618 amended).
22. A session-refresh failure after a finished restore reported as a generic failure with a stale session (B5): `RestoredUnlockAgain` + session locked — `restore_reports_restored_unlock_again_when_the_session_refresh_fails` seen failing pre-fix with the generic `Err(Internal)` (R-1223, D-0622).

## Phase 13b self-attack review (autofill)

1. A malicious app binds the autofill service directly and harvests fills: the service is guarded by the system signature permission `BIND_AUTOFILL_SERVICE`; only the system can bind (manifest + instrumented wiring test asserts the permission string).
2. A phishing page gets credentials for a lookalike origin: the origin strings in the structure are app-provided (R-1301), so the caller must first be a verified browser (D-1318) and all credential fields must share one per-field origin (A3); the origin is then matched in Rust core with the PSL (D-0801) — `example.com.evil.io` never matches `example.com`; scheme-bound so https entries never fill on http pages; unit-tested in core (`matching.rs`) and exercised e2e in `AutofillFlowsSmokeTest`.
3. A compat-mode browser (no web domain) gets a package-name fallback fill: fail closed — no origin, no fill (founder-approved, D-1314); `decideFill` unit tests cover every no-origin branch.
4. The service fills while the vault is locked: locked → auth-intent dataset with a placeholder field value only (never applied — AOSP discards the original dataset on any auth result); `decideFill` returns `AuthRequired` before any match data is used; no secrets cross the FFI before unlock; e2e phase 5 proves the auth → unlock → `EXTRA_AUTHENTICATION_RESULT` fill flow.
4b. A malicious app starts the auth activity with forged extras (origin, field ids) and harvests the returned `FillResponse`: `AutofillAuthActivity` is not exported — only the service's immutable `PendingIntent` can launch it; the origin extra is re-validated (`isAllowedOriginUrl`) before matching; on any invalid input the activity returns `RESULT_CANCELED` and nothing is filled.
5. Secrets leak into datasets before unlock or into inline suggestion slices: datasets are built only in the unlocked branch; inline slices carry only the "title — username" label (same text as the classic picker row), never field values.
6. Save drafts leak via Intent extras or persistence: in-process bounded/expiring/single-use registry (R-1314, D-1315); unit-tested (single-use, eviction); the confirmation activity saves only on an explicit tap.
7. A malicious app starts SaveConfirmActivity directly with a forged save id: the activity is not exported; the registry id is opaque and single-use; a forged/absent id finishes canceled without saving.
8. The autofill service logs secrets: no logging anywhere in the autofill package; FFI errors map to static secret-free messages (FfiErrors); gitleaks clean on the full branch range.
9. The debug-only test hooks weaken release: `TestBrowserActivity`, the debug INTERNET permission and cleartext opt-in live in `src/debug` only — release APKs exclude them by source-set construction (verified by inspecting the release manifest merger output); the debug activity is non-exported (D-1315).
10. Auto-lock leaves the service filling after lock: every lock path drops `SharedVaultSession`, which the service reads on every request; a lock between the check and the FFI call fails closed (bridge returns empty/null on `Locked`).
11. Inline suggestions bypass the origin rules: inline presentations are attached to the same datasets built by the same decision path — no separate fill path exists.
12. Test secrets committed as literals: all passwords built at run time (`testPassword()` pattern); gitleaks `protect --staged` clean before every commit and `git --log-opts` clean over the full range.
13. The master password persists in Android's saved screen state (found in the 13b review — CLOSED, R-1316): `rememberSaveable` in `UnlockScreen`, `UnlockForm` and `OnboardingScreen` wrote the password into the saved-state Bundle (system task record, survives process death). Fixed with plain `remember` + on-stop clear + gated IME Done; `PasswordSavedStateTest` proves recreation leaves the field empty on all three screens. Sweep of the whole app for other secrets in `rememberSaveable`/`SavedStateHandle`/`Bundle`: onboarding (fixed here), the Secret Key reveal screen (only a non-secret confirmation Boolean — left as `rememberSaveable` deliberately, no secret data), the item editor, generator and recovery (no saved-state usage); autofill intents carry only origin/AutofillId/inline-spec/save-id, never credentials; `SecretsStore` persists only the Keystore AES-GCM blob in app-private, backup-excluded prefs (R-1307).
14. A hostile app fakes a web origin through ordinary views (R-1301, found 2026-12-30): `ViewStructure.setWebDomain()` is callable by any app on its own views and sets both the web scheme and the domain from app-supplied text, so a hostile app can show a login form claiming a saved login's origin and get the password after one tap. Note the AOSP capture rule found while building the test: a setWebDomain() call only reaches the service when it sits on a CAPTURED node — ViewGroup.populateChildrenForAutofill flattens non-important ViewGroups out of the structure without calling their dispatchProvideAutofillStructure, so the claiming container must be important for autofill (a real hostile app marks it so). Fixed by caller verification (D-1318: system-stamped component + bundled browser allowlist + signing-certificate match, checked on fill and save and re-checked in the auth activity) plus per-field origin consistency (A3) and per-request one-shot immutable PendingIntents (A4). Proven by the debug-only instrumented test `AutofillHostileAppTest`: a `HostileFormActivity` with ordinary views (no WebView) claims the saved login's origin via `setWebDomain` on an important container with username+password hints and asserts it is offered NOTHING, in both unlocked and unlock-to-fill states, with a positive control (the debug test browser must be offered the dataset) so a vacuous pass cannot hide a harness flaw; CI prints the test's diagnostics file on every run. Evidence: pre-fix (CI run 52664817737 on 57042b3, before the caller gate existed) the test FAILED with the hostile app offered FILL_DATASET (unlocked case) and AUTH_ROW (locked case) — the attack reproduced end to end; with the caller gate (5ac489b) the same test passes while the positive control still fills.
