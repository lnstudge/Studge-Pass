# Studge Pass protocol specification (v1)

> **Status:** Phase 1 draft, 2026-11-05. This document is normative for the
> Phase 2–12 implementations once the founder approves the items marked
> **PROPOSED**. Those items are collected in `docs/DECISIONS.md` (D-01xx); the
> brief that fixed the rest of the design is `docs/planning/prompts/01-spec-threat-model.md`.

## 1. Purpose, scope and status

### 1.1 What this document is

This is the wire-level and cryptographic design of Studge Pass v1: how
identities and keys are derived, how vault data is encrypted and authenticated,
how changes form a verifiable history, what the relay is allowed to see, and what
clients must check before they trust anything. It is the source of truth for
implementers. Later phase prompts cite it; tests enforce it.

### 1.2 Design goals

| # | Goal | Consequence in this design |
| --- | --- | --- |
| G1 | **Confidentiality against the relay.** The relay never sees plaintext, the master password, the Secret Key, or any key material. | Everything stored on the relay is ciphertext under keys derived on the client (§4, §5). |
| G2 | **Integrity and authenticity of every byte.** | Every ciphertext is AEAD with bound context (§5.2–5.3); every operation is signed by a certified device key (§6.3). |
| G3 | **Attack detection.** Clients detect modification, reordering, rollback, forking and substitution. | Signed heads, pinned heads on clients, DAG descent checks, per-record AAD (§6.8–6.9). |
| G4 | **No vendor recovery.** The vendor cannot recover a vault, even under compulsion. | The Secret Key never leaves the user's devices and printed recovery kit (§4.2, §10.1). |
| G5 | **Multi-device, offline-first.** Every device can work without the relay and reconcile later. | Operation log with a DAG and deterministic conflict resolution (§6). |
| G6 | **Bring-your-own storage.** Hosted relay, self-hosted relay, or any synced folder. | The sync layer is a `Transport` trait with http, folder and memory implementations (§7.10). |
| G7 | **One cipher suite, no legacy, no downgrade.** | Exactly one suite id, `v1`; unknown versions are rejected (§11.2). |
| G8 | **Auditability.** Small, well-known primitives only. | The crypto inventory in §11; no invented cryptography. |

### 1.3 Non-goals

- **Hiding metadata from the relay.** The relay learns account and vault
  identifiers, device identifiers, operation counts, ciphertext sizes, and
  request timing. §3.2 lists this precisely; §8 of the threat model records the
  residual risk. Hiding it would need padding and cover traffic, which this
  version does not specify.
- **Defending a device that is compromised while unlocked.** See adversary A6 in
  `docs/THREAT_MODEL.md` for why this is out of scope and what it would take.
- **Anonymity.** The relay necessarily learns the client's IP address (unless
  self-hosted or behind a proxy the user controls).
- **Deniability.** A user who can be compelled to reveal the master password and
  the Secret Key reveals the vault. There is no duress mode in v1.
- **Hiding the existence of an account.** Registration is visible to the relay.

### 1.4 Conformance language

`MUST`, `MUST NOT`, `SHOULD`, `SHOULD NOT` and `MAY` are used as in RFC 2119.
Two rules apply everywhere and are not repeated per clause:

1. **Strict parsing.** Unknown fields, unknown enum values, unknown suite ids and
   non-canonical CBOR are rejected. A parser MUST NOT silently drop or coerce
   them.
2. **Fail closed.** Any authentication, decryption, signature, hash or
   head-descent failure is a hard error for the affected record or operation. A
   client MUST NOT continue with partially verified state, MUST NOT "repair"
   data, and MUST NOT fall back to an older format.

## 2. Terminology

| Term | Meaning |
| --- | --- |
| **Account** | One user identity: an `account_id`, a master password, a Secret Key, and the encrypted key bundle stored on the relay. |
| **Device** | One installation of a Studge Pass client with its own Ed25519 device key, certified by the account identity key. |
| **Vault** | A named container of items, with its own 256-bit vault key (VK) and its own operation log. A user has at least one personal vault. |
| **Item** | One record in a vault (login, note, card, identity, Aadhaar/PAN/UPI template, …) with its own 256-bit item key (IK). |
| **Field** | One encrypted attribute of an item (username, password, URL, notes, …). Fields are encrypted individually with the field name bound in the AAD. |
| **Op** | One signed, immutable operation in a vault's operation log: create, update, delete, move, membership or key rotation (§6.1). |
| **DAG** | The directed acyclic graph formed by ops and their `parents` references (§6.4). |
| **Head** | A signed statement of a vault's current tips, total op count and maximum Lamport clock (§6.8). |
| **Pinned head** | The last head a client verified and stored locally; the anchor for rollback and fork detection (§6.9). |
| **Relay** | The untrusted sync server. Stores ciphertext, enforces quotas and authentication, never interprets payloads. |
| **Transport** | The client-side interface through which ops and heads move: HTTP relay, a folder in any synced directory, or memory for tests (§7.10). |
| **MUK** | Master Unlock Key: the 256-bit key derived from the master password and the Secret Key (§4.3). |
| **Auth secret** | The value derived from the MUK and used as the OPAQUE password (§4.4). |
| **AK** | Account Key: a random 256-bit key that encrypts the account's key bundle (§4.5). |
| **VK / IK** | Vault Key and Item Key: random 256-bit keys, each wrapping the next level (§4.9–4.10). |
| **Secret Key** | 128 random bits created on the first device and printed in the recovery kit, formatted `SP1-…` (§4.2). Never sent to the relay. |
| **Recovery kit** | The printable sheet holding the Secret Key and recovery instructions (§10.1). |
| **Guardian** | A person who holds one share of a 2-of-3 recovery split (§10.2). |
| **Safety code** | A short human-comparable digest of two public keys, used to detect key substitution (§9.4). |
| **Key transparency log** | An append-only, Merkle-tree-backed log of public identity keys with consistency proofs (§9.3). |
| **Suite** | The fixed set of algorithms identified by `v1` (§11.2). |
| **Envelope** | The stored form of one ciphertext: suite id, nonce, ciphertext (§5.2). |
| **AAD** | Additional authenticated data: the canonical context that binds a ciphertext to its place (§5.3). |
| **PROPOSED** | A detail this document adds beyond the Phase 1 brief, awaiting founder approval (listed in D-01xx). |

## 3. Trust model

### 3.1 Parties and what is trusted

| Party | Trusted for | Not trusted for |
| --- | --- | --- |
| **The user** | Knowing the master password; keeping the Secret Key and recovery kit safe. | Perfect password hygiene (Argon2id compensates, slowly). |
| **The user's devices** | Holding keys in memory while unlocked; running this specification. | Being malware-free (A6); being physically safe (A5). |
| **The relay** | Availability only. | Confidentiality, integrity, freshness, ordering, completeness. It is treated as a fully malicious attacker (A1). |
| **The network** | Nothing. TLS is used for the HTTP transport, but **correctness never depends on TLS**: every record is authenticated end-to-end. | Confidentiality beyond what TLS provides; integrity. |
| **Other vault members** | Following the protocol for their own devices. | Not reading data they were not granted; not writing valid-looking garbage into a vault they share (A3). |
| **Guardians** | Keeping one recovery share private. | Access to the vault before a recovery is completed (§10.2). |
| **The browser page** | Nothing. Pages are hostile (A4). | Anything about the user's origin, credentials or intent. |

### 3.2 What the relay can see

The relay stores and therefore knows:

- `account_id`, the account's public salt, and the AEAD-wrapped Account Key;
- the list of certified `device_id`s, their public keys, certificates and
  revocation records;
- vault identifiers and, per vault, the number and sizes of operations, their
  Lamport clocks, parent hashes, and the signed heads;
- ciphertext for every op and every key bundle;
- session metadata: token hashes, device binding, expiry, request times, IP
  addresses, user agent.

The relay **never** receives: the master password, any password-equivalent
hash, the Secret Key, the MUK, the auth secret, the Account Key in plaintext,
vault keys, item keys, plaintext item data, plaintext URLs, or the plaintext of
any field. §7.11 restates this as a normative list for implementers.

![Relay trust boundary: devices hold every key; the relay stores ciphertext and
wrapped keys only](diagrams/relay-trust-boundary.svg)

### 3.3 Assumptions

| # | Assumption | If it fails |
| --- | --- | --- |
| A-1 | The OS provides a cryptographically secure random source; clients use `OsRng` only. | Nonce or key reuse could be catastrophic; there is no software fallback by design. |
| A-2 | TLS protects the HTTP transport against passive observers and simple tampering. | The design still detects tampering (AEAD + signatures + heads), but request metadata and availability are exposed. |
| A-3 | The user's master password has some strength; Argon2id at 64 MiB / t=3 / p=1 makes guessing expensive but not impossible for weak passwords. | An attacker with the relay database and the Secret Key can test guesses offline; §4.3 and the threat model quantify this. |
| A-4 | A device that is unlocked and malware-free runs an unmodified client. | A6: out of scope. |
| A-5 | The relay's clock is roughly correct; clients' clocks may drift. | Revocation effective-times and token expiry degrade gracefully; see §4.8 and R-0107. |
| A-6 | At least one device or the printed kit survives the loss of any other device. | Recovery (§10) is the only path back; losing everything is unrecoverable by design (G4). |

### 3.4 Failure policy

Every client MUST treat the following as fatal for the record concerned, and
MUST surface a clear, non-technical error that says what failed and what to do:

- AEAD decryption or tag failure, including AAD mismatch;
- signature verification failure on an op, a head, a certificate or a
  revocation record;
- a head that does not descend from the pinned head (§6.9);
- a non-canonical encoding, an unknown field, an unknown suite or an
  out-of-range length;
- a decrypted payload whose inner type does not match the AAD `record_type`.

A client MUST NOT retry with weaker parameters, MUST NOT accept an older suite,
and MUST NOT continue syncing that vault until the user is told. Data already
verified locally remains usable offline.

## 4. Identities and keys

All randomness in this section comes from `OsRng`. All secrets live in zeroizing
buffers, are never formatted into logs or errors, and are dropped as soon as they
are no longer needed (§11.4).

### 4.1 Identifiers

| Identifier | Size | Generation | Notes |
| --- | --- | --- | --- |
| `account_id` | 16 bytes | UUIDv4 from `OsRng` at registration | Never derived from user data; immutable for the life of the account. |
| `device_id` | 16 bytes | UUIDv4 at first launch of a client | Bound into the device certificate. |
| `vault_id` | 16 bytes | UUIDv4 at vault creation | **PROPOSED** (the brief fixes account and device ids only; D-0109). |
| `item_id` | 16 bytes | UUIDv4 at item creation | Stable across devices; chosen by the creating device. **PROPOSED** (D-0109) |
| `op_id` | 16 bytes | UUIDv4 at op creation | Used for idempotency on the relay (§7.6). **PROPOSED** (D-0109) |

Identifiers are rendered as lowercase UUID strings with hyphens. Uniqueness
relies on 122 random bits; a client MUST reject a duplicate `op_id` with
different content (§6.1).

### 4.2 The Secret Key

**Material.** The Secret Key is **128 random bits** (16 bytes) from `OsRng`,
generated once on the first device and never changed for the life of the
account, **except at a completed recovery (§10.9), where a new Secret Key is
generated and a new recovery kit is printed** (D-1204). It is shown once at creation, printed in the recovery kit, and stored
on each device in the OS keystore where one exists. Because 128 bits need 26
base32 characters (130 bits), the two most significant bits are always zero and
a decoder MUST reject a string where either is set.

**Encoding.** Crockford base32 (alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`),
upper-case on display. On input, hyphens are ignored, lower-case is accepted, and
the Crockford confusions are normalised (`I`, `L` → `1`; `O` → `0`); the letters
`U` is not part of the alphabet and MUST be rejected.

**Printed form.**

```
SP1-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XX
```

That is 27 characters after the `SP1-` prefix: five groups of five data
characters and a final group of two. The first twenty-six characters are the
key (130 bits with the two most significant bits fixed to zero); the last
character is a check character. The final group is therefore the 26th key
character followed by the check.

> **Decided (D-0101, option b).** The founder chose the full 128-bit key with a
> 27-character display rather than a 125-bit key in 26 characters. The printed
> shape above and the checksum below are the result.

**Checksum.** `c = BLAKE3("studge/v1/secret-key-checksum" || ASCII of the 26
key characters)`; the check character is `c[0] mod 32` rendered in the alphabet
above. Decoding MUST reject a string whose checksum does not match, whose length
is not 27 characters after the prefix, whose high two bits are set, or which
contains a character outside the alphabet after normalisation.

**Rules.**

- The Secret Key MUST NOT be sent to the relay, embedded in any request, or
  derived into anything the relay sees.
- It MUST NOT be written to logs, crash reports, analytics or error messages.
- Losing it while keeping the master password still allows unlocking on a
  device that has it stored; losing both is unrecoverable by design (G4).
- It is displayed only at creation and from an explicit “show recovery kit”
  action that requires the master password.

### 4.3 Master Unlock Key (MUK)

**Salt.** `account_salt` is 16 random bytes generated on the client at
registration and stored in clear on the relay. It is public by design: its only
job is to make precomputation attacks account-specific.

**Argon2id.**

```
A = Argon2id(P = UTF8(NFKC(master_password)),
             S = account_salt,
             m = 65536 KiB, t = 3, p = 1, version = 0x13,
             tagLen = 32)
```

**MUK.**

```
ikm = A (32 bytes) || secret_key (16 bytes)      // 48 bytes
MUK = HKDF-SHA256(ikm = ikm, salt = "", info = "studge/v1/muk", L = 32)
```

**Versioning.** The account record stores `kdf = {version: 1, m, t, p}`. A
client MUST reject parameters weaker than the values above (no downgrade) and
MUST reject unknown versions. Raising parameters is a normal, forward-only
upgrade: the client re-derives the MUK with the new parameters and re-wraps the
Account Key (§4.12); the old parameters are then deleted.

**Why the Secret Key is concatenated into the HKDF input.** Argon2id output
alone is crackable offline by anyone who steals the relay database and knows the
salt. Mixing in 128 bits that never reach the relay means an attacker needs both
the database *and* the Secret Key before guessing a password is even possible.

### 4.4 Authentication secret (OPAQUE)

```
auth_secret = HKDF-SHA256(ikm = MUK, salt = "",
                          info = "studge/v1/opaque-password", L = 32)
```

`auth_secret` is the password input to OPAQUE (`opaque-ke`, ristretto255 OPRF,
`argon2` KSF). Because it is already a uniform 256-bit value, the KSF inside
OPAQUE is the **identity** KSF: stretching happened once, in §4.3, and doing it
twice would only hurt unlock time. This is a **PROPOSED** detail (D-0102).

Consequences:

- The relay stores an OPAQUE registration record from which the password cannot
  be recovered, and it never sees `auth_secret`.
- An attacker with the relay database cannot run a password-guessing campaign
  without also having the Secret Key, because `auth_secret` depends on the MUK.
- A wrong password fails at OPAQUE login, before any key material is touched.

### 4.5 Account Key (AK) and the key bundle

**AK** is 32 random bytes generated at registration.

**Wrapping key.**

```
k_ak = HKDF-SHA256(ikm = MUK, salt = "", info = "studge/v1/ak-wrap", L = 32)
AK_env = AEAD(k_ak, AK, nonce = 24 random bytes,
              aad = CBOR{suite: "v1", scope: account_id, record_type: "ak", schema_version: 1})
```

The brief writes this as `AEAD(MUK, AK, …)`; v1 derives `k_ak` first so that no
key is ever used for two purposes (AGENTS.md rule 3). This is a **PROPOSED**
clarification (D-0103).

**Key bundle.** A CBOR map, encrypted under
`k_bundle = HKDF(AK, salt = account_id, info = "studge/v1/key-bundle")`, holding:

| Entry | Contents |
| --- | --- |
| `identity_signing` | Ed25519 private key (§4.6) |
| `identity_encryption` | X25519 private key (§4.6) |
| `identity_kem` | ML-KEM-768 private key (§4.6) |
| `head_pins` | Last verified head per vault (§6.9), as a hint for new devices |
| `device_list` | Certified devices and revocations (§4.7–4.8) |
| `bundle_version` | `1` |

Each entry is its own AEAD envelope with `record_type = "bundle/<entry>"` and
the entry name in the AAD, so entries cannot be swapped or dropped silently. The
bundle is versioned; unknown entries or versions are rejected. Storing
`head_pins` in the bundle is **approved** (D-0104): it gives a brand-new device a
rollback anchor as soon as it fetches the account, with the first fetch being
trust-on-first-use (R-0102). Because that first fetch is unverified, the UI MUST
show **“not yet verified”** next to the vault until a second device or a safety
code confirms the head (Phase 5 implements and tests this).

### 4.6 Account identity keys

| Key | Algorithm | Purpose |
| --- | --- | --- |
| Identity signing key | Ed25519 | Certifies devices, signs revocations, signs key-transparency entries, signs capabilities and sharing invitations (§9.1, §9.6). |
| Identity encryption key | X25519 | HPKE recipient key for CXF export envelopes (suite `v1`); unchanged in Phase 11. |
| Identity KEM key | ML-KEM-768 | 64-byte seed stored in the bundle; source of the X-Wing seed (below). Not used for wrapping directly (D-0105). |
| Identity X-Wing key | X-Wing (X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem-06) | HPKE recipient key for vault-key shares (§9.2). Seed derived as `HKDF(kem_seed, account_id, "studge/v1/xwing-seed")`; not stored separately (D-1101). |

Only the private halves live in the AK-encrypted bundle; the public halves are
published in the key-transparency log (§9.3) and carried in the account record.

### 4.7 Device keys and certification

Every client generates an Ed25519 **device key** on first launch. A device is
usable only once an already-unlocked device has certified it:

```
cert_body = CBOR{suite: "v1", type: "device-cert",
                 account_id, device_id, device_pubkey, created_at}
cert_sig  = Ed25519(identity_signing_key, BLAKE3(cert_body))
```

The `suite` and `type` fields are **PROPOSED** additions (D-0106) for domain
separation: the same identity key signs certificates, revocations and
transparency entries, and a signature must never be replayable in another role.

Enrolment is an explicit user action on the existing device (show a code, scan
or type it, confirm the new device's name). The new device proves possession of
its private key by signing the **BLAKE3 digest** of
`CBOR{suite, type: "device-enroll", account_id, device_id, nonce}` with a
single-use `nonce` issued by the approving device. Every signature in this
protocol covers a digest (D-0207), matching the op hash in §6.3. **PROPOSED**
(D-0107).

A client MUST verify, before trusting any device-signed object: the certificate
signature against the pinned identity key, that `account_id` matches, and that
the device is not revoked. The future-date check (`created_at` not more than
5 minutes ahead of the local clock) applies **only when a device approves a NEW
certificate** (S2-B.3, 2026-12-24). Certificates read back from our own
encrypted bundle are verified for signature, account and revocation but **not**
against the local clock: opening the vault must never depend on it, because a
computer whose clock is behind a certificate's date must still unlock.

`created_at` on certificates, ops and heads is **advisory** (S2-B.1,
2026-12-24): a client never rejects, delays or reorders an object because its
date is in the future or the past. The revocation cut-off (§4.8) compares the
object's own `created_at` with the revocation's `revoked_at` — two signed
values — never with the local clock.

### 4.8 Device revocation

A revocation is an append-only record signed by the **identity signing key**:

```
rev_body = CBOR{suite: "v1", type: "device-revocation",
                account_id, device_id, revoked_at, reason}
rev_sig  = Ed25519(identity_signing_key, BLAKE3(rev_body))
```

Rules:

- Clients MUST reject every op and every head whose `created_at` is at or after
  `revoked_at` for that device, and MUST reject any certificate for the device
  issued after `revoked_at`.
- A device MAY revoke itself (signing with its own device key as well), which is
  what a “sign out everywhere else” flow uses.
- Revocations are never deleted. Re-adding a revoked device id is forbidden; a
  reinstalled device gets a new `device_id`.
- Because clocks drift, an attacker-controlled device can backdate or forward-
  date a few ops around the revocation instant; the residual risk is R-0107.

### 4.9 Vault keys (VK)

A vault key is 32 random bytes created with the vault.

**Owner wrapping.**

```
k_vk = HKDF-SHA256(ikm = AK, salt = vault_id, info = "studge/v1/vk-wrap", L = 32)
VK_env = AEAD(k_vk, VK, nonce,
              aad = CBOR{suite, scope: vault_id, record_type: "vk-owner", schema_version})
```

Salting with `vault_id` gives every vault its own wrapping key, so a nonce
collision in one vault cannot affect another. **PROPOSED** (D-0108).

**Shared wrapping (Phase 11).** For a shared vault, the VK is wrapped with HPKE
(RFC 9180) to each member's identity encryption key; the HPKE `info` field
carries `CBOR{suite, scope: vault_id, record_type: "vk-share", member_id,
key_epoch}` so a wrapped key cannot be replayed to another member or epoch.

### 4.10 Item keys (IK) — reserved in v1

The key hierarchy defines an item key so that one item can be shared, moved or
re-keyed without touching the vault:

```
k_ik = HKDF-SHA256(ikm = VK, salt = item_id, info = "studge/v1/ik-wrap", L = 32)
IK_env = AEAD(k_ik, IK, nonce,
              aad = CBOR{suite, scope: vault_id, item_id, record_type: "ik", schema_version})
```

Under that key, fields would be encrypted with
`k_field = HKDF-SHA256(ikm = IK, salt = item_id, info = "studge/v1/item-field")`,
with the field name in the AAD (§5.3), so moving a field to another item fails
authentication and rekeying an item is a 32-byte rewrap rather than a
re-encryption of all its fields.

**In v1 these records are not written.** An op carries the whole item — one
self-contained snapshot sealed under the vault's `op-payload` key (§6.1) — so
there is no item key envelope and no per-field ciphertext on the wire or on
disk (D-0303). The derivations above and the `ik` / `item-field` record types
stay implemented and tested in the crypto layer, and Phase 5 introduces the
records themselves when per-item records travel between devices. A future
version that writes them does so behind a schema-version bump, never silently.

### 4.11 Key hierarchy

```
master password ──► Argon2id ──┐
                               ├──► HKDF ──► MUK ──► k_ak ──► AEAD ──► AK
Secret Key (128 bits) ─────────┘              │                        │
                                              └──► auth secret         ├──► account identity keys
                                                  (OPAQUE)             │    (Ed25519, X25519, ML-KEM)
                                                                       │
                                                                       └──► k_vk(vault) ──► AEAD ──► VK
                                                                                                     │
                                                                              k_ik(item) ──► AEAD ──► IK
                                                                                                     │
                                                                                    k_field ──► AEAD ──► field ciphertext
```

See `docs/diagrams/key-hierarchy.svg` for the rendered diagram:

![Key hierarchy: password + Secret Key to MUK to AK to vault keys to item
keys](diagrams/key-hierarchy.svg)

### 4.12 Rotation and lifecycle

| Event | What happens |
| --- | --- |
| Password change | New `account_salt`, new Argon2id run, new MUK; the AK envelope is re-wrapped and the old one deleted. The Secret Key is unchanged. |
| Completed recovery | New Secret Key + new kit (§10.9, D-1204); new `account_salt`, new MUK, new AK envelope, new OPAQUE record signed by the identity key; old sessions revoked; guardians re-armed at `recovery_epoch + 1` |
| KDF parameter upgrade | Same flow as a password change, with stronger parameters. Forward-only. |
| Adding a device | New device key + certificate; the AK is *not* rotated (the new device receives the bundle through the normal encrypted sync). |
| Revoking a device | Signed revocation; no key rotation (a revoked device already had the keys). |
| Removing a vault member | VK rotation (§9.5); new `key_epoch`; history encrypted under the old epoch stays readable to whoever had it (R-0105). |
| Item edit | Field values re-encrypted with fresh nonces under the existing IK; IK wrapped again only if the vault key changed. |
| Account deletion | Relay-side delete request; local data wiped separately by the client. |

## 5. Encryption format

### 5.1 Suite `v1`

| Role | Algorithm | Parameters |
| --- | --- | --- |
| AEAD | XChaCha20-Poly1305 | 24-byte nonce, 16-byte tag appended to ciphertext |
| Password KDF | Argon2id | v=0x13, m=64 MiB, t=3, p=1, 32-byte output (§4.3) |
| Sub-key derivation | HKDF-SHA256 | labels below |
| Hashing | BLAKE3-256 | unkeyed, domain-separated by a label prefix or a `type` field |
| Signatures | Ed25519 (RFC 8032) | 32-byte public key, 64-byte signature |
| PAKE | OPAQUE (ristretto255, identity KSF) | §4.4 |
| Public-key encryption | HPKE (RFC 9180) | X25519 / HKDF-SHA256 / ChaCha20-Poly1305 (§9.2) |
| Serialisation | Deterministic CBOR (RFC 8949 §4.2.1) | strict parser |

The suite id is the string `v1`. Every envelope, op, head, certificate and
revocation carries it. A client MUST reject any object whose suite is missing,
unknown, or not exactly `v1`.

### 5.2 The envelope

Every ciphertext is stored as a CBOR map with exactly three fields:

```cddl
envelope = { "suite": "v1", "nonce": bstr .size 24, "ct": bstr }
```

- `ct` is the XChaCha20-Poly1305 output **including** the 16-byte tag, so the
  minimum length is 16 bytes.
- The nonce is 24 bytes from `OsRng` for every encryption. Nonces are never
  counters, never derived from content, and never reused with the same key. With
  192 random bits, the birthday bound is irrelevant for any realistic vault.
- The map is canonical CBOR; parsers MUST reject extra fields, duplicate keys,
  wrong lengths and non-canonical encodings.

### 5.3 Additional authenticated data (AAD)

The AAD binds a ciphertext to exactly one place in the data model. It is
**reconstructed from local context**, never copied from the message being
verified:

```cddl
aad = { "suite": "v1",
        "scope": bstr,            ; account_id or vault_id
        "item_id": bstr / null,   ; null when the record is account- or vault-level
        "record_type": tstr,
        "field_name": tstr / null,
        "schema_version": uint }
```

`record_type` is a closed enumeration: `ak`, `bundle/<entry>`, `vk-owner`,
`vk-share`, `ik`, `item-field`, `op/item`, `op/item-delete`, `op/item-move`,
`op/membership`, `op/key-rotation`, `recovery-share`, `recovery-envelope`,
`emergency-grant`, `kt-entry`. Anything else is rejected.

Rules:

- The AAD MUST contain the suite, the account or vault id, the item id (or an
  explicit `null`), the record type and, for per-field encryption, the field
  name.
- Two records that differ only by field name, item, vault or type produce
  different AADs and therefore cannot be swapped without a tag failure.
- The `schema_version` lets a future record shape coexist; v1 is `1` and a
  client MUST reject records with a version it does not implement.

### 5.4 HKDF labels

All purpose labels are `studge/v1/<purpose>` and live as constants in exactly
one file (`core/src/crypto/labels.rs`, Phase 2):

| Label | Used for | Salt |
| --- | --- | --- |
| `studge/v1/muk` | MUK from Argon2id output + Secret Key | empty |
| `studge/v1/opaque-password` | auth secret from MUK | empty |
| `studge/v1/ak-wrap` | AK wrapping key from MUK | empty |
| `studge/v1/key-bundle` | key-bundle key from AK | `account_id` |
| `studge/v1/vk-wrap` | VK wrapping key from AK | `vault_id` |
| `studge/v1/ik-wrap` | IK wrapping key from VK | `item_id` |
| `studge/v1/item-field` | field key from IK | `item_id` |
| `studge/v1/op-payload` | op payload key from VK | `vault_id` |
| `studge/v1/vault-key-id` | BLAKE3 derive-key label for an op's `key_id` (§6.1a) | — |
| `studge/v1/vk-share` | HPKE `info` context for shared vaults | — |
| `studge/v1/recovery-share` | guardian share encryption context | — |
| `studge/v1/recovery-ak` | `k_rec` envelope wrap key from the Recovery Key `S` (§10.2) | `account_id` |
| `studge/v1/recovery-confirm` | recovery confirmation-code XOF input (§10.7) | — |
| `studge/v1/recovery-policy` | signature domain for the recovery policy (§10.6) | — |
| `studge/v1/emergency-grant` | emergency-access grant context | — |
| `studge/v1/kt-entry` | key-transparency leaf context | — |
| `studge/v1/safety-code` | safety-code digest | — |
| `studge/v1/secret-key-checksum` | printed Secret Key checksum | — |
| `studge/v1/device-cert`, `-enroll`, `-revocation` | signature domain strings | — |

No key is used for two labels; no label is derived from another label's output
except along the hierarchy in §4.11.

### 5.5 What is encrypted where

| Stored object | Protection |
| --- | --- |
| Account record: `account_id`, `account_salt`, `kdf` params | plaintext, public by design |
| Account record: AK envelope, key bundle | AEAD under MUK-derived and AK-derived keys |
| Device list, certificates, revocations | Ed25519 signatures (public data) |
| Vault ops | payload AEAD under the vault's `op-payload` key; op header signed |
| Vault head | Ed25519 signature (public data) |
| Item key envelopes | *reserved, not written in v1* (§4.10, D-0303); AEAD under the vault's `ik-wrap` key when introduced |
| Item fields | *reserved, not written in v1* (§4.10, D-0303); in v1 the field map travels inside the op payload |
| Vault key for shared members | HPKE to each member (Phase 11) |

What remains visible to the relay: ids, sizes, counts, `lamport`, `created_at`,
`kind`, parent hashes. That is the metadata surface recorded as R-0101.

### 5.6 Field-level rules

- In v1 an op carries the item's whole field map as one snapshot under the
  vault's `op-payload` key (§4.10, D-0303). The per-field rule below describes
  the record format reserved for Phase 5: when field records travel, every field
  is encrypted separately, and empty fields are omitted from the map, never
  stored as empty ciphertext.
- The field name is authenticated but **not** encrypted, because the relay never
  needs it and clients need it to render; it is part of the AAD and the op's
  encrypted payload, never of the relay-visible header. (If a future version
  wants to hide field names from a local attacker, it can encrypt the map keys
  as an opaque blob.)
- A field value is at most 1 MiB; an item has at most 256 fields; an op payload
  at most 1 MiB. Limits per D-0110 (approved), enforced by clients and the relay.
  These per-record caps sit inside the account storage quota in §7.7.
- Field names come from the item template (`password`, `username`, `url`, …),
  not from free text. Clients MUST render the template's label for a known field
  name and MUST NOT display an unknown field name as a trusted label; an unknown
  name is shown inside a generic “additional field” area with the name quoted
  (R-0114).

### 5.7 Hashing

BLAKE3-256 everywhere for our own structures: op hashes, head hashes,
certificate and revocation bodies, the Secret Key checksum, safety codes. SHA-256
appears only inside primitives that specify it (OPAQUE, HKDF, HPKE, TLS). A
digest is never compared with `==`; comparisons use `subtle` (§11.4).

### 5.8 Decryption failure

A tag failure, an AAD mismatch, a wrong inner type, a bad length or a
non-canonical encoding is fatal for that record: the client zeroizes any partial
plaintext, reports a clear error, and refuses to use the record. It MUST NOT try
another key, another nonce, another suite or a “repair” path.

## 6. Vault operation log

### 6.1 The operation

```cddl
op = { "suite": "v1",
       "vault_id": bstr .size 16,
       "op_id": bstr .size 16,
       "parents": [* bstr .size 32],   ; sorted ascending, 0..16 entries
       "lamport": uint,
       "device_id": bstr .size 16,
       "created_at": tstr,             ; RFC 3339 UTC, e.g. 2026-11-05T09:30:00Z
       "kind": tstr,                   ; closed enum below
       "item_id": bstr .size 16 / null,
       "key_id": bstr .size 16,        ; schema_version 2 only (§6.1a)
       "schema_version": uint,         ; 1 or 2 (§6.1a)
       "payload": bstr }               ; an envelope (§5.2)
```

`kind` is one of `create`, `update`, `delete`, `move`, `membership`,
`key_rotation`. The payload's inner `record_type` MUST match the kind
(`op/item`, `op/item-delete`, `op/item-move`, `op/membership`,
`op/key-rotation`); a mismatch is fatal. `membership` and `key_rotation`
payloads are defined in §9.1/§9.5 (Phase 11) and carry no `item_id`;
`move` stays rejected in v1 (D-0305).

A stored op is the canonical CBOR of `op` followed by a `sig` field of 64 bytes.
The signature is computed over the op **without** `sig`.

### 6.1a Op schema versions and `key_id`

- Every newly written op is **schema_version 2** and carries `key_id`.
  Version-1 ops (no `key_id`) remain valid forever: their bytes and their hash
  are unchanged, and they are always opened with the vault's **first** key.
- `key_id` = the first 16 bytes of a BLAKE3 derive-key hash with the label
  `studge/v1/vault-key-id` over `vault_key || vault_id`. It is part of the
  canonical bytes, and therefore of the op hash and the signature.
- An unknown `schema_version` is refused with a clear error. A version-1 op
  carrying a `key_id`, or a version-2 op without one, is refused as malformed.
- A client opens an op **only** with the key whose `key_id` matches (computed
  over the op's own, signed `vault_id`). It MUST NOT try one key after another.
  A key that does not match gives its own clear error — "operation needs a
  vault key this client does not have" — that names no secret and must not look
  like damaged data. The caller's expected vault id stays enforced by the AAD
  (§5.3), so a wrong vault id is a binding failure, not a missing-key error.
- Why a key id and not `key_epoch`: an epoch number does not name a key.
  `share add` raises `key_epoch` without creating a new key, and two offline
  owner devices can create the same epoch number with different keys.
  `key_epoch` keeps its present meaning for membership only (§9.5); ops name
  the key itself.
- Known-answer vectors for `key_id`, for one version-2 op and for one
  version-1 op are pinned in the repo: `core/src/oplog/op.rs` tests
  `k1_key_id_known_answer`, `k1_v2_op_known_answer`, `k1_v1_op_known_answer`.
  The relay must accept and return version-2 ops unchanged; this is tested
  through the real HTTP path (`k1_version_2_ops_round_trip_through_the_relay_unchanged`).
- **The vault's first key** (the key version-1 ops open with) is identified
  once per unlock as the stored key that opens the **genesis op** — a root op
  with no parents. A version-2 genesis names its key; a version-1 genesis is
  opened with each stored key once, and the one that opens it is first. If no
  stored key opens it, the first key is missing: a clear error, not damaged
  data. All real version-1 ops were written before any rotation ever shipped,
  so every one of them was sealed with the vault's only — first — key; from
  now on every new op is version 2 and names its key, so the ambiguity never
  recurs.

### 6.1b Local key storage (schema v3)

- A client keeps **every** vault key it has ever held for a vault, stored by
  `(vault_id, key_id)`. A new key never overwrites an old one.
- After unwrapping a stored key the client recomputes its `key_id` and
  **refuses the key if it does not match** the row it was stored under: the
  local key store is corrupt or was tampered with ("a stored vault key does
  not match its key id"), never silently used.
- Local schema **v3** migrates v1 and v2 databases in **one transaction**.
  Pre-v3 key rows carry no `key_id` (computing one needs the unwrapped key,
  which the store does not have at open time), so they migrate under a
  reserved legacy sentinel and are **re-keyed at first unlock** in one
  transaction: the row moves to its computed `key_id`. A failure at any point
  leaves the old database completely unchanged. Snapshots (Android,
  extension) carry `(vault_id, key_id, envelope)` rows; snapshots written
  before v3 still open — their two-string rows import under the sentinel.
- Which key new ops are written with follows the **K4 rule** (§9.5): the
  held key that no rotation op in the vault's own history names. A rotation
  op names the key it retires, so the newest key is the one no rotation
  names. Zero candidates with an empty keyring is "key unavailable"; zero
  with keys held means every held key was retired ("no current vault key");
  more than one candidate means concurrent rotations — see §9.5. A client
  never guesses between keys.

### 6.2 Canonical encoding and hashing

- Deterministic CBOR per RFC 8949 §4.2.1: shortest integer forms, definite
  lengths only, map keys sorted by encoded length and then bytewise, no duplicate
  keys, no tags, no floats, no indefinite strings.
- `parents` are sorted ascending bytewise before encoding, so two clients that
  merge the same history produce identical bytes.
- `op_hash = BLAKE3(canonical_bytes(op without sig))` — exactly as the brief
  specifies; the `suite` field inside the op prevents cross-protocol reuse.

### 6.3 Signatures

```
sig = Ed25519(device_signing_key, op_hash)
```

Verification is against the device key in the device's certificate (§4.7) after
checking that the certificate chains to the pinned identity key and that the
device is not revoked at `created_at` (§4.8). A client MUST verify the signature
before using any field of the op, including its `parents`.

### 6.4 The DAG

- The first op of a vault (genesis) has `parents = []`.
- Every later op references between 1 and 16 parents that the client has already
  verified. A client MUST reject an op whose parent is unknown; a relay that
  withholds a parent therefore produces a detectable error, not a silent gap.
- The vault state is the set of all ops reachable from the current heads.
- A client that has never seen a vault accepts the genesis op only from a head
  that chains to it; it does not accept a “middle” of a history as a start.

### 6.5 Lamport clocks

- Genesis: `lamport = 1`.
- Otherwise `lamport = 1 + max(lamport of parents)`.
- A client MUST reject an op whose `lamport` differs from that rule (no
  inflation, no reuse).
- `created_at` is advisory: it is used for display and for revocation cut-offs,
  never for ordering.

### 6.6 Conflict resolution

Two item versions conflict when neither is an ancestor of the other. The winner
is the op with the highest `(lamport, device_id, op_hash)` tuple, comparing
`device_id` as 16 raw bytes and `op_hash` as 32 raw bytes; the hash tiebreak
keeps the order total when one device emits two ops at the same Lamport clock.
The rule is total, deterministic and identical on every client, so
all devices converge without coordination. The winner only decides which version
the plain item list shows; it never ends a conflict (below).

**Conflicts are reported, never silently resolved.** An item is conflicted when
it has more than one open version (defined below). Every competing version is
reported to the user, including a delete (a version with no item), and nothing
disappears while the conflict is open.

**Only an explicit `resolve` op may end a conflict** (A1, founder
2026-12-27). An *open version* of item X in a history is a version of X that
no other op in that history supersedes. A non-`resolve` op on X (update or
delete) looks at the open versions of X in its OWN history — all its
ancestors, not only its direct parents, and ancestry may run through other
items' ops. If there is exactly one, it supersedes that version. If there are
two or more, it supersedes NOTHING and is itself shown as one more version,
so no edit is ever hidden. A `resolve` op supersedes every version of X in
its own history — so a conflict can never become impossible to resolve — and
never a version it has not seen: a competing version that arrives later is
still shown, and two concurrent resolves conflict with each other. The result
depends only on the ops, never on the order in which they arrive. In
particular, a plain update or delete built on top of versions that were
joined by an op of ANOTHER item does not end the conflict. Clients MUST
refuse a plain `update` or `delete` on a conflicted item with a clear error
until the user resolves the conflict. The computation is purely structural,
so every device reaches the same result whatever order the ops arrived in.

**Resolve-to-delete.** A `resolve` op carries the chosen snapshot as its
payload. An EMPTY payload is an explicit resolve-to-delete: the user chose
“keep it deleted” and the item stays deleted. Any other payload MUST parse
strictly as an item snapshot; a resolve payload that is neither empty nor a
valid snapshot is a hard error, never a silent delete. An empty payload on
any other op type that needs one (create, update) is likewise a hard error.

**Rejected ops.** An op that fails verification is never stored by a client
(verify first, then store) and is never silently dropped when loading: it
stays on disk, is counted, and is surfaced to the user. Ops this device has
already verified and accepted are not re-judged on reopen (saved acceptance
marks; signatures are still checked), so removing a device never makes its
accepted ops disappear from devices that already accepted them. Editing
beside a rejected op is safe: new ops build only on verified heads, and a
published head never names an op the relay has not confirmed. Sharing —
exporting this device's history to another device — MUST refuse while
rejected ops exist, so a partial view is never shared silently.

### 6.7 History

Losing versions are never deleted: they remain ops in the DAG and are shown in
the item's history. The UI MAY collapse them, but the protocol keeps them, which
is what makes “an attacker cannot make a change disappear” true.

### 6.8 Vault heads

```cddl
head = { "suite": "v1",
         "type": "vault-head",
         "vault_id": bstr .size 16,
         "heads": [1* bstr .size 32],
         "op_count": uint,
         "lamport_max": uint,
         "device_id": bstr .size 16,
         "created_at": tstr }
head_sig = Ed25519(device_signing_key, BLAKE3(canonical(head)))
```

- `heads` lists the current tips of the DAG (at least one).
- `op_count` is the number of ops in the vault; `lamport_max` the highest
  Lamport clock seen.
- The head is replaced with compare-and-swap: `PUT /v1/vaults/:id/head` carries
  the hash of the head it replaces; the relay answers `409` if it disagrees
  (§7.4). This prevents two devices from silently overwriting each other on the
  relay, but it is **not** a security control: the relay can still serve an old
  head, which §6.9 detects.

### 6.9 Head pinning, rollback and fork detection

A client stores the last verified head per vault (`pinned_head`), locally and as
a hint in the key bundle. On every sync it MUST check, in this order:

1. The returned head verifies (signature, suite, vault id, device not revoked).
2. Every `heads` entry exists among the ops the client now has.
3. Each pinned head hash is **reachable by following parents** from some new
   head. If it is not, the relay is serving a history that does not descend from
   what the client saw — a rollback — and the client MUST refuse to sync.
4. `op_count` and `lamport_max` are not lower than the pinned values.
5. Every new op verifies: canonical encoding, hash, signature, parents known,
   Lamport rule, kind/inner-type match, payload AEAD under the vault key.

If two different heads with the same `op_count` appear (for example from two
relays or two accounts of the same vault), neither descending from the other,
that is a fork: the client MUST stop, keep its pinned head, and tell the user.

A brand-new device has no pin. It takes the `head_pins` hint from the account
bundle (§4.5) and verifies internal consistency, but the *first* fetch is
trust-on-first-use; see R-0102. Until a second device or a safety code confirms
the head, the UI labels the vault **“not yet verified”** (D-0104, Phase 5); it
MUST NOT present a first-sync vault as verified.

**Freeze.** A relay can also do nothing: keep serving the pinned head forever
while newer ops exist elsewhere. That is indistinguishable from “no changes”
without a second channel, so it is listed as R-0106; a second device or the
folder transport is the practical detection path.

### 6.10 Compaction (deferred)

v1 keeps every op forever. Clients MAY cache a materialised state locally, but
there is no server-side compaction and no snapshot op kind. A future version can
add snapshots behind a new `kind` and a schema-version bump; doing it now would
add a second way to reconstruct history and a second way to get it wrong
(D-0111). Quotas (§7.7) bound growth per vault.

### 6.11 Limits

| Limit | Value |
| --- | --- |
| Ops per push request | 100 |
| Parents per op | 16 |
| Op payload (plaintext) | 1 MiB |
| Head size | 16 KiB |
| `created_at` skew accepted | 5 minutes, **NEW certificate approval only** (S2-B.1/B.3, 2026-12-24) |

Received ops and heads are never rejected, delayed or reordered because of
their `created_at` (advisory, S2-B.1). The relay keeps its own 24 h future
sanity limit (§7.6); a client whose clock disagrees with the relay's `Date`
header by more than 5 minutes reports a clock warning (S2-B.4) but never
changes any date from the relay's value.

## 7. Relay API

### 7.1 Transport profile

- HTTPS (TLS 1.3 preferred, 1.2 minimum) for the hosted relay; a self-hosted
  relay MAY run behind a reverse proxy that terminates TLS. Correctness never
  depends on TLS (§3.1).
- Control messages are JSON (`application/json; charset=utf-8`), parsed strictly
  with unknown fields rejected. Ops and heads are CBOR
  (`application/cbor`).
- Authentication is a bearer token in `Authorization`; there are no cookies and
  no CSRF surface.
- Everything lives under `/v1`. A request to an unknown path, method or media
  type is rejected with the generic error shape (§7.8).
- Request bodies are capped at 8 MiB and every array has an explicit maximum
  (§7.7).

### 7.2 Registration (OPAQUE)

Registration is a two-message OPAQUE flow (`opaque-ke`, ristretto255). The
client generates `account_id`, `account_salt`, the AK and the identity keys
before it starts; the relay never sees any of them in the clear.

1. `POST /v1/register/start` with the OPAQUE `RegistrationRequest` for
   `auth_secret` (§4.4). Response: the server's `RegistrationResponse`.
2. `POST /v1/register/finish` with the OPAQUE `RegistrationUpload` and the
   account record: `account_salt`, `kdf` parameters, AK envelope, key bundle,
   identity public keys, the first device's certificate.

The relay creates the account atomically and answers `201`. A duplicate
`account_id` is `409`. Registration is rate-limited per IP; there is no account
enumeration because the response shape is identical for “created” and “could
not be created”.

### 7.3 Login and session tokens

1. `POST /v1/login/start` with `account_id`, `device_id` and the OPAQUE
   `CredentialRequest`. Response: `CredentialResponse`.
2. `POST /v1/login/finish` with the `CredentialFinalization`. Response:
   `{token, expires_at}`.

Token rules:

- 256 random bits from `OsRng`, returned exactly once, never logged.
- The relay stores only `SHA-256(token)` and compares in constant time.
- Lifetime 24 hours; a new login replaces the previous token for that device.
- Bound to `device_id`; a token for a revoked device is rejected and deleted.
- `DELETE /v1/sessions/current` ends a session early. **PROPOSED** endpoint
  (D-0112); without it, logout is only client-side.
- Failed logins are counted per account and per IP; after the limits in §7.7 the
  relay answers `429` or the generic `401`, never a message that distinguishes
  “wrong password” from “no such account”. For an unknown account the relay runs
  a dummy OPAQUE exchange with a random secret so timing does not reveal
  existence. **PROPOSED** (D-0113).

### 7.4 Endpoints

| Method & path | Auth | Request | Response |
| --- | --- | --- | --- |
| `POST /v1/register/start` | — | `{account_id, registration_request}` | `{registration_response}` |
| `POST /v1/register/finish` | — | `{account_id, registration_upload, account_record}` | `201 {account_id}` |
| `POST /v1/login/start` | — | `{account_id, device_id, credential_request}` | `{credential_response}` |
| `POST /v1/login/finish` | — | `{account_id, device_id, credential_finalization}` | `{token, expires_at}` |
| `GET /v1/account` | token | — | account record (§7.5) |
| `PUT /v1/account` | token | full account record + `If-Match: version` | `200` or `409` |
| `POST /v1/devices` | token | `{certificate, device_pubkey, enrolment_proof}` | `201` |
| `DELETE /v1/devices/:device_id` | token | `{revocation_record}` | `200` |
| `POST /v1/vaults/:vault_id/ops` | token | CBOR array of ops (≤ 100) | `{accepted, rejected:[{op_id, reason}], head}` |
| `GET /v1/vaults/:vault_id/ops?since=<cursor>&limit=<n>` | token | — | CBOR map `{"ops": [...]}` + `next-cursor` header (pages bounded by count and bytes) |
| `GET /v1/vaults/:vault_id/head` | token | — | `{head, head_hash}` |
| `PUT /v1/vaults/:vault_id/head` | token | head + `If-Match: <head_hash>` | `200` or `409` |
| `DELETE /v1/account` | token | `{confirmation: "delete"}` | `202` |
| `POST /v1/keys` | token | signed `kt_entry` (§9.3) | `201 {seq}` |
| `GET /v1/keys/:account_id` | token | — | `{entry, entry_sig, inclusion_proof, sth, sth_sig}` |
| `GET /v1/kt/sth` | token | — | `{sth, sth_sig}` |
| `GET /v1/kt/consistency?from=<n>&to=<m>` | token | — | `{proof}` |
| `POST /v1/invites/:invite_id/accept` | token | `acceptance` (§9.6; never the code) | `202` or `410`/`429` |
| `GET /v1/invites/pending` | token | — | array of pending acceptances for the caller's invites |
| `POST /v1/invites/:invite_id/consume` | token | — | `200` (marks single-use; owner's client calls this after the MAC verifies) |
| `PUT /v1/recovery/policy` | token (owner) | signed recovery policy (§10.6) | `200` |
| `GET /v1/recovery/policy` | token | — | policy or `404` |
| `PUT /v1/recovery/envelope` | token (owner) | `k_rec` envelope (§10.2) | `200` |
| `POST /v1/recovery/shares` | token (owner) | sealed guardian shares (§10.2) | `201` |
| `GET /v1/recovery/share` | token (guardian) | — | own sealed share or `404` |
| `POST /v1/recovery/request` | — (unauthenticated; §10.11) | recovery request (§10.7) | `202`, same shape for unknown accounts |
| `GET /v1/recovery/request/:id` | — | — | request status |
| `POST /v1/recovery/request/:id/approve` | token (guardian) | sealed approval + signature (§10.8) | `201` |
| `GET /v1/recovery/request/:id/approvals` | — | — | released only after the window ends (§10.3) |
| `POST /v1/recovery/request/:id/cancel` | token (owner device) | signed cancellation | `200` |
| `GET /v1/recovery/pending` | token | — | active request for the account (§10.3, R-0111) |
| `POST /v1/emergency/grants` | token (owner) | signed grants (§10.4) | `201` |
| `GET /v1/emergency/grants` | token | — | list |
| `DELETE /v1/emergency/grants/:id` | token (owner) | signed revocation | `200` |
| `POST /v1/emergency/requests` | token (contact) | access request | `201` |
| `POST /v1/emergency/requests/:id/reject` | token (owner) | signed rejection | `200` |
| `GET /v1/emergency/requests/:id` | token (contact) | — | wrapped keys only after the waiting period (§10.4) |
| `GET /v1/emergency/pending` | token (owner) | — | open emergency requests |

Phase 11 additions (D-1104/D-1105/D-1107):

- `POST/GET /v1/vaults/:vault_id/ops` additionally require the session's
  account to be the vault owner or a row in `vault_members` (migration 0004).
  That table is access control only; membership truth is the op log (§9.1).
- The KT log (`kt_log`) and invite tables are append-only: no UPDATE/DELETE
  path exists in code or SQL.

Semantics that matter:

- **Ops are append-only.** The relay never updates or deletes an op except when
  the whole account is deleted. `(vault_id, op_id)` is unique; re-sending the
  same bytes is idempotent (`accepted`), re-sending different bytes under the
  same `op_id` is `409`.
- **Ordering.** `GET ops` returns ops ordered by `(lamport, op_hash)` — every
  parent precedes its children because a parent always has a strictly smaller
  lamport. The cursor is the last returned `op_hash`, i.e. a position in that
  order, not an insertion position: an op that arrives late with a low lamport
  sorts *before* a cursor that has already passed it, so a cursored pull can
  miss it. Clients detect the gap through the head check (the head references
  an op they do not have) and re-fetch from the beginning — correctness never
  depends on the cursor.
- **Head compare-and-swap.** `PUT head` requires `If-Match` with the hash of the
  head it replaces (`*` only for the first head). A mismatch is `409` and the
  client re-reads the head. This is a lost-update guard, not a security control.
- **Device removal** requires a signed revocation record (§4.8); the relay
  verifies the record's structure and that the signer is the account identity
  key, then marks the device revoked and deletes its sessions.
- **Account deletion** is a two-step, async wipe: the account is tombstoned
  immediately and all rows are deleted within 24 hours. Backups age out on the
  operator's schedule.
- Phase 11 added the key-directory and invite endpoints above (§9.3, §9.6) and
  the `vault_members` access table (§9.1); the relay validates their structure,
  sizes, auth, quotas and rate limits, and the KT entry's signature against the
  pinned log rules, but never trusts the table or the log for plaintext.
- Phase 12 adds the recovery and emergency endpoints listed above (§10.11).
  `POST /v1/register/finish` for an **existing** account is accepted only when
  a completed, uncancelled recovery exists for it and the new record is signed
  by the account identity key (§10.9, R-1210); old sessions are revoked.

### 7.5 Account record shape

```cddl
account_record = { "account_id": bstr .size 16,
                   "account_salt": bstr .size 16,
                   "kdf": { "version": 1, "m": uint, "t": uint, "p": uint },
                   "ak_envelope": bstr,
                   "bundle_envelope": bstr,
                   "identity_keys": { "ed25519": bstr .size 32,
                                      "x25519": bstr .size 32,
                                      "mlkem768": bstr .size 1184 },
                   "version": uint }
```

The relay stores this as opaque bytes with the JSON envelope around it. It MUST
reject a record whose `account_salt` or `kdf` are outside the allowed ranges
(§4.3) and whose `version` it does not implement.

### 7.6 What the relay validates

The relay validates **structure, sizes, authentication, quotas and rate limits**
and nothing else:

- media type, JSON/CBOR well-formedness, exact field sets, id lengths, enum
  values, array bounds, integer ranges;
- `parents` ≤ 16, sorted, no duplicates; `lamport` ≥ 1 and ≤ 2^63−1;
- `created_at` parseable RFC 3339, **not more than 24 h in the future** of
  server time. The past limit was removed (2026-12-24, sync S1) so existing
  vaults and long-offline devices can upload old ops. Clients treat
  `created_at` as advisory and never reject ops or heads for their date
  (S2-B.1, 2026-12-24); the old "clients apply the stricter ±5 min rule"
  sentence is withdrawn — a device whose clock is fast must not make every
  other device reject its ops (§6.11). A batch containing ops dated more
  than 24 h ahead is refused whole with `op_too_far_in_future` naming the
  refused op hashes (S2-B.5, §7.8); the client keeps every op queued, sends
  the healthy ops that do not depend on the refused ones, and reports them
  as saved locally but not synced until the clock is corrected and the ops
  are rebuilt.
- op bytes are stored exactly as received; the relay MUST NOT re-encode them;
- token validity, device binding, revocation status;
- quotas and rate limits.

The relay does **not** verify op signatures, decrypt anything, or interpret
payloads. Signature checking is the client's job and the client never trusts the
relay's word for it.

### 7.7 Quotas and rate limits

| Limit | Value (D-0110, approved) |
| --- | --- |
| Vaults per account | 100 |
| Ops per vault | 250,000 |
| Op payload | 1 MiB |
| Ops per push | 100 |
| Vault data per account | **100 MiB** on the free hosted relay; 1 GiB once attachments ship; self-hosters may raise it |
| Request body | 8 MiB |
| Login attempts | 10/hour/account, 60/hour/IP |
| Registrations | 5/hour/IP |
| Op pushes | 60/minute/account |
| Reads | 300/minute/account |

Exceeding a quota is `413`/`429` with `Retry-After` where meaningful. Limits are
enforced before any expensive work, and every limit is logged (without content)
for abuse analysis.

### 7.8 Error model

```json
{ "error": "invalid_request" }
```

Closed set of codes: `invalid_request`, `unauthorized`, `forbidden`,
`not_found`, `conflict`, `too_large`, `quota_exceeded`, `rate_limited`,
`gone`, `unknown_cursor`, `op_too_far_in_future`, `unavailable`.
`unknown_cursor` (400) means the
`since` cursor names an op this relay does not have (e.g. after a restore
from backup); clients retry once without a cursor and let the head checks
report a rollback (S2, 2026-12-24). `op_too_far_in_future` (400, S2-B.5,
2026-12-24) means the push batch contained ops dated more than 24 h ahead
of server time; the whole batch is refused and the body carries an `ops`
array naming the refused op hashes so the client can hold back exactly
those ops and their dependents while syncing the healthy ones:

```json
{ "error": "op_too_far_in_future", "ops": ["<op hash hex>", ...] }
```

Op hashes are not secret (the relay stores them; they appear in cursors).
No other code carries extra fields. No field explains *why* authentication failed, no account
identifiers are echoed, no stack traces, no internal ids. `401` for both “bad
token” and “unknown account”; `404` for both “no such vault” and “not yours”.

### 7.9 Relay storage

SQLite by default (Postgres optional), WAL mode, foreign keys on.

| Table | Contents |
| --- | --- |
| `accounts` | account record bytes, version, created_at, quotas |
| `devices` | account_id, device_id, public key, certificate bytes, created_at, revoked_at |
| `vaults` | account_id, vault_id, head bytes, head_hash, op_count, lamport_max |
| `ops` | vault_id, op_hash, op_id, lamport, parents, kind, item_id, device_id, created_at, raw bytes; unique `(vault_id, op_id)` |
| `sessions` | token_hash, account_id, device_id, expires_at |
| `kt_log` | key-transparency entries (Phase 11) |
| `audit` | rate-limit and abuse counters, no content |

Ops are never updated. Account deletion cascades. Every byte stored is either
public metadata or ciphertext; a database dump reveals no secret (§3.2).

### 7.10 Transports

Core talks to storage through one trait; every implementation must pass the same
contract tests (Phase 3 and Phase 5).

| Transport | Where data lives | Notes |
| --- | --- | --- |
| `http` | the relay | §7.1–7.9; token auth; server-enforced quotas |
| `folder` | any directory the OS syncs (OneDrive, iCloud Drive, Syncthing, a USB stick) | one file per op named by hash, atomic write (temp file + rename), advisory lock; no authentication — the folder's ACLs are the user's responsibility |
| `memory` | process memory | tests and demos only |

The folder layout (PROPOSED, D-0114):

```
<root>/account.cbor
<root>/devices.cbor
<root>/vaults/<vault_id>/ops/<op_hash>.cbor
<root>/vaults/<vault_id>/head.cbor
<root>/lock
```

A folder transport MUST detect edits the same way the HTTP client does:
hashes, signatures and head descent. It MUST NOT trust file mtimes or names.

### 7.11 What the relay must never receive

The relay MUST NOT receive, store, log or derive: the master password, any
password-equivalent hash, the Secret Key, the MUK, the auth secret, the Account
Key in clear, any vault or item key, plaintext item data, or plaintext URLs.
Any relay code path that would accept such a value is a defect (AGENTS.md rule 8).

### 7.12 Relay threat notes

A relay that follows this API can still: withhold ops (detected as a missing
parent or a head that does not advance), serve an old head (detected by §6.9),
correlate timing and sizes (R-0101), and deny service. It cannot read, forge,
swap, reorder undetectably, or roll back a client that has a pin. The threat
model (A1) works through the list.

## 8. Health scoring

The security dashboard (Phase 10) turns a vault into one number. The formula is
fixed here so the Rust core and every client agree:

```
score = round( 100 × Σ(w_i × p_i) / Σ w_i )
```

### 8.1 Protection values

| `p` | Condition (the best method available on the item) |
| --- | --- |
| 1.0 | Passkey or security key, with no password left on the item |
| 0.8 | Passkey plus a strong, unique fallback password |
| 0.6 | Password plus TOTP or a security key as second factor |
| 0.3 | Password plus SMS or email one-time code |
| 0.1 | Strong, unique password only |
| 0.0 | Weak, reused, or breached password |

### 8.2 Item weights

| `w` | Class | Examples |
| --- | --- | --- |
| 5 | Recovery roots | Email, phone carrier, Apple/Google/Microsoft account |
| 3 | Money | Banks, UPI, cards, brokers, crypto exchanges |
| 1 | Everything else | Shopping, forums, streaming |

An item belongs to exactly one class; if it matches several, the highest weight
wins. Classification comes from the item template and user-editable tags; it is
never inferred from the URL by a third party (no favicon or reputation lookups).
**PROPOSED** rule (D-0116).

### 8.3 Computation rules

- Empty vault: score `100`, displayed with an explicit “nothing to score yet”
  state rather than a perfect score. **PROPOSED** (D-0116).
- Breach and reuse checks run locally by default: zxcvbn's built-in
  dictionaries flag common/breached-style passwords (score <= 1 with a
  dictionary match), and an in-vault reuse scan compares keyed BLAKE3 hashes
  of the normalised password, in memory only. No network calls in v1 by default.
- **Opt-in HIBP range lookup (D-1001):** the user setting "Check passwords
  against Have I Been Pwned" (OFF by default, with a pre-enable explanation of
  what leaves the device: the first 5 hex characters of the password's SHA-1,
  nothing else) enables a k-anonymity range query through the injected
  `BreachLookup` trait — core itself still makes no network calls. Requests
  carry `Add-Padding: true`, a fixed `User-Agent: studge-pass`, a 10 s timeout,
  HTTPS to `https://api.pwnedpasswords.com/range/{prefix}` only, one request
  per unique prefix, at most one in flight. Responses are parsed strictly
  (size cap; `SUFFIX:COUNT` hex lines only; suffix compared in constant time;
  padding entries with count 0 ignored). Results are cached AEAD-encrypted in
  the vault store (AAD record type `hibp-cache`, keyed by item id + a hash of
  the password version, never the password) with a 7-day expiry; the cache is
  cleared when the setting is turned off. See THREAT_MODEL R-1001 for what the
  network operator can observe. The full SHA-1 and the password are never logged,
  persisted, or sent.
- The score is recomputed on unlock and after every vault change; it never leaves
  the device.
- Rounding is half-up to the nearest integer; the dashboard shows the integer and
  the underlying counts.

## 9. Sharing and families (Phase 11)

### 9.1 Membership model and capabilities

A vault has members. Membership lives in the vault's op log as `membership`
ops, and each member's access is a wrapped copy of the current vault key
(§9.2). A `membership` op's payload is sealed under the vault's op-payload key
and carries a list of **capabilities**, each signed by the vault owner's
identity signing key:

```cddl
capability = { "suite": "v1",
               "type": "capability",
               "vault_id": bstr .size 16,
               "member_account_id": bstr .size 16,
               "member_key_fingerprint": bstr .size 32, ; BLAKE3(member identity ed25519 pubkey)
               "role": "owner" / "editor" / "viewer",
               "key_epoch": uint,
               "issued_at": tstr }
; capability_sig = Ed25519(owner_identity_signing_key, BLAKE3(canonical(capability)))
```

Enforcement is client-side and total (D-0117, R-0113):

- an op from an account that is not a member of the vault is rejected;
- a `create`/`update`/`delete` op from a member whose current role is `viewer`
  is rejected;
- a `membership` or `key_rotation` op whose embedded capabilities are not
  signed by the owner's identity key (pinned via the transparency log, §9.3)
  is rejected;
- a membership view from a **lower `key_epoch` than one already applied is
  rejected** (rollback protection).

Plain statement: a viewer still holds the vault key and can read everything;
“view-only” means honest clients refuse the viewer's writes. The protocol
cannot stop a malicious viewer from reading — that is what §9.5's rotation
limits — and the UI must say so (the R-0105 wording is kept verbatim in §9.5).

The relay keeps a `vault_members` access table (migration 0004) that is used
**only** to decide which accounts may push/pull ops for a vault (access
control and quotas, R-0601). It is never trusted for membership truth: a
client derives membership only from verified ops.

### 9.2 Key wrapping (share-wraps)

- Share-wraps use HPKE (RFC 9180) base mode with the **X-Wing hybrid KEM**
  (X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem-06, HPKE KEM id 0x647a),
  HKDF-SHA256 and ChaCha20-Poly1305, via `hpke` 0.15.1 `Kem::XWing` (which
  pulls the `x-wing` 0.1.1 crate; D-1101). The X-Wing share-wrap suite id is
  **`v1-xw-d06`** — bound to draft 06, so a later spec change is a new suite,
  never a silent change.
- The account's X-Wing keypair is derived deterministically from the stored
  64-byte ML-KEM seed:
  `xwing_seed = HKDF-SHA256(ikm = kem_seed, salt = account_id, info = "studge/v1/xwing-seed", L = 32)`.
  X-Wing private keys are 32-byte seeds, public keys 1216 bytes, encapsulated
  keys 1120 bytes. The X-Wing public key is published as the `xwing` field of
  the account's KT entry (§9.3).
- The HPKE `info` field carries
  `CBOR{suite, scope: vault_id, record_type: "vk-share", member_id, key_epoch}`,
  and the AEAD `aad` is the vault-scoped `vk-share` record (§5.3), so a wrapped
  key cannot be replayed to another member, vault or epoch.
- Account-bundle and CXF envelopes keep suite `v1` (X25519) — their wire
  format is unchanged. The D-0105 condition (switch share-wraps to a maintained
  hybrid KEM in Phase 11) is satisfied for share-wraps only; the account
  identity encryption key stays X25519 in v1.

### 9.3 Key transparency (KT)

The relay operates an append-only Merkle log (RFC 6962 §2.1, SHA-256 with the
0x00 leaf / 0x01 node prefixes) over entries:

```cddl
kt_entry = { "suite": "v1",
             "type": "kt-entry",
             "account_id": bstr .size 16,
             "ed25519": bstr .size 32,
             "x25519": bstr .size 32,
             "mlkem768": bstr .size 1184,
             "xwing": bstr .size 1216,
             "epoch": uint }
; kt_entry_sig = Ed25519(account_identity_signing_key, BLAKE3(canonical(kt_entry)))
```

The log is append-only: there is no UPDATE or DELETE path in code or in SQL.
The relay signs signed tree heads

```cddl
sth = { "suite": "v1", "type": "kt-sth",
        "tree_size": uint, "root_hash": bstr .size 32,
        "timestamp": tstr, "log_id": bstr .size 32 }
; sth_sig = Ed25519(relay_log_key, BLAKE3(canonical(sth)))
```

with a log key read from a **file path in the relay config** (never committed to
the repo; the relay fails to start in non-test builds when the file is missing).
The log public key is pinned as a constant in clients, so the relay operator
cannot mint tree heads with a fresh key.

Endpoints (§7.4): `POST /v1/keys` (append, session auth),
`GET /v1/keys/:account_id` (latest entry + inclusion proof against the latest
STH), `GET /v1/kt/sth`, `GET /v1/kt/consistency?from=<n>&to=<m>`. Same auth and
rate limits as the other routes.

Client rules:

- the last verified STH is pinned **in the encrypted account bundle**;
- on every key lookup the client verifies the entry's inclusion proof against
  a fresh STH and the consistency proof between the pinned STH and the fresh
  one, and fails closed on any mismatch; the entry's `ed25519` must equal the
  identity key pinned in the account record (the TOFU anchor, R-0404);
- **the bundle refuses a pinned STH whose tree size is smaller than the one
  already pinned** — a stale bundle cannot roll the log back (evil-relay
  test `stale_bundle_cannot_roll_back_sth`);
- a user's own devices cross-check STHs through the bundle, so a split view
  served to one device is visible to the others.

Because the log is run by the untrusted relay, denial of service and
withholding are possible; a fork served to a single victim is detected by the
consistency checks and the cross-device gossip. Residual risk R-0110 stays
open with these mitigations.

### 9.4 Safety codes

For two accounts A and B, define
`pair(X) = account_id(X) ‖ ed25519(X) ‖ x25519(X) ‖ mlkem768(X) ‖ xwing(X)`
— all fields fixed-length (16 ‖ 32 ‖ 32 ‖ 1184 ‖ 1216 bytes), so the hash
input needs no length prefixes. Then:

1. sort the two pairs by `account_id` bytes (fixed 16 bytes, so the order is
   unambiguous) → `first`, `second`;
2. `digest = BLAKE3-XOF("studge/v1/safety-code" ‖ first ‖ second, 60 bytes)`;
3. read each 5-byte chunk of `digest` as a big-endian unsigned integer, reduce
   mod 100000, and zero-pad to 5 decimal digits → 12 groups of 5 digits
   (60 digits total), displayed space-separated and copyable, and as a QR code
   in the UI (Part B).

The code is symmetric — both parties compute the same value — and is pinned by
a known-answer vector. Test inputs: account A `pair` = account_id `0x01`×16,
ed25519 `0x02`×32, x25519 `0x03`×32, mlkem768 `0x04`×1184, xwing `0x05`×1216;
account B the same with `0x02`…`0x06`. The expected code is
`63135 41792 34274 47487 35582 79498 21043 45272 09739 91824 16083 96652`
(pinned in `core/src/share/safety.rs::safety_code_known_answer_vector`).
Verification state (“contact verified”) is stored sealed in the vault under the
vault-scoped AAD record type `contact-verify` (same pattern as `hibp-cache`);
a later key change for a verified contact is a **blocking warning** in every
client.

### 9.5 Removing a member and key rotation

Removal publishes a `key_rotation` op: new VK (`key_epoch + 1`), wrapped to the
remaining members (§9.2). New ops are sealed under the **new epoch's**
op-payload key; old ops stay readable with the old epoch's key (D-1103) —
there are no `ik` records in v1 (D-0303), so nothing else needs re-wrapping. A
client keeps the per-epoch vault keys it has seen and opens each op with the
key of the epoch that sealed it; `key_epoch` rides in every vk-share `info`
and in the rotation payload, and a rotation to an epoch ≤ the current one is
rejected. The removed member keeps whatever they already had — history under
older epochs cannot be un-shared — but cannot read anything written after the
rotation. This is stated plainly because pretending otherwise would be a
security claim the design cannot back (R-0105).

Which key opens which op is decided by the op's `key_id` (§6.1a), **not** by
`key_epoch`: an epoch number does not name a key. A client keeps every vault
key it has seen, stored by vault id and `key_id`, and a new key never
overwrites an old one. After unwrapping a stored key the client recomputes its
`key_id` and refuses the key if it does not match.

**Which key new ops are written with (K4).** A rotation op's `key_id` names
the key it **retires**, so the current write key is the held key that **no**
rotation op in the vault's own history names — the key of the newest
rotation. The retired set is computed from the DAG at unlock. If **two
rotations were made at the same time**, neither having seen the other, both
name the same old key and two candidate write keys remain: the client keeps
**both keys for reading**, but refuses to write ("concurrent key rotations; a
new rotation is required before writing") because each removed member may
hold the other key. The owner's client must make a **new rotation** before
anything new is written; until then other members get that clear message
instead of a write. If every held key was retired (a removed member holding
only old keys), writes fail with "no current vault key" — a distinct error
from damaged data. A client never tries one key after another and never
guesses.

The target design for turning removal on — the rotation payload naming the
introduced and all retired key ids, the write-key rule, the signed revocation
record (R-0107/R-0120), the retired-key rule, new-member key hand-over and
the confirmed breakage list — is proposed in
`docs/proposals/member-removal.md` (2026-12-29). Removal stays OFF until it
is built and tested.

### 9.6 Invites

An invite is a **link plus a one-time code sent by a different channel** (link
in email, code in a messaging app, say):

- The link carries only the signed invite:

  ```cddl
  invite = { "suite": "v1", "type": "invite",
             "invite_id": bstr .size 16,
             "owner_account_id": bstr .size 16,
             "owner_key_fingerprint": bstr .size 32, ; BLAKE3(owner identity ed25519 pubkey)
             "vault_id": bstr .size 16,
             "role": "editor" / "viewer",
             "key_epoch": uint,
             "expires_at": tstr }
  ; invite_sig = Ed25519(owner_identity_key, BLAKE3(canonical(invite)))
  ```

  The code is **never** in the link, never in a URL, never in relay logs.
- The code is 256 bits from OsRng, shown as a copyable base32 string in groups
  and as a QR code. Expiry is **24 hours** (families send codes through
  another app), not 10 minutes.
- The invitee sends the relay only the acceptance:

  ```cddl
  acceptance = { "invite_id": bstr .size 16,
                 "invitee_account_id": bstr .size 16,
                 "invitee_key_fingerprint": bstr .size 32, ; BLAKE3(invitee identity ed25519 pubkey)
                 "mac": bstr .size 32 }
  ; mac = HMAC-SHA256(HKDF-SHA256(ikm = code, salt = invite_id,
  ;          info = "studge/v1/invite-accept", L = 32),
  ;          canonical(acceptance without mac))
  ```
- **The relay never sees the code, not even inside TLS, and stores nothing
  derived from it** (no Argon2id(code), no hash of it). It only enforces
  single use and a 5-attempt limit per invite id; attempts are tied to an
  authenticated session, so burning an invite is a denial of service on that
  invite only — the owner simply issues a new one (R-1107).
- Only the owner's client verifies the MAC (constant time), then checks the
  invitee's published keys through the KT log (§9.3) before wrapping the vault
  key to the invitee's X-Wing public key (§9.2).

The code authenticates the invitee **to the owner**; key substitution is
caught by the KT log plus safety codes (§9.3, §9.4), not by the code. No PAKE
is used (D-1107).

### 9.7 Vault templates

v1 ships one template, **“Family caretaker”**, defined as data in core
(`core/src/vault/templates.rs`): a fixed name, a suggested set of item types
(login, secure note, identity, card) and a short guidance string shown in the
new-vault flow. Templates are part of the signed core and are never fetched
from the network. The UI (Part B) offers the template in the vault-creation
dialog.

## 10. Recovery and emergency access (Phase 12 design)

### 10.1 The recovery kit

The kit is a single self-contained HTML file generated locally: inline CSS,
no external fonts, scripts or images, and a strict CSP meta tag
(`default-src 'none'; style-src 'unsafe-inline'`). It holds the
`account_id`, the `SP1-…` Secret Key, a QR code encoding the same kit payload,
the relay URL, the date and plain instructions. It **never** holds the master
password. Showing it again requires the master password (§4.2). “PDF” means
the OS print-to-PDF of that page; no PDF library is used (D-1207).

The kit is saved only to a path the user picks, with a warning against
cloud-synced folders (R-1208). The CLI never writes it implicitly: `studge
init` prints a reminder, and `studge recovery kit --out <path>` writes it
explicitly. The CLI kit carries no QR code (no Rust QR crate; D-1207).

Losing the kit but keeping a device is fine; losing every device *and* the
kit is unrecoverable unless a guardian set is armed (§10.2) — that is G4.

### 10.2 Guardian recovery (2-of-3)

**Primitive (D-0115, D-1201).** Replicated XOR secret sharing, built only from
approved primitives (`OsRng` and XOR); no third-party crate. The phase brief's
`vsss-rs` suggestion is superseded by D-0115. At setup the client generates a
random 256-bit **Recovery Key** `S` (held in `Zeroizing` buffers) and stores an
additional AK envelope on the relay, sealed with
`k_rec = HKDF-SHA256(ikm = S, salt = account_id, info = "studge/v1/recovery-ak", L = 32)`
under the account-scoped `ak` AAD with `field_name = "k_rec"` (§5.3). Recovery
therefore restores the account key, not the old password; the user sets a new
password afterwards (§10.9). Then:

1. Draw two 32-byte pads `R1`, `R2` from `OsRng`; compute `R3 = R1 ⊕ R2 ⊕ S`.
2. Guardian `i` (`i` ∈ {1, 2, 3}) receives the pair `(R_i, R_(i+1 mod 3))` —
   two of the three pads, 64 bytes, labelled with `share_index = i`.
3. Each share is sealed with HPKE (RFC 9180) base mode, suite **`v1-xw-d06`**
   (X-Wing hybrid KEM; D-1202 extends D-1101 from share-wraps to recovery), to
   that guardian's X-Wing public key resolved through key transparency (§9.3),
   fail-closed on any proof failure, with `info = CBOR{suite, scope:
   account_id, record_type: "recovery-share", guardian_id,
   guardian_key_fingerprint, share_index, recovery_epoch}` and the
   account-scoped `recovery-share` AAD (§5.3). The sealed share is stored on the
   relay; the relay never sees a pad or `S`.

**Reconstruction.** Any two guardians hold all three pads between them: XOR the
three pads and the result is `S`. A single share is two uniform 32-byte values
and reveals nothing about `S` — the scheme is information-theoretically 2-of-3.
A wrong or corrupted combination fails the AEAD on the `k_rec` envelope, which
is a hard error; there is no partial recovery and no “try another pair” path
that silently accepts bad data.

**Known-answer vectors.** The Phase 12 tests pin KATs with patterned,
low-entropy inputs (`S = [0x11; 32]`, `R1 = 0x00..=0x1f`, `R2 = [0xa5; 32]`):
the expected `R3`, the exact share bytes for each index, the HPKE `info`/AAD
bytes, and reconstruction for pairs (1,2), (2,3) and (3,1). The vectors live in
the tests, not in this document.

**Guardian setup and the recovery policy.** Three distinct accounts, none of
them the owner, each with a KT entry; the UI strongly prefers contacts already
verified with a safety code (§9.4) and warns on unverified ones. The guardian
set, `recovery_epoch` and the cancellation window are stored in an
**owner-signed recovery policy** (§10.6) so the relay cannot change them.
Changing guardians generates a new `S`, a new `k_rec` envelope and new shares at
`recovery_epoch + 1`, and asks the relay to delete the old shares. Residual,
stated plainly: the AK does not change, so if a malicious relay kept the old
envelope, two **old** guardians could still recover (R-1203); §10.9 therefore
re-arms with a fresh `S` immediately after every completed recovery.

### 10.3 The cancellation window and notification (R-0111)

After the second guardian approval the relay starts the window (default 72 h;
the owner picks 24 h–30 days in the signed policy) and withholds the sealed
approvals until it ends. Every client of the account checks
`GET /v1/recovery/pending` on unlock and on every sync (§10.11) and shows a
blocking banner with the request's device name, time and confirmation code,
plus a Cancel action. Cancellation is signed by the identity key or a certified
device key; the relay MUST honour it, and the requester's client MUST refuse to
finish once it sees a valid cancellation — even if the relay released the
approvals anyway. Guardians' apps also show the request state. No email, SMS or
push: no PII on the relay.

Residuals, stated plainly: a malicious relay can shorten the window, release
early, or hide the request from the owner's devices (R-1202). Client-side
backstops: after any completed recovery, every old device sees the signed
“recovered” event and the new device certificate on its next sync and shows a
blocking alert; the window is enforced by the relay **and** by clients.

### 10.4 Emergency access (vault-scoped grants, D-1205)

An earlier draft wrapped the whole **account key** to the contact; that also
hands over the identity signing key, so the contact could impersonate the
owner. v1 therefore uses **vault-scoped grants**: the owner picks vaults, and
the client pre-wraps each chosen vault's current VK to the contact's X-Wing
public key (resolved through KT, §9.3), suite `v1-xw-d06`, record type
`emergency-grant`, `info = CBOR{suite, account_id, contact_id, vault_id,
key_epoch, grant_id}`, signed by the owner's identity key. The contact never
gets identity keys, other vaults, or the ability to sign as the owner.

The contact requests access; if the owner does not reject within the waiting
period (1–30 days, fixed in the signed grant), the relay releases the wrapped
keys and grants read-only relay access to those vaults (an `emergency` role in
the access table, migration 0005, §9.1-style; honest clients treat it like a
viewer). Pre-wrapping is what makes this work when the owner is dead or
unreachable, but it makes the relay the time lock: a relay colluding with the
contact can release early (R-1206, accepted for v1; drand-style outside
beacons are out of scope).

Rules: a vault-key rotation (§9.5) MUST re-wrap every active grant for that
vault to the new epoch; revoking a contact deletes their grants, and if the
contact ever had a request open, the client offers a vault-key rotation,
because the relay may already have released the key (R-1207).

### 10.5 Recovery threat notes

Guardians never hold the vault key, only shares of a recovery key that is
useless without a second guardian. A guardian who is compromised contributes
one share; two colluding guardians can recover — that is the design (R-1203).
The printed kit is the weakest link against physical theft (R-0109, R-1208).
The relay-forged request is the attack the summary missed: §10.7's confirmation
code is the defense (R-1201).

### 10.6 The recovery policy

```cddl
recovery_policy = { "suite": "v1", "type": "recovery-policy",
                    "account_id": bstr .size 16,
                    "guardians": [ { "account_id": bstr .size 16,
                                     "key_fingerprint": bstr .size 32 } ], ; exactly 3, distinct, != owner
                    "recovery_epoch": uint,
                    "window_seconds": uint,   ; 24 h .. 30 d
                    "issued_at": uint }
```

Signed by the owner's identity key over the BLAKE3 digest with domain string
`studge/v1/recovery-policy` (§5.4, D-0207). Stored on the relay, which
verifies structure and signature against the account record but never trusts
it for plaintext. `recovery_epoch` increases by exactly 1 on every guardian
change; clients refuse a policy with a lower epoch than one already applied
(same rule as §9.1 membership).

### 10.7 Recovery request and the confirmation code (D-1203, R-1201)

A new device generates a fresh X-Wing request key pair and a request
`{account_id, request_id, request_pubkey, device_name, created_at,
recovery_epoch}`. The relay could create its own request, or swap
`request_pubkey`, and collect two guardian shares; with the `k_rec` envelope
it already stores, that is the account key. Defense: the new device shows a
**recovery confirmation code**

```
code = decimal( BE_uint64( XOF("studge/v1/recovery-confirm" || canonical_cbor(request))[0..8] )
                mod 10^10 )
```

rendered as 10 digits with leading zeros, where XOF is BLAKE3-XOF. 10 digits ≈
2^33.2 — enough for a one-shot binding: each request is displayed once and can
be approved at most once per guardian, and the code is computed locally on both
sides and **never sent to the relay**. The owner reads it to each guardian out
of band (phone or in person); the guardian's client refuses to approve until
the guardian has typed the matching code (constant-time compare, §10.8). There
is no auto-approve path.

### 10.8 Approval

A guardian's client opens its sealed share (X-Wing, with the §10.2 `info`/AAD
binding), re-seals the share to `request_pubkey` with `info = CBOR{suite,
account_id, request_id, request_hash = BLAKE3(canonical_cbor(request)),
share_index, recovery_epoch, record_type: "recovery-approval"}`, and signs the
approval with the guardian's identity key. The requester verifies the signature
against the guardian's KT entry (§9.3), refuses approvals for another request or
an older epoch, refuses two approvals with the same `share_index`, and requires
two distinct guardians — one approval is never enough. A wrong pair fails the
`k_rec` AEAD as a hard error (§10.2).

### 10.9 Finishing recovery; Secret Key rotation (D-1204)

After the window ends and no valid cancellation exists, the requester combines
two approvals, obtains `S`, unwraps the AK, sets a new master password (new
`account_salt`, new Argon2id run, new MUK, re-wrapped AK envelope), registers a
new OPAQUE record, and certifies itself with the identity key. The relay allows
OPAQUE re-registration for an existing account **only** when a completed,
uncancelled recovery exists and the new record is signed by the account identity
key; old sessions are revoked (R-1210). Then the client generates a **new
Secret Key** — the one exception to §4.2 — prints a new kit (the old kit is
presumed lost or compromised, and the AK does not depend on the Secret Key),
and immediately re-arms the guardians with a fresh `S` at `recovery_epoch + 1`,
so the used shares and approvals become worthless (§10.2).

### 10.10 Lockout guard (D-1208)

Core computes an account's “ways to unlock”: a device with the Secret Key
stored in the keystore, a printed kit the user confirmed they saved, an armed
guardian set (policy present, `recovery_epoch ≥ 1`, shares stored), and active
emergency grants. When only one way remains, the UI warns. The check lives in
core (`recovery::lockout_guard`) and is used by the health dashboard (§8) and
the desktop home screen.

### 10.11 Relay surface for recovery and emergency access

Migration `0005` adds: `recovery_policy`, `recovery_envelope`,
`recovery_shares`, `recovery_requests`, `recovery_approvals`,
`recovery_cancellations`, `emergency_grants`, `emergency_requests`. Endpoints
(§7.4): `PUT/GET /v1/recovery/policy`, `PUT /v1/recovery/envelope`,
`POST /v1/recovery/shares`, `GET /v1/recovery/share`,
`POST /v1/recovery/request` (unauthenticated by necessity), `GET
/v1/recovery/request/:id`, `POST /v1/recovery/request/:id/approve`, `GET
/v1/recovery/request/:id/approvals` (released only after the window), `POST
/v1/recovery/request/:id/cancel`, `GET /v1/recovery/pending`, `POST/GET/DELETE
/v1/emergency/grants[/:id]`, `POST /v1/emergency/requests`, `POST
/v1/emergency/requests/:id/reject`, `GET /v1/emergency/requests/:id` (wrapped
keys only after the waiting period), `GET /v1/emergency/pending`.

- `POST /v1/recovery/request` gets strict per-IP and per-account rate limits,
  one active request per account, a request expiry and body size caps, and
  returns the same response shape and timing for unknown accounts — no account
  enumeration (R-1209).
- The relay's clock is the window's clock; tests inject the clock. Expired and
  cancelled requests are purged by the sweeper; audit-row caps must never evict
  active rate-limit counters (Phase 4 finding, R-0603).
- The relay validates every signature against the account record / KT pins and
  never stores a pad, `S`, a confirmation code, or a request private key.

### 10.12 Verified local backup before first sync (S3, D-0610–D-0623)

The desktop keeps a one-time **verified local backup** of `studge.db`, made
before the first sync and before any local vault is replaced (sync design §9,
D-S5). It is a local file only — not cloud, not automatic — and has no screens
yet (backend functions in `desktop/src-tauri/src/api/backup.rs`).

- **Making one (B1):** a consistent snapshot via SQLite's own online backup
  API — never a copy of the open file — written to a temp file in the same
  folder (pre-created with the vault's own permissions), flushed, then renamed
  to a unique `studge-backup-<timestamp>-<random>.db` name. An older backup is
  never overwritten. The file holds only what the vault DB already stores
  encrypted (D-0306). The existing `recovery_kit_confirmed` flag must be set
  first — the required input the later screen collects. A vault with orphan
  ops (parents missing from the store) still backs up: the orphans are
  reported by hash-hex id in the result and the verification record and stay
  in the file, never dropped or deleted (D-0619).
- **Verification (B2):** the finished file is reopened read-only and must pass
  SQLite `integrity_check`, the schema-version check, opening with the
  unlocked vault's keys (same account: the bundle unwraps with the session's
  account key; same vault: every vault id in the file is the session's),
  signed-history verification (ops, vault keys, items, the signed local head),
  and an exact item-count / op-count / Lamport / heads comparison with the
  live vault. Any failure is a clear error and the file is removed — never a
  reported success. A verification record is written to the store's meta only
  after all checks pass.
- **Restore (B3, D-0616):** the backup is verified first with the same checks
  on a working copy (the original file is never modified; an older schema
  migrates there, a newer one is refused). The present vault is kept as
  `studge.db.pre-restore-<timestamp>-<random>` (never auto-deleted), made
  through the SAME locked connection as a snapshot + flush + verify — while
  the restore holds the lock, no code path opens the live file (or its
  `-wal`/`-shm`) through a second handle, not `std::fs` and not a second
  connection, because closing any handle would drop the process's POSIX
  fcntl locks (D-0620). If the present vault is too damaged even for that
  snapshot, the restore is REFUSED before anything is touched
  (`PresentVaultUncopyable`); the kept-copy method is reported
  (`SnapshotVerified` / `SnapshotUnverified` — content not verified, said
  so — D-0617). A byte-for-byte `std::fs` copy happens only where NO lock is
  held (D-0620). The restore then
  overwrites the live database's CONTENT through SQLite's backup API while
  holding SQLite's own EXCLUSIVE lock on it (no file is renamed): every writer
  — this process or another such as the CLI — is kept out for the whole
  critical window, so a save is either refused with the clear error `VaultBusy`
  or lands in the kept copy or the active vault. The restored content is
  verified through the locked live connection before success is reported; a
  failure after the overwrite rolls the live database back from the kept copy,
  and a failed rollback returns `RollbackFailed` naming the kept file. A
  failed overwrite leaves the live database unchanged. A different account or
  vault is refused, path-like file names are refused, and a present vault that
  cannot be opened at all refuses THIS restore with a named byte copy
  (`PresentVaultUnreadable`, D-0618) — the no-openable-vault path below is the
  way out for exactly that case. `unlock` never creates a new empty
  database when the config already names an account (`VaultFileMissing`) and
  maps open failures to clear errors (`VaultFileNewerSchema` / `VaultBusy` /
  `VaultFileUnreadable`, never a bare `Internal`).
- **Op and head write guard (2026-12-30c B1, D-0623):** every op and head
  write goes through `commit_sync_point` in ONE transaction, and the
  stale-history check lives inside the store itself — `put_op` verifies every
  parent exists in the same transaction as the insert, `put_head` verifies
  every op the head names, `commit_sync_point` checks batched parents and
  head tips (SQLite and memory stores). A write based on replaced history
  fails with `UnknownParent` (`VaultChangedUnderneath` at the CLI/FFI/wasm/
  desktop edges) and writes nothing, so no present or future caller can
  forget the check. All seven production writers (CLI add_login and share
  add, desktop share_add_member, core-ffi commit_op and import_store_into,
  core-wasm commit_op and import_store_inner) are routed through it;
  race-tested with a real second writer. By design not guarded: the
  core-internal atomic replace primitives `replace_rebuilt_ops`
  (sync-engine clock-held rebuild) and `commit_removal` (K3 member removal,
  OFF).
- **Restore without an openable vault (2026-12-30c B4, D-0621):** when the
  present vault file is missing or cannot be opened at all,
  `restore_backup_without_vault` restores a verified backup with only the
  backup file name + master password + Secret Key — no unlocked session, no
  openable vault. It verifies the WHOLE backup on a working copy before
  anything changes (integrity, schema, account match against the config,
  credential unwrap, full history with the derived account key), refuses
  when the present vault can still be opened (`PresentVaultOpenable` — the
  normal restore keeps stronger guarantees) and when the present file has a
  newer schema, keeps a byte-for-byte copy of any existing file named in the
  result, removes stale `-wal`/`-shm`/`-journal`, and installs by atomic
  rename. Because the present vault could not be read, newest-ness is
  UNPROVABLE — the result states it (`newest_proven: false`) and applies the
  known server-head rules. `init` refuses when the config already names an
  account (`AccountExists`, desktop and CLI) — creating a second account
  would orphan the existing vault.
- **Refresh failure after a finished restore (2026-12-30c B5, D-0622):** once
  the overwrite and the post-verify have succeeded, the live vault IS the
  restored backup; if refreshing the in-memory session then fails, the
  restore returns `RestoredUnlockAgain` ("the vault was restored from the
  backup, but the session could not be refreshed; please unlock again") and
  locks the session — never a generic error that reads as "the restore
  failed".
- **Server head across restore (B4):** the newest known server head
  (`pinned_head`, §6.9) survives the restore, kept separate from the local
  head; pins that cannot be ordered (a possible fork) refuse the restore. After
  a complete pull, if the ops named by the pinned head are still missing, the
  sync engine reports `RollbackDetected` (not `OpVerificationFailed`) — a
  restored client keeps its pin but not the ops (core tests `b5_restored_client_*`).
- **Pinned-head status (B6, D-0617):** `RestoreInfo.server_head` states
  `Kept` / `NoneExisted` / `LostUnreadable` — an unreadable pin in the present
  vault is reported as lost, never silently treated as none.
- **Guard (B5, D-0614):** `require_verified_backup` is the one function the
  later sync code must call before the first sync or any local-vault
  replacement; it re-verifies the recorded backup file standalone against its
  record (including the recorded orphan-op ids, D-0619) AND requires the
  backup to contain every op now in the live vault,
  otherwise `NewBackupNeeded`.
- **Full disk (B9):** a write that cannot grow the database (SQLITE_FULL) maps
  to the clear error `StorageFull` in both the backup and the restore; the
  present vault stays usable (tested with a simulated full disk via
  `PRAGMA max_page_count` on the writing connection).
- **What a local backup does NOT protect against:** a lost or stolen computer
  (the file sits next to the vault with the same permissions — R-1211), a disk
  failure that takes both files (R-1212), malware running as the user (A6, out
  of scope by design, §3), and unsynced local edits made after the backup
  (they remain only in the kept pre-restore file, D-0613). The recovery kit
  (§10.1) remains the off-device recovery path.
- **Known limits of the backup/restore path (2027-01-01b B4 — both must be
  solved before real users):** (1) a backup cannot yet be restored on a NEW
  computer: `restore_backup_without_vault` needs the `config.json` that names
  the account and vault id, and a new computer has none — backup file +
  master password + Secret Key are not yet enough on their own; (2) several
  error texts name "restore a backup" as the way out, but no restore SCREEN
  exists yet — the path is backend-only (`restore_backup_without_vault`, no
  UI wiring), so a user who only has the app cannot follow that instruction
  today. Both are recorded as open risk R-1320.

## 11. Crypto inventory and versioning

### 11.1 Inventory

| Purpose | Crate (approved list) | Where used |
| --- | --- | --- |
| AEAD | `chacha20poly1305` (XChaCha20-Poly1305) | every envelope |
| KDF | `hkdf` + `sha2` | hierarchy, labels |
| Password KDF | `argon2` | MUK |
| Hashing | `blake3` | ops, heads, checksums, safety codes |
| Signatures | `ed25519-dalek` | devices, identity, ops, heads |
| Key agreement | `x25519-dalek` | HPKE, sharing |
| Public-key encryption | `hpke` | vault key wrapping |
| Post-quantum KEM | `ml-kem` | reserved identity key, later hybrid wrap |
| PAKE | `opaque-ke` | relay authentication |
| Randomness | `rand_core` / `getrandom` (`OsRng` only) | everything |
| Secrets | `zeroize`, `secrecy` | key material |
| Constant time | `subtle` | tag/token comparisons |
| CBOR | `ciborium` | every structure |
| Unicode | `unicode-normalization` | password NFKC |
| TOTP | `totp-rs` | second-factor items (Phase 3) |
| Strength | `zxcvbn` | scoring (Phase 3) |

Exact versions are pinned in `Cargo.lock` and justified in `docs/DECISIONS.md`
as each crate is added (Phase 2 onward). No crate outside this list may be used
for cryptography without the founder's approval.

### 11.2 One suite, no negotiation

There is exactly one suite, `v1`. Clients and relays do not negotiate: every
object names the suite it was produced under, and anything that is not `v1` is
rejected. There is no “compatibility mode”, no legacy reader, and no fallback
when a primitive fails.

### 11.3 KDF parameters are versioned and forward-only

`kdf.version` is `1`. A client MUST reject parameters below the minimum in §4.3
and MUST reject unknown versions. Upgrading parameters re-derives the MUK and
re-wraps the AK; there is no downgrade path and no “try both” behaviour.

### 11.4 Handling of secrets

- All key material lives in `Zeroizing`/`SecretBox`; `Debug` is implemented
  manually and redacts.
- Secrets are never serialised into errors, logs, telemetry, crash reports or
  the clipboard history.
- Comparisons of tags, tokens and hashes use `subtle::ConstantTimeEq`.
- Buffers are zeroized on lock, on error and on drop.

## 12. Android client (Phase 13, draft)

The Android app (`/android`, Kotlin + Jetpack Compose, minSdk 28) is a client
like any other: it uses `studge-core` through a UniFFI `core-ffi` crate and
obeys every rule in §3–§11. This section adds only what the mobile platform
changes. Sub-phases: 13a core-ffi + app shell, 13b autofill, 13c passkeys
(D-1302).

### 12.1 Unlock and key storage

- Onboarding and unlock use the same Argon2id + Secret Key derivation as every
  client (§4); the master password never leaves the device.
- BiometricPrompt guards unlock; the unlock key is wrapped by the Android
  Keystore (StrongBox when available) and invalidated when the biometric
  enrollment changes.
- Every screen that shows secrets sets `FLAG_SECURE`.

### 12.2 Storage, backup and sync

- The vault lives in app-private storage with `allowBackup=false` and
  `dataExtractionRules` excluding it from cloud backup and device transfer.
- Sync uses the relay transport (§7) or a folder chosen through the Storage
  Access Framework; the sync engine and op log are shared with all clients.
  Android 13a M2 ships **local-only** (no sync surface in `core-ffi` yet;
  linking the HTTP transport costs a measured +4.0 MiB per ABI against the
  §12.6 size budget) — tracked in issue #100; Settings shows a visible
  "Sync coming later" note rather than a dead sync button.

### 12.3 Autofill (sub-phase 13b)

- An `AutofillService` provides fill and save; inline suggestions on
  Android 11+ (API 30), the classic dataset UI on API 28–29.
- Scope (founder-approved 13b): browser/WebView fills by web origin only.
  Native-app (package-name) filling is deferred to issue #104 (app↔domain
  association / Digital Asset Links design); TOTP fill to issue #105.
- The web scheme (`ViewNode.getWebScheme`, API 28+) and web domain
  (`getWebDomain`) in the `FillRequest` structure are **app-provided**:
  any app can call `ViewStructure.setWebDomain()` on its own views, and
  AOSP parses both the scheme and the domain out of that one string
  (`AssistStructure.ViewNode.setWebDomain` sets `mWebScheme` and
  `mWebDomain` from the app-supplied text — R-1301). They are therefore
  never trusted on their own. The service fills only when all of these
  hold (fail closed otherwise, compat-mode browsers included):
  (1) the caller is a verified browser — the system-stamped
  `structure.activityComponent` package is on the bundled browser
  allowlist (D-1318, `docs/privileged-browsers.md`) and its signing
  certificate SHA-256 matches a listed release signature, checked in the
  service on every fill and save request and re-checked in
  `AutofillAuthActivity` against the calling package passed in the
  service's own immutable PendingIntent;
  (2) the origin is resolved per field — each credential field's origin
  comes from the nearest structure node carrying a web domain, and all
  username + password fields must resolve to the SAME origin;
  (3) the scheme is `http`/`https` and present on the same node as the
  domain.
- The origin is reconstructed as `scheme://domain/` and matched in Rust
  core through the same public-suffix matcher as the browser extension
  (D-0801), scheme-bound so an `https://` entry never fills on an
  `http://` page. No matching logic lives in Kotlin.
- A locked vault answers with one dataset carrying an authentication
  intent plus a placeholder field value (AOSP requires at least one field
  per dataset; the placeholder is never applied); no secrets appear in
  any dataset before unlock. The auth UI (`AutofillAuthActivity`) is not
  exported — only the service's immutable `PendingIntent` can launch it,
  so no other app can start it with forged extras and harvest the
  returned response. On unlock it returns the real `FillResponse` in
  `AutofillManager.EXTRA_AUTHENTICATION_RESULT`; the framework replaces
  the original response and re-shows the picker (AOSP never re-issues
  `onFillRequest` after an auth activity — verified against
  `Session.setAuthenticationResultLocked`). On any failure it returns
  `RESULT_CANCELED` and nothing is filled.
- Save requests offer an explicit confirmation activity (`FLAG_SECURE`)
  which unlocks first when needed; nothing is saved without the user's
  tap. Save drafts hand off in-process (bounded, expiring, single-use),
  never in Intent extras or persisted storage.
- No exported components except the autofill and credential provider
  services, each guarded by its system signature permission
  (`BIND_AUTOFILL_SERVICE`).

### 12.4 Passkeys (sub-phase 13c)

- A `CredentialProviderService` (androidx.credentials) handles create and get
  through the core authenticator; the system API is Android 14+ (API 34), and
  API 28–33 devices use the androidx compat provider via Google Play services
  (D-1303).
- `callingAppInfo` origins are verified against a bundled, signed copy of
  Google's privileged-browser allowlist — bundled like the sites dataset,
  never fetched at runtime; core makes no network calls (D-1304).
- Passkey import/export goes through Credential Manager where the APIs exist.

### 12.5 Clipboard

- Clipboard copies are marked sensitive (`ClipDescription.EXTRA_IS_SENSITIVE`)
  and cleared after 30 s.

### 12.6 Build and targets

- `core-ffi` is a UniFFI crate over `studge-core` (D-1301); the native
  libraries are built with cargo-ndk for arm64-v8a, armeabi-v7a and x86_64 and
  copied into `jniLibs` by a script (D-1305).
- Targets: APK ≤ 20 MB, cold start < 1.5 s on a 3 GB RAM phone.

<!-- SPEC-END -->
