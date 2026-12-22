# Proposal: more ways to sign in, unlock and back up

- **Status:** the founder asked for all of these options (2026-12-22). The
  designs below are **proposed** and wait for review. SPEC.md and
  THREAT_MODEL.md do not change until each design is approved.
- **No app code exists for these options yet.** The Figma mockup shows the
  intended screens.

## 1. Rules every option must keep

1. The master password and the Secret Key stay the only way to create the MUK
   (SPEC §4.3). Every option is either a local shortcut to an already unlocked
   device, a way to find the account, or another place to keep ciphertext.
2. The relay never receives anything in SPEC §7.11.
3. Every new envelope is XChaCha20-Poly1305 with the full AAD of SPEC §5.3, a
   new `record_type`, and its own HKDF label. A failure is a hard error.
4. Every option is off until the person turns it on, can be turned off on its
   own, and says in plain words what it costs in safety.
5. The master password always works, so losing a phone, passkey, key or online
   account never locks anyone out.

## 2. Summary

| Option | What it does | What it can never do | New crypto design | Main cost |
| --- | --- | --- | --- | --- |
| PIN | Opens the vault on a device already set up | Work on another device | Yes | Short, so easier to guess |
| Passkey, security key (unlock) | Same, without typing | Work without the person's check | Yes | Whoever can use the passkey on that device can open the vault |
| Passkey, security key (new device) | Fills in the Secret Key | Replace the master password | Yes, and a spec change | A sealed copy of the Secret Key sits on the relay |
| Google, Apple, email | Finds the account id | Unlock, sign in to the relay, or reset anything | No | The company learns the person uses Studge Pass |
| Cloud drives, WebDAV | Stores the encrypted backup | Read it | No | The service sees sizes and times; an access token is stored |
| USB | Stores the encrypted backup | Read it | No | A copy that can be lost |
| Automatic backup, history | Makes and keeps copies | Read them | No | Old copies open with old passwords |

## 3. Quick unlock on a device already set up

### 3.1 Shared envelope

```
QU_env = AEAD(k_method, MUK, nonce,
              aad = {suite, scope: account_id, item_id: null,
                     record_type: "quick-unlock/<method>",
                     field_name: hex(device_id), schema_version: 1})
```

The envelope stays on the device and is never synced, exported or backed up.
THREAT_MODEL §8 says the MUK is never stored. That becomes "never stored
unsealed", and only for people who turn quick unlock on.

The envelope is deleted on a password change, a completed recovery, a device
revocation, or when the method is turned off.

### 3.2 PIN on Android

```
p     = Argon2id(PIN, device_salt, parameters of SPEC §4.3)
h     = HMAC-SHA256(K_hw, p)          // K_hw: Android Keystore, not exportable
k_pin = HKDF-SHA256(ikm = p || h, salt = device_id,
                    info = "studge/v1/quick-unlock-pin", L = 32)
```

- A 6-digit PIN has only a million values, so its strength comes from `K_hw`.
  A copy of the phone's storage is useless without the phone's own hardware.
- `K_hw` is created with `setMaxUsageCount(5)`. Each guess uses it once, and
  Android deletes the key when the count reaches zero. After a correct PIN the
  app makes a new key and seals the envelope again.
- Android enforces that count in hardware only where the phone reports
  `FEATURE_KEYSTORE_LIMITED_USE_KEY`. **Recommendation:** offer the PIN only on
  those phones. An app-side counter can be rolled back by someone who controls
  the phone.
- The app asks for the master password after a restart. This is an app rule,
  not a cryptographic one, and the UI must not claim more.

### 3.3 PIN in the browser extension and desktop app

A browser extension has no hardware that can count wrong tries. So the sealed
envelope lives only in memory (`chrome.storage.session`), and disappears when
the browser closes. Five wrong tries delete it. It is never written to disk.
Someone who can read the browser's memory is already A6 (out of scope).

### 3.4 Passkey and security key

The WebAuthn `prf` extension gives a secret that only that passkey can produce.

```
k_prf = HKDF-SHA256(ikm = prf_output, salt = prf_salt,
                    info = "studge/v1/quick-unlock-prf", L = 32)
```

- `prf_salt` is 32 random bytes per credential. User verification is required.
- If the passkey or key does not return a PRF result, setup stops with a clear
  message. There is no weaker fallback.
- Studge Pass must refuse to be the place that stores its own unlock passkey.
- PRF support differs by browser, system and key, so each platform needs a
  tested support list before release.

## 4. Passkey or security key on a new device

The passkey carries `account_id` as its user handle. Setup stores this on the
relay:

```
k_sk   = HKDF-SHA256(ikm = prf_output, salt = prf_salt,
                     info = "studge/v1/secret-key-prf", L = 32)
SK_env = AEAD(k_sk, secret_key, nonce,
              aad = {…, record_type: "secret-key-prf",
                     field_name: credential_id_hash, …})
```

1. The new device asks the relay for a challenge and signs it with the passkey.
2. The relay checks the signature (`p256`, already approved) and returns
   `SK_env`. All failures look the same.
3. The device opens `SK_env`, then asks for the master password and signs in
   normally (SPEC §7.3).

**This needs the founder's explicit approval.** SPEC §4.2 says the Secret Key
must not be "embedded in any request". Here the relay would hold it sealed
under a 256-bit key it never sees, like the AK envelope. The remaining risk: a
person who takes over the account that syncs the passkey may get the Secret
Key, and then only the master password protects the vault.

**Alternative:** no passkeys on new devices. The recovery kit and "another
device" already cover this case.

## 5. Google, Apple and email

These only answer one question: which account id belongs to this person?

- The link is made from a signed-in device. The relay stores
  `BLAKE3-keyed(relay_locator_key, provider || subject)` and the `account_id`.
  It does not store names, pictures or provider tokens.
- A successful sign-in returns `account_id` and nothing else. It gives no
  session token. The person still needs the Secret Key and master password.
- Nothing in this flow can reset, recover or approve anything.
- Google and Apple use the authorization code flow with PKCE, `state` and
  `nonce`, in the system browser and never in an embedded page.
- The relay receives the ID token directly from the provider over TLS. OpenID
  Connect allows that check in place of the token signature, so no new RSA crate
  is needed. Apple's client secret is an ES256 token, which `p256` covers.
- Email codes: 6 digits, one use, 10 minutes, 5 tries, bound to the device that
  asked, compared in constant time. The answer is the same whether or not the
  address is known. The mail service sees the address.
- Off by default on self-hosted relays, because each needs its own provider keys.

A dishonest relay could return the wrong account id. Sign-in then fails, and
OPAQUE reveals nothing about the password.

## 6. Backup places and automatic backup

All of these store the existing `.studgevault` container (D-0307), whose records
are already encrypted. Two results follow: there is no new encryption, and an
automatic backup can run while the vault is locked.

- **Google Drive** uses the `drive.file` permission, so the app reaches only
  files it made. **Dropbox** and **OneDrive** use their app-folder permissions.
- **iCloud Drive** is offered only on Apple devices.
- **WebDAV:** HTTPS only, an app password, and no redirects to another host.
- **USB:** the system file picker. No new permission.
- Access tokens and app passwords live in the system keystore. They are never
  synced, logged, exported or put in a backup.
- Network calls go through the injected `Transport` trait (AGENTS.md rule 9).
- A file from any of these places is hostile input: strict size limits, strict
  parsing and full signature checks before anything is shown.
- Each write is read back and compared before the app says "saved". History
  keeps 10 copies by default, and a failed or overdue backup is always shown.

**An important limit.** A password change does not change the Account Key (SPEC
§4.12). Someone with an old backup, the *old* password and the Secret Key can
get the Account Key, and could use it on newer ciphertext too. Deleting old
copies helps but cannot be guaranteed on someone else's server. The app must
offer to delete old copies after a password change. Rotating the Account Key
when a password may have leaked should be designed before automatic backup ships.

## 7. New names to approve

| Kind | Names |
| --- | --- |
| HKDF labels | `studge/v1/quick-unlock-pin`, `studge/v1/quick-unlock-prf`, `studge/v1/secret-key-prf` |
| Record types | `quick-unlock/pin`, `quick-unlock/prf`, `secret-key-prf` |
| Relay data | passkey public keys with `SK_env`; account locators |
| Crates | none for cryptography |

## 8. Risks to record when a design is approved

| Risk | Severity | Planned answer | Test that must pass |
| --- | --- | --- | --- |
| PIN guessed on a stolen phone | high | Hardware count of 5; hidden where not supported | Sixth guess fails after the app's own data is restored from a copy |
| PIN envelope copied to a computer | high | `K_hw` cannot leave the phone | Envelope does not open without `K_hw` |
| Extension PIN envelope written to disk | high | Session storage only | Nothing left in the profile after a browser restart |
| Quick unlock survives a password change | high | Envelope deleted | Old PIN and passkey fail after a change |
| Envelopes swapped between method, device or account | high | AAD binding | Every swap fails to decrypt |
| Relay swaps or replays `SK_env` | medium | AEAD, then a normal sign-in | Evil relay test |
| Google, Apple or email account taken over | medium | Returns only an account id | A linked login alone gets no token and no ciphertext |
| Email or sign-in flow reveals who has an account | medium | Same answer and similar timing | Known and unknown addresses compared |
| Email code guessed | medium | 5 tries, 10 minutes, rate limits | Sixth try and expired code fail |
| Backup token stolen from the device | medium | Keystore; app-only permission | Token absent from logs, exports and backups |
| Harmful file in a backup place | high | Strict parser and limits | Fuzzed, oversized and changed files are refused |
| Backup looks saved but is not | high | Read back and compare; overdue alert | Cut-off write is reported as failed |
| Old backup opened with an old password | high | Offer deletion; Account Key rotation | Rotation makes the old key useless for new data |

## 9. Suggested build order

Each step is its own phase and pull request, with its own self-attack review.

1. **USB backup.** No new cryptography, and it protects people from data loss
   soonest. Android needs backup export in `core-ffi` first.
2. **Account Key rotation** after a possible password leak (section 6).
3. **Automatic backup and history.**
4. **Cloud drives and WebDAV.**
5. **Passkey and security key unlock** on a device already set up.
6. **PIN unlock.**
7. **Passkey and security key on a new device**, if section 4 is approved.
   Android needs relay sync first (issue 100).
8. **Google, Apple and email.** Last, because it adds the least for the person
   and the most for the relay to run and protect.

An outside review of sections 3 and 4 is recommended before they ship.

## 10. Choices for the founder

| Question | Recommendation |
| --- | --- |
| May the relay hold the Secret Key sealed by a passkey (section 4)? | Yes, but only when the person turns it on, and after an outside review |
| Hide the PIN on phones that cannot count tries in hardware? | Yes |
| Design Account Key rotation before automatic backup ships? | Yes |
| Leave account sign-in off on self-hosted relays? | Yes |

## 11. Sources

- Android: [KeyGenParameterSpec.Builder](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder)
  and [Android Keystore](https://developer.android.com/training/articles/keystore)
- PRF support: [Corbado overview](https://www.corbado.com/blog/passkeys-prf-webauthn)
  (a vendor blog, to be checked on real devices)
- Google: [Drive API scopes](https://developers.google.com/workspace/drive/api/guides/api-specific-auth)
- OpenID Connect: [Core 1.0, section 3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html)
