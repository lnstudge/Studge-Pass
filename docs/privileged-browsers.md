# Verified-browser allowlist (A2 / R-1301 fix) — provenance and exclusions

Decision: D-1318 (supersedes the D-1304 assumption about where the list
comes from). Work-order step A2, founder decision 2026-12-30.

## Source

- **File:** Google's privileged-apps list for Google Password Manager
  passkeys — the allowlist of apps allowed to make Credential Manager calls
  on behalf of other relying parties (browsers setting the `origin`
  parameter).
- **URL:** https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json
  (served from Google's own domain; response headers included
  `Server: sffe` and a CSP report group `gpm-privileged-apps-team`).
- **Downloaded:** 2026-12-30 over HTTPS (response `Date: Wed, 30 Dec 2026
  01:41:23 GMT`, `Last-Modified: Mon, 28 Dec 2026 22:48:00 GMT`).
- **SHA-256 of the downloaded file:**
  `700e3b9f574d12b354022b6424f8a5c2f0c45f8abdbdc3a135e39e8988a0f503`
  (33,234 bytes, 83 entries, 109 signatures: 89 `release`, 20 `userdebug`).
- **Verbatim copy in the repo:** `docs/data/privileged-apps-source.json`.
- **Note (founder, 2026-12-30):** Google's documentation pages
  (developer.android.com/identity/sign-in/privileged-apps and
  .../credential-provider, androidx `CallingAppInfo` javadoc) describe the
  mechanism and the JSON format but do **not** print the list; the file
  itself is served from Google's domain. This list is Google's list **for
  passkey privileged apps, reused for autofill** caller verification.
- **Format:** the same JSON androidx.credentials
  `CallingAppInfo.getOrigin(privilegedAllowlist)` consumes:
  `{"apps":[{"type":"android","info":{"package_name":...,"signatures":[{"build":"release","cert_fingerprint_sha256":"AA:BB:..."}]}}]}`.

## What the app bundles and how it is protected

- `android/app/src/main/assets/privileged_browsers.json` — the
  release-filtered list the app actually loads (56 browser packages,
  63 release signatures).
- **SHA-256 of the bundled file:**
  `42d64a0a6338d37affeebf1b7fe7398d19c1b6f2ffd11a5664eb3ce13f7d26b4`,
  pinned as `BrowserVerifier.PINNED_LIST_SHA256`; the verifier refuses the
  list on any mismatch (fail closed), and `BrowserVerifierTest` re-hashes
  the repo file against the pin on every `testDebugUnitTest` run (CI tamper
  check).
- **Never loaded at run time from the network** — the asset is bundled in
  the APK; core makes no network calls (repo rule 9).
- Regeneration: `python3 tools/build-browser-list.py` (fails if the source
  file's SHA-256 does not match the pin above; deterministic output).
- Refreshes are reviewed repo changes, like the sites dataset (D-1002 /
  D-1304).

## Release filter (founder decision 2026-12-30)

Keep only real web browsers. Leave out: debug/test packages, signatures
marked `userdebug`, entries that are not browsers (Google Play services,
remote desktop, FIDO or credential clients), and anything the maintainer is
not sure is a browser. Nothing was added that is not in the source file.

### Excluded packages (27 of 83) with reasons

Debug / test packages:

| package | reason |
| --- | --- |
| com.google.android.apps.chrome | Chrome debug build (userdebug signature only) |
| org.mozilla.fennec_webauthndebug | Firefox WebAuthn debug build |
| org.mozilla.fenix.debug | Fenix debug build |
| com.duckduckgo.mobile.android.debug | DuckDuckGo debug package |
| com.microsoft.emmx.rolling | Edge internal rolling build (userdebug signature only) |
| com.microsoft.emmx.local | Edge local debug build (userdebug signature only) |
| io.island.IslandDev | Island dev build (userdebug signature only) |
| io.island.island.dev.intune | Island dev build, Intune (userdebug signature only) |
| com.vivaldi.browser.sopranos | Vivaldi internal test channel (Sopranos) |
| com.yandex.browser.broteam | Yandex internal team build |

Not browsers:

| package | reason |
| --- | --- |
| com.google.android.gms | Google Play services (system service, not a browser) |
| com.citrix.Receiver | Citrix Workspace/Receiver remote app and desktop client |
| com.microsoft.rdc.androidx | Microsoft Remote Desktop client |
| com.fido.fido2client | FIDO2 credential client, not a browser |
| com.oplus.credential | OPPO/OnePlus credential service, not a browser |
| com.amazon.cloud9 | AWS Cloud9 cloud IDE client; not a web browser |

Unsure whether it is a real user-facing web browser (left out per the
founder's if-unsure rule):

| package | reason |
| --- | --- |
| org.mozilla.reference.browser | Mozilla reference/demo browser app, not a shipping user browser |
| com.zoho.primeum.stable | unsure what this Zoho app is |
| com.wsapp.browser | unsure what this app is |
| io.github.jqssun.helium | unsure whether this is a user-facing web browser |
| com.browser.red | unsure what this app is |
| com.keepbrowser | unsure what this app is |
| com.mushgach.browser | unsure what this app is |
| com.netskope.browser | enterprise security vendor; unsure it is a user-facing web browser |
| com.norton.neo | unsure whether this is a user-facing web browser |
| org.barebrowser | unsure whether this is a user-facing web browser |
| com.ddu.browser.oversea | obscure regional browser; unsure -> left out per rule |

### userdebug signatures dropped from kept packages (12)

`com.android.chrome`, `org.chromium.chrome`, `com.sec.android.app.sbrowser`,
`com.sec.android.app.sbrowser.beta`, `io.island.Island`,
`io.island.IslandCanary`, `io.island.IslandBeta`, `io.island.island.intune`,
`io.island.island.canary.intune`, `io.island.island.beta.intune`,
`net.quetta.browser`, `ai.perplexity.comet` — each kept with its
`release` signature(s) only. (Exact fingerprints are printed by
`tools/build-browser-list.py`.)

### Kept packages (56)

Chrome (stable/beta/dev/canary), Chromium, Firefox (stable/beta/focus/
aurora/rocket/fenix/focus beta/focus nightly/klar), Edge
(stable/beta/dev/canary), Brave (stable/beta/nightly), Vanadium, Vivaldi
(stable/snapshot), AOSP Browser, Samsung Internet (stable/beta), Yandex
(stable/beta/alpha/corp/canary), Talon (stable/beta/intune), DuckDuckGo,
Naver Whale, HeyTap Browser, Island (stable/canary/beta/intune variants),
Quetta, Seznam, Opera Mini (stable/beta), Perplexity Comet, Waterfox,
Opera (stable/beta), Aloha (both packages), Puffin Secure Browser, Aerium.

## Debug-only test-browser exception

The instrumented tests drive fills through the debug
`com.studge.pass.TestBrowserActivity` WebView, which is not a real browser.
The debug source set ships `android/app/src/debug/assets/debug_test_browser.json`
allowlisting exactly that one flattened component
(`com.studge.pass/com.studge.pass.TestBrowserActivity`). Release builds do
not contain the asset — proven by the CI build check in the `android` job
(assembles the release APK and asserts the asset and the debug activity
classes are absent) — so the exception is provably absent from release.
The exception is component-scoped, so the R-1301 hostile activity (same
package, different class) is still refused in debug builds.
