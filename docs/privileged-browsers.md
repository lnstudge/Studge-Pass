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
  release-filtered list the app actually loads (57 browser packages,
  65 release signatures).
- **SHA-256 of the bundled file:**
  `9f5c154e77af46a07f1bc7346a569cafa4a37ee7f8d5377a4499a6e2e1b633db`,
  pinned as `BrowserVerifier.PINNED_LIST_SHA256`; the verifier refuses the
  list on any mismatch (fail closed), and `BrowserVerifierTest` re-hashes
  the repo file against the pin on every `testDebugUnitTest` run (CI tamper
  check). Previous pin (56 packages, before the A1 Silk correction):
  `42d64a0a6338d37affeebf1b7fe7398d19c1b6f2ffd11a5664eb3ce13f7d26b4`.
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

### Excluded packages (26 of 83) with reasons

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

Not verified as shipping user-facing browsers (A1 re-review 2026-12-31;
left out per the founder's if-unsure rule — entries marked "real browser"
appear to be genuine user-facing browsers and are listed here for founder
review, not added without a founder decision):

| package | reason |
| --- | --- |
| org.mozilla.reference.browser | Mozilla Reference Browser — developer reference implementation / technology preview (mozilla-mobile/reference-browser), not a shipping consumer browser |
| com.zoho.primeum.stable | Ulaa Browser by Zoho — real consumer browser on Google Play; not added without founder review |
| com.wsapp.browser | WS Browser: Fast & Lightweight (Devwsapp) — small browser on Google Play; not added without founder review |
| io.github.jqssun.helium | Helium Browser (renamed Titanium Browser) by jqssun — community open-source Vanadium/Chromium build; not added without founder review |
| com.browser.red | package now lists "Private Browser: Incognito App" on Google Play; the original Red Browser was removed from Play in Dec 2023 — provenance unclear |
| com.keepbrowser | Keep Browser: Tree Tabs (RSA TECHNOLOGIES) — real browser on Google Play; not added without founder review |
| com.mushgach.browser | The Supervisor Browser — kosher filtered browser for the ultra-Orthodox Jewish public; niche regional browser, not added without founder review |
| com.netskope.browser | Netskope Enterprise Browser — corporate policy-enforced browser distributed via EMM/MDM; enterprise-managed, not added without founder review |
| com.norton.neo | Norton Neo Secure Browser + VPN (Gen Digital) — real consumer browser on Google Play; not added without founder review |
| org.barebrowser | Bare — small open-source de-Googled Chromium build for Android; not added without founder review |
| com.ddu.browser.oversea | DDU Browser — international build of Baidu's DU Browser; regional browser, not added without founder review |

### userdebug signatures dropped from kept packages (13)

`com.android.chrome`, `org.chromium.chrome`, `com.sec.android.app.sbrowser`,
`com.sec.android.app.sbrowser.beta`, `io.island.Island`,
`io.island.IslandCanary`, `io.island.IslandBeta`, `io.island.island.intune`,
`io.island.island.canary.intune`, `io.island.island.beta.intune`,
`net.quetta.browser`, `ai.perplexity.comet`, `com.amazon.cloud9` — each kept
with its `release` signature(s) only. (Exact fingerprints are printed by
`tools/build-browser-list.py`.)

### Kept packages (57)

Chrome (stable/beta/dev/canary), Chromium, Firefox (stable/beta/focus/
aurora/rocket/fenix/focus beta/focus nightly/klar), Edge
(stable/beta/dev/canary), Brave (stable/beta/nightly), Vanadium, Vivaldi
(stable/snapshot), AOSP Browser, Samsung Internet (stable/beta), Yandex
(stable/beta/alpha/corp/canary), Talon (stable/beta/intune), DuckDuckGo,
Naver Whale, HeyTap Browser, Island (stable/canary/beta/intune variants),
Quetta, Seznam, Opera Mini (stable/beta), Perplexity Comet, **Amazon Silk**
(A1 correction, see below), Waterfox,
Opera (stable/beta), Aloha (both packages), Puffin Secure Browser, Aerium.

### A1 correction (2026-12-31): com.amazon.cloud9 is Amazon Silk

`com.amazon.cloud9` was excluded as "AWS Cloud9 cloud IDE client". That was
wrong: it is the package name of **Amazon's Silk browser**. Evidence:

- APKMirror lists "Amazon Silk - Web Browser" by Amazon Mobile LLC under
  this package (apkmirror.com/apk/amazon-mobile-llc/silk-browser/);
  APKPure lists "Silk Browser" as com.amazon.cloud9; the Google Play
  listing is play.google.com/store/apps/details?id=com.amazon.cloud9.
- The Google source file itself carries two `release` fingerprints plus one
  `userdebug` signature for this package — the pattern of a shipping
  browser with more than one release track, not an IDE client.

It is now allowlisted with its two release fingerprints from the same
source file (the userdebug signature stays excluded). All derived artifacts
were updated together: the bundled asset (new SHA-256 pinned in
`BrowserVerifier.kt`, old pin recorded above), the manifest `<queries>`
list, this document, `tools/build-browser-list.py`, and
`BrowserVerifierTest` (which now asserts Silk is present with exactly its
release fingerprints).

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
