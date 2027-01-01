#!/usr/bin/env python3
"""Build the release browser allowlist from Google's privileged-apps file.

Source (downloaded over HTTPS on 2026-12-30, verbatim copy committed at
docs/data/privileged-apps-source.json):
  https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json
  SHA-256 700e3b9f574d12b354022b6424f8a5c2f0c45f8abdbdc3a135e39e8988a0f503
  (response Last-Modified: Mon, 28 Dec 2026 22:48:00 GMT)

This is Google's list of privileged apps for Google Password Manager
passkeys (the same JSON format androidx.credentials CallingAppInfo
.getOrigin(privilegedAllowlist) consumes). Google's documentation pages
describe the mechanism but do not print the list; the file itself is
served from Google's own domain. Studge Pass reuses it for autofill
caller verification (decision D-1318, work-order step A2): a fill or
save offer requires the calling app's package to be on this list AND its
signing certificate SHA-256 to match a listed release fingerprint.

Release filter (founder decision, 2026-12-30): keep only real web
browsers; leave out debug/test packages, signatures marked "userdebug",
and entries that are not browsers (Google Play services, remote desktop,
FIDO or credential clients). Entries the maintainer is not sure are
browsers are left out too. NOTHING is added that is not in the source
file. The exclusions with reasons are printed and recorded in
docs/privileged-browsers.md.

Usage: python3 tools/build-browser-list.py
Reads docs/data/privileged-apps-source.json, writes
android/app/src/main/assets/privileged_browsers.json (deterministic:
input order preserved, 2-space indent) and prints the exclusion report.
The script fails if the source file's SHA-256 does not match the pin
above, so a changed upstream file cannot silently change the allowlist.
"""

import hashlib
import json
import re
import sys

SOURCE = "docs/data/privileged-apps-source.json"
OUTPUT = "android/app/src/main/assets/privileged_browsers.json"
PINNED_SOURCE_SHA256 = (
    "700e3b9f574d12b354022b6424f8a5c2f0c45f8abdbdc3a135e39e8988a0f503"
)

FINGERPRINT_RE = re.compile(r"([0-9A-F]{2}:){31}[0-9A-F]{2}")

# package_name -> reason it is KEPT (a real web browser).
KEEP = {
    "com.android.chrome": "Chrome stable",
    "com.chrome.beta": "Chrome Beta",
    "com.chrome.dev": "Chrome Dev",
    "com.chrome.canary": "Chrome Canary",
    "org.chromium.chrome": "Chromium",
    "org.mozilla.firefox": "Firefox",
    "org.mozilla.firefox_beta": "Firefox Beta",
    "org.mozilla.focus": "Firefox Focus",
    "org.mozilla.fennec_aurora": "Firefox Aurora",
    "org.mozilla.rocket": "Firefox Rocket",
    "org.mozilla.fenix": "Fenix (Firefox preview)",
    "org.mozilla.focus.beta": "Firefox Focus Beta",
    "org.mozilla.focus.nightly": "Firefox Focus Nightly",
    "org.mozilla.klar": "Firefox Klar",
    "com.microsoft.emmx": "Edge stable",
    "com.microsoft.emmx.beta": "Edge Beta",
    "com.microsoft.emmx.dev": "Edge Dev",
    "com.microsoft.emmx.canary": "Edge Canary",
    "com.brave.browser": "Brave",
    "com.brave.browser_beta": "Brave Beta",
    "com.brave.browser_nightly": "Brave Nightly",
    "app.vanadium.browser": "Vanadium (GrapheneOS)",
    "com.vivaldi.browser": "Vivaldi",
    "com.vivaldi.browser.snapshot": "Vivaldi Snapshot",
    "com.android.browser": "AOSP stock Browser",
    "com.sec.android.app.sbrowser": "Samsung Internet",
    "com.sec.android.app.sbrowser.beta": "Samsung Internet Beta",
    "com.yandex.browser": "Yandex Browser",
    "com.yandex.browser.beta": "Yandex Browser Beta",
    "com.yandex.browser.alpha": "Yandex Browser Alpha",
    "com.yandex.browser.corp": "Yandex Browser for organizations",
    "com.yandex.browser.canary": "Yandex Browser Canary",
    "com.talonsec.talon": "Talon secure enterprise browser",
    "com.talonsec.talon_beta": "Talon Beta",
    "com.talonsec.intune.talon": "Talon (Intune-managed)",
    "com.duckduckgo.mobile.android": "DuckDuckGo",
    "com.naver.whale": "Naver Whale",
    "com.heytap.browser": "HeyTap Browser (OPPO/OnePlus/realme)",
    "io.island.Island": "Island enterprise browser",
    "io.island.IslandCanary": "Island Canary",
    "io.island.IslandBeta": "Island Beta",
    "io.island.island.intune": "Island (Intune-managed)",
    "io.island.island.canary.intune": "Island Canary (Intune)",
    "io.island.island.beta.intune": "Island Beta (Intune)",
    "net.quetta.browser": "Quetta Browser",
    "cz.seznam.sbrowser": "Seznam Browser",
    "com.opera.mini.native": "Opera Mini",
    "com.opera.mini.native.beta": "Opera Mini Beta",
    "ai.perplexity.comet": "Perplexity Comet (AI browser)",
    "net.waterfox.android.release": "Waterfox",
    "com.opera.browser": "Opera",
    "com.opera.browser.beta": "Opera Beta",
    "com.aloha.browser": "Aloha Browser",
    "com.alohamobile.browser": "Aloha Browser (legacy package)",
    "com.cloudmosa.puffinSecureBrowser": "Puffin Secure Browser",
    "com.aeriumbrowser.android": "Aerium Browser",
    # A1 (2026-12-31): com.amazon.cloud9 is the package name of Amazon's
    # Silk browser (APKMirror/APKPure list "Silk Browser" by Amazon Mobile
    # LLC under this package; Google Play: play.google.com/store/apps/details
    # ?id=com.amazon.cloud9). It was wrongly excluded as "AWS Cloud9 IDE".
    "com.amazon.cloud9": "Amazon Silk browser",
}

# package_name -> (category, reason) for everything left out.
DROP = {
    # Debug / test packages (founder: leave out debug and test packages).
    "com.google.android.apps.chrome": ("debug/test", "Chrome debug build (userdebug signature only)"),
    "org.mozilla.fennec_webauthndebug": ("debug/test", "Firefox WebAuthn debug build"),
    "org.mozilla.fenix.debug": ("debug/test", "Fenix debug build"),
    "com.duckduckgo.mobile.android.debug": ("debug/test", "DuckDuckGo debug package"),
    "com.microsoft.emmx.rolling": ("debug/test", "Edge internal rolling build (userdebug signature only)"),
    "com.microsoft.emmx.local": ("debug/test", "Edge local debug build (userdebug signature only)"),
    "io.island.IslandDev": ("debug/test", "Island dev build (userdebug signature only)"),
    "io.island.island.dev.intune": ("debug/test", "Island dev build, Intune (userdebug signature only)"),
    "com.vivaldi.browser.sopranos": ("debug/test", "Vivaldi internal test channel (Sopranos)"),
    "com.yandex.browser.broteam": ("debug/test", "Yandex internal team build"),
    # Not browsers (founder named Play services, remote desktop, FIDO and
    # credential clients as examples).
    "com.google.android.gms": ("not-a-browser", "Google Play services (system service, not a browser)"),
    "com.citrix.Receiver": ("not-a-browser", "Citrix Workspace/Receiver remote app and desktop client"),
    "com.microsoft.rdc.androidx": ("not-a-browser", "Microsoft Remote Desktop client"),
    "com.fido.fido2client": ("not-a-browser", "FIDO2 credential client, not a browser"),
    "com.oplus.credential": ("not-a-browser", "OPPO/OnePlus credential service, not a browser"),
    # A1 research 2026-12-31: what each entry actually is. Entries that
    # appear to be real user-facing browsers are NOT added without a founder
    # decision — they stay out per the if-unsure rule and are listed for
    # review in docs/privileged-browsers.md.
    "org.mozilla.reference.browser": ("not-verified", "Mozilla Reference Browser: developer reference implementation / technology preview (mozilla-mobile/reference-browser), not a shipping consumer browser"),
    "com.zoho.primeum.stable": ("not-verified", "Ulaa Browser by Zoho: real consumer browser on Google Play; not added without founder review"),
    "com.wsapp.browser": ("not-verified", "WS Browser: Fast & Lightweight (Devwsapp): small browser on Google Play; not added without founder review"),
    "io.github.jqssun.helium": ("not-verified", "Helium Browser (renamed Titanium Browser) by jqssun: community open-source Vanadium/Chromium build; not added without founder review"),
    "com.browser.red": ("not-verified", "package now lists 'Private Browser: Incognito App' on Google Play; the original Red Browser was removed from Play in Dec 2023 — provenance unclear"),
    "com.keepbrowser": ("not-verified", "Keep Browser: Tree Tabs (RSA TECHNOLOGIES): real browser on Google Play; not added without founder review"),
    "com.mushgach.browser": ("not-verified", "The Supervisor Browser: kosher filtered browser for the ultra-Orthodox Jewish public; niche regional browser, not added without founder review"),
    "com.netskope.browser": ("not-verified", "Netskope Enterprise Browser: corporate policy-enforced browser distributed via EMM/MDM; enterprise-managed, not added without founder review"),
    "com.norton.neo": ("not-verified", "Norton Neo Secure Browser + VPN (Gen Digital): real consumer browser on Google Play; not added without founder review"),
    "org.barebrowser": ("not-verified", "Bare: small open-source de-Googled Chromium build for Android; not added without founder review"),
    "com.ddu.browser.oversea": ("not-verified", "DDU Browser: international build of Baidu's DU Browser; regional browser, not added without founder review"),
}


def main() -> int:
    raw = open(SOURCE, "rb").read()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != PINNED_SOURCE_SHA256:
        print(f"ERROR: source SHA-256 {digest} != pinned {PINNED_SOURCE_SHA256}", file=sys.stderr)
        print("Re-review the upstream file and update the pin deliberately.", file=sys.stderr)
        return 1

    data = json.loads(raw.decode("utf-8"))
    apps = data["apps"]
    seen = set()
    out_apps = []
    exclusions = []
    dropped_userdebug = []

    for app in apps:
        if app.get("type") != "android":
            exclusions.append((app["info"]["package_name"], "not-a-browser", "type is not android"))
            continue
        info = app["info"]
        pkg = info["package_name"]
        if pkg in seen:
            print(f"ERROR: duplicate package {pkg}", file=sys.stderr)
            return 1
        seen.add(pkg)
        sigs = info["signatures"]
        for s in sigs:
            if set(s.keys()) != {"build", "cert_fingerprint_sha256"}:
                print(f"ERROR: unexpected signature keys in {pkg}: {sorted(s.keys())}", file=sys.stderr)
                return 1
            if not FINGERPRINT_RE.fullmatch(s["cert_fingerprint_sha256"]):
                print(f"ERROR: malformed fingerprint in {pkg}", file=sys.stderr)
                return 1

        if pkg in KEEP:
            release_sigs = [s for s in sigs if s.get("build") == "release"]
            for s in sigs:
                if s.get("build") != "release":
                    dropped_userdebug.append((pkg, s["cert_fingerprint_sha256"]))
            if not release_sigs:
                exclusions.append((pkg, "debug/test", "no release signature left after filtering"))
                continue
            out_apps.append({
                "type": "android",
                "info": {"package_name": pkg, "signatures": release_sigs},
            })
        elif pkg in DROP:
            category, reason = DROP[pkg]
            exclusions.append((pkg, category, reason))
        else:
            print(f"ERROR: unclassified package {pkg} — classify it deliberately", file=sys.stderr)
            return 1

    missing = set(KEEP) | set(DROP)
    unknown = seen - missing
    if unknown:
        print(f"ERROR: unclassified packages: {sorted(unknown)}", file=sys.stderr)
        return 1

    out = {"apps": out_apps}
    with open(OUTPUT, "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)
        f.write("\n")

    out_raw = open(OUTPUT, "rb").read()
    print(f"kept {len(out_apps)} browser packages "
          f"({sum(len(a['info']['signatures']) for a in out_apps)} release signatures)")
    print(f"output SHA-256: {hashlib.sha256(out_raw).hexdigest()}")
    print(f"\nexclusions ({len(exclusions)} packages):")
    for pkg, category, reason in exclusions:
        print(f"  [{category}] {pkg}: {reason}")
    print(f"\nuserdebug signatures dropped from kept packages ({len(dropped_userdebug)}):")
    for pkg, fp in dropped_userdebug:
        print(f"  {pkg}: {fp}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
