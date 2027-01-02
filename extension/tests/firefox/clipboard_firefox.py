#!/usr/bin/env python3
"""C3 (work order 2027-01-02): real-Firefox E2E for the extension clipboard
countdown, via geckodriver + Selenium (Playwright cannot load the extension
in Firefox).

Flow: install the built Firefox extension (dist/firefox) as a TEMPORARY
add-on, pin extensions.webextensions.uuids so the popup address is known,
start geckodriver with --allow-system-access, open popup.html in a tab from
the chrome context with the system principal, onboard a vault, save a login
from the local fixture page, fill it, copy the password, CLOSE the popup,
and read the OS clipboard from outside after 20 s and after 45 s. Then the
compare-before-clear case: a later user copy must never be wiped.

Never raises extensions.background.idle.timeout — that would hide the bug
this test exists to catch (Firefox stops the background page after ~30 s
idle and the countdown must still fire via browser.alarms).

Usage:
  python clipboard_firefox.py --dist <dist/firefox> --geckodriver <path>
      [--firefox <binary>] [--fixtures http://127.0.0.1:8901] [--headed]
"""
import argparse
import json
import os
import subprocess
import sys
import time
import zipfile
from pathlib import Path

# Firefox 162 requires this env var (in addition to geckodriver's
# --allow-system-access) before it grants the chrome context / system
# principal. geckodriver and Firefox inherit this process's environment.
os.environ.setdefault("MOZ_REMOTE_ALLOW_SYSTEM_ACCESS", "1")

from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.firefox.options import Options
from selenium.webdriver.firefox.firefox_profile import FirefoxProfile
from selenium.webdriver.firefox.service import Service
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import WebDriverWait

ADDON_ID = "studge-pass@lnstudge.github.io"
# Fixed UUID pinned via extensions.webextensions.uuids so the popup address
# is deterministic: moz-extension://<UUID>/popup.html
EXT_UUID = "f47ac10b-58cc-4372-a567-0e02b2c3d479"
SECRET = "pw-pw-pw-pw-pw-pw"
ITEM_TITLE = "127.0.0.1:8901"
COPY_SECONDS = 30


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def make_xpi(dist: Path, out: Path) -> Path:
    """Zip the built extension with manifest.json at the archive root."""
    if out.exists():
        out.unlink()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(dist.rglob("*")):
            if f.is_file():
                z.write(f, f.relative_to(dist).as_posix())
    return out


def os_clipboard_read() -> str:
    """Read the OS clipboard from OUTSIDE the browser (PowerShell)."""
    r = subprocess.run(
        ["powershell", "-NoProfile", "-Command", "Get-Clipboard -Raw"],
        capture_output=True, text=True, timeout=30,
    )
    if r.returncode != 0:
        raise RuntimeError(f"Get-Clipboard failed: {r.stderr.strip()}")
    return r.stdout.replace("\r\n", "\n").rstrip("\n")


def os_clipboard_write(text: str) -> None:
    """Write the OS clipboard from outside the browser (a 'user copy')."""
    r = subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         "$txt = [Console]::In.ReadToEnd(); Set-Clipboard -Value $txt"],
        input=text, capture_output=True, text=True, timeout=30,
    )
    if r.returncode != 0:
        raise RuntimeError(f"Set-Clipboard failed: {r.stderr.strip()}")


def find_firefox(explicit: str | None) -> str | None:
    """Locate the Firefox binary: explicit arg, then common install paths."""
    if explicit:
        return explicit
    import shutil

    on_path = shutil.which("firefox")
    if on_path:
        return on_path
    for candidate in (
        r"C:\Program Files\Mozilla Firefox\firefox.exe",
        r"C:\Program Files (x86)\Mozilla Firefox\firefox.exe",
        "/usr/bin/firefox",
        "/usr/lib/firefox/firefox",
    ):
        if Path(candidate).exists():
            return candidate
    return None


class FirefoxExt:
    def __init__(self, args):
        self.fixtures = args.fixtures.rstrip("/")
        self.popup_url = f"moz-extension://{EXT_UUID}/popup.html"
        profile = FirefoxProfile()
        profile.set_preference(
            "extensions.webextensions.uuids", json.dumps({ADDON_ID: EXT_UUID})
        )
        # Silence first-run UI. extensions.background.idle.timeout is
        # deliberately NOT set (see module docstring).
        for k, v in {
            "browser.shell.checkDefaultBrowser": False,
            "browser.aboutConfig.showWarning": False,
            "datareporting.policy.dataSubmissionEnabled": False,
            "toolkit.telemetry.enabled": False,
            "browser.startup.homepage_override.mstone": "ignore",
            "trailhead.firstrun.branches": "nofirstrun-empty",
            "browser.newtabpage.enabled": False,
            "xpinstall.signatures.required": False,
        }.items():
            profile.set_preference(k, v)
        options = Options()
        options.profile = profile
        binary = find_firefox(args.firefox)
        if binary:
            options.binary_location = binary
        if not args.headed:
            options.add_argument("-headless")
        self.service = Service(
            executable_path=args.geckodriver,
            service_args=["--allow-system-access"],
            log_output=args.geckolog,
        )
        self.driver = webdriver.Firefox(options=options, service=self.service)
        # Temporary (session-lifetime) install of the UNSIGNED build: the
        # classic install_addon path allows it (the newer BiDi
        # install_web_extension path refuses unsigned add-ons with
        # ERROR_SIGNEDSTATE_REQUIRED even when xpinstall.signatures.required
        # is false). install_addon is deprecated in selenium 4.55 — filter
        # that warning only.
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            self.driver.install_addon(str(args.xpi), temporary=True)
        log("temporary add-on installed")
        self.popup_handle = None
        self.fixture_handle = None

    # ----- tab helpers -----
    def open_popup(self) -> None:
        d = self.driver
        d.set_context("chrome")
        d.execute_script(
            """
            const url = arguments[0];
            const win = Services.wm.getMostRecentWindow("navigator:browser");
            win.gBrowser.addTab(url, {
              triggeringPrincipal: Services.scriptSecurityManager.getSystemPrincipal(),
            });
            """,
            self.popup_url,
        )
        d.set_context("content")
        deadline = time.time() + 30
        while time.time() < deadline:
            for h in d.window_handles:
                if h == self.popup_handle:
                    continue
                d.switch_to.window(h)
                try:
                    if d.current_url.startswith(f"moz-extension://{EXT_UUID}/"):
                        self.popup_handle = h
                        log(f"popup tab open: {d.current_url}")
                        return
                except Exception:
                    pass
            time.sleep(0.5)
        raise RuntimeError("popup tab never appeared")

    def close_popup(self) -> None:
        d = self.driver
        if self.popup_handle is None:
            return
        d.switch_to.window(self.popup_handle)
        d.close()
        self.popup_handle = None
        # switch to a remaining tab
        d.switch_to.window(d.window_handles[0])
        log("popup closed")

    def open_fixture(self, path: str) -> None:
        d = self.driver
        if self.fixture_handle is None:
            self.fixture_handle = d.current_window_handle
        d.switch_to.window(self.fixture_handle)
        d.get(f"{self.fixtures}/{path}")
        log(f"fixture page: {path}")

    def wait_text(self, text: str, timeout: int = 60) -> None:
        WebDriverWait(self.driver, timeout).until(
            EC.presence_of_element_located((By.XPATH, f"//*[contains(text(), {json.dumps(text)})]"))
        )

    def click_button(self, text: str, timeout: int = 30) -> None:
        el = WebDriverWait(self.driver, timeout).until(
            EC.element_to_be_clickable(
                (By.XPATH, f"//button[normalize-space()={json.dumps(text)}]")
            )
        )
        el.click()

    # ----- flow steps -----
    def onboard(self) -> None:
        d = self.driver
        self.open_popup()
        self.wait_text("Create your vault", 60)
        pw_inputs = d.find_elements(By.CSS_SELECTOR, "input[type=password]")
        assert len(pw_inputs) >= 2, f"expected 2 password inputs, got {len(pw_inputs)}"
        pw_inputs[0].send_keys(SECRET)
        pw_inputs[1].send_keys(SECRET)
        self.click_button("Create vault")
        self.wait_text("No items yet", 90)
        log("vault created")
        self.close_popup()

    def save_login(self) -> None:
        d = self.driver
        self.open_fixture("login.html")
        d.find_element(By.CSS_SELECTOR, "input[name=username]").send_keys("demo.user")
        d.find_element(By.CSS_SELECTOR, "input[name=password]").send_keys(SECRET)
        d.find_element(By.CSS_SELECTOR, "button[type=submit]").click()
        time.sleep(2)  # let the content script report the submission
        self.open_popup()
        self.wait_text("Save login for", 30)
        self.click_button("Save")
        WebDriverWait(d, 30).until(
            EC.invisibility_of_element_located(
                (By.XPATH, "//*[contains(text(), 'Save login for')]")
            )
        )
        log("login saved")
        self.close_popup()

    def copy_password(self) -> float:
        """Open the popup on the fixture host, reveal and copy the password.
        Returns the monotonic timestamp of the copy."""
        d = self.driver
        self.open_fixture("login.html")  # reload: form-detected refreshes context
        time.sleep(1)
        self.open_popup()
        # vault row for the saved item
        row = WebDriverWait(d, 30).until(
            EC.element_to_be_clickable(
                (By.XPATH, f"//button[contains(@class,'sd-vault-row') and contains(., {json.dumps(ITEM_TITLE)})]")
            )
        )
        row.click()
        WebDriverWait(d, 15).until(
            EC.presence_of_element_located((By.CSS_SELECTOR, f"section[aria-label={json.dumps(ITEM_TITLE)}]"))
        )
        self.click_button("Reveal password")
        self.wait_text(SECRET, 15)
        self.click_button("Copy password")
        t_copy = time.monotonic()
        log("password copied")
        return t_copy

    def quit(self) -> None:
        try:
            self.driver.quit()
        except Exception:
            pass


def poll_clip(expected: str, timeout: float, interval: float = 1.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if os_clipboard_read() == expected:
                return True
        except Exception as e:
            log(f"clipboard read error: {e}")
        time.sleep(interval)
    return False


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dist", required=True, help="built extension dir (dist/firefox)")
    ap.add_argument("--geckodriver", required=True)
    ap.add_argument("--firefox", default=None)
    ap.add_argument("--fixtures", default="http://127.0.0.1:8901")
    ap.add_argument("--headed", action="store_true")
    ap.add_argument("--geckolog", default="geckodriver.log")
    ap.add_argument("--work", default=".")
    args = ap.parse_args()

    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    args.xpi = make_xpi(Path(args.dist), work / "studge-firefox.xpi")
    log(f"xpi written: {args.xpi}")

    fx = FirefoxExt(args)
    failures = []
    try:
        # ----- Test 1: countdown survives the popup closing -----
        fx.onboard()
        fx.save_login()
        t_copy = fx.copy_password()
        if not poll_clip(SECRET, 10):
            failures.append("T1: clip never held the secret after Copy password")
            log("FAIL T1: clip did not hold the secret")
        else:
            log("T1: clip holds the secret (read from outside)")
        fx.close_popup()

        # at +20 s the countdown (30 s) has not fired yet: still there
        delay = 20 - (time.monotonic() - t_copy)
        if delay > 0:
            time.sleep(delay)
        at20 = os_clipboard_read()
        log(f"T1: clip at +20s = {at20!r}")
        if at20 != SECRET:
            failures.append(f"T1: clip at +20s should still hold the secret, got {at20!r}")

        # at +45 s the alarm (fired at +30 s) must have cleared it
        delay = 45 - (time.monotonic() - t_copy)
        if delay > 0:
            time.sleep(delay)
        at45 = os_clipboard_read()
        log(f"T1: clip at +45s = {at45!r}")
        if at45 != "":
            # tolerate scheduling jitter, but record it
            cleared = poll_clip("", 15)
            at = time.monotonic() - t_copy
            log(f"T1: clip cleared at +{at:.1f}s (after the 45 s check)")
            if not cleared or at > 60:
                failures.append(f"T1: clip not cleared by +60s (at +45s was {at45!r})")
            else:
                failures.append(f"T1: clear landed late (+{at:.1f}s > 45s)")
        else:
            log("T1 PASS: cleared by +45s with the popup closed")

        # ----- Test 2: a later user copy is never wiped -----
        t_copy2 = fx.copy_password()
        if not poll_clip(SECRET, 10):
            failures.append("T2: clip never held the secret after second copy")
        fx.close_popup()
        # user copies something else at +10 s
        delay = 10 - (time.monotonic() - t_copy2)
        if delay > 0:
            time.sleep(delay)
        os_clipboard_write("user-copied-this")
        log("T2: user copy written from outside at +10s")
        delay = 45 - (time.monotonic() - t_copy2)
        if delay > 0:
            time.sleep(delay)
        at45 = os_clipboard_read()
        log(f"T2: clip at +45s = {at45!r}")
        if at45 != "user-copied-this":
            failures.append(f"T2: later user copy was wiped or changed: {at45!r}")
        else:
            log("T2 PASS: later user copy survived the countdown")
    finally:
        fx.quit()

    if failures:
        for f in failures:
            log(f"FAILURE: {f}")
        return 1
    log("ALL FIREFOX CLIPBOARD TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())