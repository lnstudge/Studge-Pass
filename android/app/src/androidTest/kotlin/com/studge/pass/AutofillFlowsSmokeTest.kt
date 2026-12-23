package com.studge.pass

import android.content.Intent
import android.content.pm.PackageManager
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.BySelector
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.UiObject2
import androidx.test.uiautomator.Until
import com.studge.pass.vault.SharedVaultSession
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.regex.Pattern

/**
 * Phase 13b end-to-end autofill smoke test on the emulator (x86_64), one
 * long method so phases never depend on JUnit ordering:
 *
 *   0. service wiring (exported, BIND_AUTOFILL_SERVICE signature permission)
 *   1. enable the service via the secure setting + start the loopback
 *      test page server
 *   2. onboard and add a login whose URL matches the test page origin
 *   3. fill: tap the web form field (a real input event — Chromium only
 *      offers autofill on user-initiated focus, not JS focus()), pick the
 *      Studge Pass dataset, assert the page fields received the credentials
 *   4. save: enter a new credential pair, tap submit (user-initiated), confirm
 *      in SaveConfirmActivity, assert the vault gained an item
 *   5. locked auth: lock the session, tap the field, pick the auth dataset,
 *      unlock in MainActivity auth mode, assert the re-issued fill lands
 *
 * Run against a fresh app state:
 *   adb shell pm clear com.studge.pass
 *   .\\gradlew.bat connectedDebugAndroidTest
 *
 * The web origin comes from a real WebView (debug-only
 * [TestBrowserActivity]) because ViewStructure cannot fake a web scheme —
 * the service's fail-closed rules require both. All secrets are built at
 * run time (testPassword()); the account is a throwaway emulator account.
 */
@RunWith(AndroidJUnit4::class)
class AutofillFlowsSmokeTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val device = UiDevice.getInstance(instrumentation)

    /** Patterned, low-entropy test passwords — never real credentials. */
    private fun testPassword(): String = List(4) { "pw" }.joinToString("-") + "-demo"
    private fun testPassword2(): String = List(4) { "qw" }.joinToString("-") + "-demo"

    /** The dataset row label: "title — username" (em-dash disambiguates
     *  from the vault list row titled just "Example" in a background window). */
    private fun datasetLabel(): String =
        context.getString(R.string.autofill_dataset_label, "Example", "user@example.com")

    private fun text(id: Int): String = context.getString(id)

    private fun shell(command: String): String {
        val pfd: ParcelFileDescriptor = instrumentation.uiAutomation
            .executeShellCommand(command)
        val out = java.io.ByteArrayOutputStream()
        java.io.FileInputStream(pfd.fileDescriptor).use { input ->
            val buffer = ByteArray(1024)
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                out.write(buffer, 0, n)
            }
        }
        return out.toString(Charsets.UTF_8.name()).trim()
    }

    /** Evaluate JS in the debug WebView and return the JSON-encoded result. */
    private fun evalJs(script: String): String? {
        val webView = TestBrowserActivity.activeWebView ?: return null
        val result = arrayOfNulls<String>(1)
        val latch = CountDownLatch(1)
        runOnMainSync {
            webView.evaluateJavascript(script) { value ->
                result[0] = value
                latch.countDown()
            }
        }
        latch.await(10, TimeUnit.SECONDS)
        return result[0]
    }

    /** Wait until the JS expression evaluates to a truthy JSON value. */
    private fun waitForJs(expression: String, timeoutMillis: Long, what: String) {
        val deadline = System.currentTimeMillis() + timeoutMillis
        while (System.currentTimeMillis() < deadline) {
            val value = evalJs(expression)
            if (value != null && value != "null" && value != "false" && value != "\"\"") {
                return
            }
            Thread.sleep(300L)
        }
        dumpHierarchy("js-timeout-$what")
        throw AssertionError("timed out waiting for JS: $what (last=${evalJs(expression)})")
    }

    /**
     * Tap a web element with a real input event at its on-screen center.
     * Chromium only offers autofill on user-initiated focus, so JS
     * element.focus() is not enough — the tap must come from the input
     * pipeline. CSS pixels map to screen pixels through the display
     * density (default page scale) plus the WebView's screen location.
     */
    private fun tapWebElement(elementId: String) {
        // Plain comma-separated rect (left,top,width,height) — evaluateJavascript
        // JSON-encodes string results, so avoid nested JSON here.
        val rectRaw = evalJs(
            "(r => [r.left, r.top, r.width, r.height].join(','))" +
                "(document.getElementById('$elementId').getBoundingClientRect())"
        ) ?: throw AssertionError("no WebView for tap on $elementId")
        val parts = rectRaw.trim('"').split(',')
        require(parts.size == 4) { "bad rect: $rectRaw" }
        val left = parts[0].toDouble()
        val top = parts[1].toDouble()
        val width = parts[2].toDouble()
        val height = parts[3].toDouble()
        val density = context.resources.displayMetrics.density
        val location = IntArray(2)
        runOnMainSync { TestBrowserActivity.activeWebView?.getLocationOnScreen(location) }
        val x = (location[0] + (left + width / 2) * density).toInt()
        val y = (location[1] + (top + height / 2) * density).toInt()
        device.click(x, y)
    }

    /** Hide the IME so it cannot cover web elements being tapped. */
    private fun hideIme() {
        runOnMainSync {
            val webView = TestBrowserActivity.activeWebView
            if (webView != null) {
                val imm = context.getSystemService(android.view.inputmethod.InputMethodManager::class.java)
                imm.hideSoftInputFromWindow(webView.windowToken, 0)
            }
        }
        Thread.sleep(300L)
    }

    /** Wait for a UI object and return it (no find-then-click race). */
    private fun waitForObject(selector: BySelector, timeoutMillis: Long, what: String): UiObject2 {
        val obj = device.wait(Until.findObject(selector), timeoutMillis)
        if (obj == null) {
            dumpHierarchy("missing-$what")
            throw AssertionError("timed out waiting for UI object: $what")
        }
        return obj
    }

    private fun dumpHierarchy(name: String) {
        runCatching {
            val path = "/sdcard/windows.xml"
            shell("uiautomator dump $path")
            val xml = shell("cat $path")
            println("HIERARCHY[$name] (${xml.length} chars):")
            println(xml.take(4000))
        }.onFailure { println("HIERARCHY[$name] dump failed: ${it.message}") }
    }

    private fun waitForTextStr(value: String, timeoutMillis: Long) {
        composeRule.waitUntil(timeoutMillis) {
            composeRule.onAllNodesWithText(value, substring = true)
                .fetchSemanticsNodes().isNotEmpty()
        }
    }

    private fun bringBrowserToFront(url: String) {
        context.startActivity(
            Intent(context, TestBrowserActivity::class.java)
                .putExtra(TestBrowserActivity.EXTRA_URL, url)
                .addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_REORDER_TO_FRONT,
                )
        )
    }

    /** The auth activity's Compose root, re-walked fresh from its title. */
    private fun authRoot(titleText: String): UiObject2? {
        val title = device.findObject(By.textContains(titleText)) ?: return null
        var node = title
        while (node.parent != null &&
            node.className != "androidx.compose.ui.platform.ComposeView"
        ) {
            node = node.parent
        }
        return node
    }

    /**
     * Tap the real clickable Unlock button once the layout is stable.
     * Retries only when a tap had no effect at all; never retries after an
     * error text appears. Every attempt is logged under the "AutofillE2E"
     * tag so CI logcat shows how many runs needed a retry.
     *
     * The tap goes through the node's accessibility ACTION_CLICK
     * (UiObject2.click), never raw coordinate injection (UiDevice.click):
     * AutofillAuthActivity sets FLAG_SECURE, and injected input events are
     * dropped on secure windows while accessibility actions are delivered.
     * CI evidence 2026-12-23 (controlled, same window, same run): on the
     * FLAG_SECURE auth activity, field.click() (a11y) opened the IME and
     * accepted key input while every device.click(x, y) was a silent
     * no-op (6 attempts over two runs); raw clicks still work on the
     * non-secure TestBrowserActivity, and a11y clicks work on the
     * FLAG_SECURE SaveConfirmActivity. A real user's finger is not
     * affected by FLAG_SECURE; only injected input is.
     */
    /**
     * 13b diagnostics run 3 / proposed #109 fix shape: wait until the real
     * clickable Unlock button is ENABLED (clear time limit), tap it ONCE,
     * then wait for a definite result — unlocked (auth title gone) or an
     * error text. No retries, no fixed sleeps as the solution. On failure,
     * capture screen, hierarchy and button state.
     */
    private fun tapUnlockOnceWhenEnabled(titleText: String) {
        val unlockText = text(R.string.unlock)
        val errorText = text(R.string.unlock_failed)
        val button = waitForEnabledUnlock(titleText, unlockText, 20_000)
            ?: throw AssertionError(
                "Unlock button never became enabled within 20s — " +
                    "the password entry did not reach the app state",
            )
        diagCapture("before-tap", button)
        Log.i("AutofillE2E", "tapping enabled Unlock once: ${button.visibleBounds}")
        button.click()
        diagCapture("after-tap", button)
        val waitStart = System.currentTimeMillis()
        val deadline = waitStart + 60_000
        while (System.currentTimeMillis() < deadline) {
            if (device.findObject(By.textContains(titleText)) == null) {
                Log.i(
                    "AutofillE2E",
                    "unlocked: auth closed after ${System.currentTimeMillis() - waitStart}ms",
                )
                return
            }
            if (device.findObject(By.text(errorText)) != null) {
                Log.i("AutofillE2E", "error text shown after ${System.currentTimeMillis() - waitStart}ms")
                diagCapture("error-shown", button)
                throw AssertionError("unlock failed with error text")
            }
            Thread.sleep(300L)
        }
        diagCapture("no-result", button)
        throw AssertionError("no definite result within 60s of the single tap")
    }

    /** Poll the window-scoped password field until its text length matches. */
    private fun waitForFieldLength(titleText: String, expected: Int, timeoutMillis: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMillis
        while (System.currentTimeMillis() < deadline) {
            val field = authRoot(titleText)?.findObject(By.clazz("android.widget.EditText"))
            val len = runCatching { field?.text?.length ?: -1 }.getOrDefault(-1)
            if (len == expected) return true
            Thread.sleep(300L)
        }
        return false
    }

    /** Fresh lookup of the clickable AND enabled Unlock button, stable bounds. */
    private fun waitForEnabledUnlock(
        titleText: String,
        unlockText: String,
        timeoutMillis: Long,
    ): UiObject2? {
        val deadline = System.currentTimeMillis() + timeoutMillis
        var lastBounds: android.graphics.Rect? = null
        while (System.currentTimeMillis() < deadline) {
            val label = authRoot(titleText)?.findObject(By.text(unlockText))
            var node: UiObject2? = label
            while (node != null && !node.isClickable) node = node.parent
            if (node != null && node.isClickable && node.isEnabled) {
                val bounds = node.visibleBounds
                if (bounds == lastBounds) return node
                lastBounds = bounds
            }
            Thread.sleep(400L)
        }
        return null
    }

    /**
     * Wait until the IME window is truly gone from the screen.
     * mInputShown flips to false as soon as the hide STARTS; on a loaded
     * emulator the hide animation can stay on screen for seconds and
     * swallow taps meant for the button underneath (CI evidence
     * 2026-12-23: every click landed on the sliding-out IME window —
     * FrameTracker logged IME_INSETS_ANIMATION timeouts right after each
     * click). So poll the window list until the InputMethod window reports
     * no surface and off-screen.
     */
    private fun waitForImeHidden(timeoutMillis: Long) {
        val deadline = System.currentTimeMillis() + timeoutMillis
        while (System.currentTimeMillis() < deadline) {
            if (imeWindowGone()) return
            Thread.sleep(300L)
        }
        Log.i("AutofillE2E", "IME window still on screen after ${timeoutMillis}ms; continuing")
    }

    /** True when dumpsys shows no visible InputMethod window surface. */
    private fun imeWindowGone(): Boolean {
        val windows = shell("dumpsys window windows")
        val start = windows.indexOf("u0 InputMethod}:")
        if (start < 0) return true // no IME window at all
        val end = windows.indexOf("Window #", start + 1)
        val block = windows.substring(start, if (end < 0) windows.length else end)
        return block.contains("mDrawState=NO_SURFACE") && block.contains("isOnScreen=false")
    }

    /**
     * 13b diagnostics (diag branch only): capture the screen, the UI
     * hierarchy and the button/IME state at a moment around an Unlock tap.
     * Files land in /sdcard/diag and are pulled by the CI workflow. Note:
     * the auth window sets FLAG_SECURE, so its screencap is black by
     * design — the hierarchy XML and the logged state carry the evidence.
     */
    private fun diagCapture(tag: String, button: UiObject2?) {
        runCatching { shell("mkdir -p /sdcard/diag") }
        runCatching { shell("screencap -p /sdcard/diag/$tag.png") }
        runCatching { shell("uiautomator dump /sdcard/diag/$tag.xml") }
        val imeShown = runCatching {
            shell("dumpsys input_method").contains("mInputShown=true")
        }.getOrDefault(false)
        val buttonState = runCatching {
            "bounds=${button?.visibleBounds} enabled=${button?.isEnabled} " +
                "clickable=${button?.isClickable}"
        }.getOrDefault("button=<stale or null>")
        Log.i(
            "DiagTap",
            "$tag uptime=${android.os.SystemClock.uptimeMillis()} $buttonState " +
                "imeShown=$imeShown imeWindowGone=${imeWindowGone()}",
        )
    }

    /** Fresh lookup of the clickable Unlock button with stable bounds. */
    private fun waitForStableClickableUnlock(
        titleText: String,
        unlockText: String,
        timeoutMillis: Long,
    ): UiObject2? {
        val deadline = System.currentTimeMillis() + timeoutMillis
        var lastBounds: android.graphics.Rect? = null
        while (System.currentTimeMillis() < deadline) {
            val label = authRoot(titleText)?.findObject(By.text(unlockText))
            var node: UiObject2? = label
            while (node != null && !node.isClickable) node = node.parent
            if (node != null && node.isClickable) {
                val bounds = node.visibleBounds
                if (bounds == lastBounds) return node
                lastBounds = bounds
            }
            Thread.sleep(400L)
        }
        return null
    }

    @Test
    fun autofillFillSaveAndAuthEndToEnd() {
        // ── Phase 0: service wiring ──
        val pm = context.packageManager
        val services = pm.queryIntentServices(
            Intent("android.service.autofill.AutofillService"),
            PackageManager.MATCH_ALL,
        )
        val ours = services.firstOrNull {
            it.serviceInfo.packageName == context.packageName &&
                it.serviceInfo.name.contains("StudgeAutofillService")
        }
        assertNotNull("autofill service must be resolvable", ours)
        assertEquals(
            "android.permission.BIND_AUTOFILL_SERVICE",
            ours!!.serviceInfo.permission,
        )

        // ── Phase 1: test server + enable the service ──
        val server = TestHttpServer()
        server.start()
        try {
            val pageUrl = "http://127.0.0.1:${server.port}/login"
            shell(
                "settings put secure autofill_service " +
                    "com.studge.pass/com.studge.pass.autofill.StudgeAutofillService"
            )
            assertTrue(
                "secure setting must point at our service",
                shell("settings get secure autofill_service")
                    .contains("StudgeAutofillService")
            )

            // ── Phase 2: onboarding + add a login for the test origin ──
            val onboardingShown = runCatching {
                composeRule.onNodeWithText(text(R.string.onboarding_title)).assertExists()
            }.isSuccess
            if (onboardingShown) {
                composeRule.onNodeWithText(text(R.string.master_password))
                    .performTextInput(testPassword())
                composeRule.onNodeWithText(text(R.string.confirm_password))
                    .performTextInput(testPassword())
                composeRule.onNodeWithText(text(R.string.create_vault)).performClick()
                waitForTextStr(text(R.string.secret_key_title), 120_000)
                composeRule.onNodeWithText(text(R.string.secret_key_confirmed)).performClick()
                composeRule.onNodeWithText(text(R.string.finish_onboarding)).performClick()
                waitForTextStr(text(R.string.vault_empty_title), 60_000)
            } else {
                waitForTextStr(text(R.string.unlock_title), 30_000)
                composeRule.onNodeWithText(text(R.string.master_password))
                    .performTextInput(testPassword())
                composeRule.onNodeWithText(text(R.string.unlock)).performClick()
                waitForTextStr(text(R.string.nav_vault), 120_000)
            }

            // Fresh item for this origin (exact-host matching ignores the
            // port, so the stored URL is the bare origin).
            composeRule.onNodeWithTag("fab_add").performClick()
            waitForTextStr(text(R.string.editor_add_title), 30_000)
            composeRule.onNodeWithTag("field_title").performScrollTo()
                .performTextInput("Example")
            composeRule.onNodeWithTag("field_username").performScrollTo()
                .performTextInput("user@example.com")
            composeRule.onNodeWithTag("field_password").performScrollTo()
                .performTextInput(testPassword())
            composeRule.onNodeWithTag("field_url").performScrollTo()
                .performTextInput("http://127.0.0.1/")
            composeRule.onNodeWithTag("editor_save").performScrollTo().performClick()
            waitForTextStr("Example", 30_000)

            // ── Phase 3: fill the web form ──
            bringBrowserToFront(pageUrl)
            waitForJs(
                "document.readyState === 'complete' && !!document.getElementById('username')",
                90_000, "login page load",
            )
            tapWebElement("username")
            waitForObject(By.textStartsWith(datasetLabel()), 40_000, "fill dataset").click()
            waitForJs(
                "document.getElementById('username').value === 'user@example.com'",
                15_000, "username filled",
            )
            assertEquals("\"${testPassword()}\"", evalJs("document.getElementById('password').value"))

            // ── Phase 4: save a new credential pair (web form) ──
            // AOSP verbose logs showed showSaveLocked refusing with
            // "atLeastOneChanged=false": the framework only registers REAL
            // key events as changes (JS-dispatched input events do not
            // count), so the new values are typed with `input text` after
            // selecting the existing text.
            val itemsBefore = SharedVaultSession.current()?.status()?.itemCount?.toInt() ?: -1
            tapWebElement("username")
            evalJs("document.getElementById('username').select(); 'sel'")
            shell("input text 'newuser@example.com'")
            tapWebElement("password")
            evalJs("document.getElementById('password').select(); 'sel'")
            shell("input text '${testPassword2()}'")
            hideIme()
            // The save session ends when the activity finishes; with
            // SaveInfo on the fill response the framework treats the form
            // as saveable and issues onSaveRequest.
            runOnMainSync {
                TestBrowserActivity.activeWebView?.let { wv ->
                    (wv.context as? android.app.Activity)?.finish()
                }
            }
            // The system save dialog title is "<Action> password in <label>?"
            // (AOSP SaveUi log: "Update password in Studge Pass autofill?").
            // Tapping its Save button makes the system call onSaveRequest,
            // and the service's IntentSender launches SaveConfirmActivity.
            waitForObject(By.textContains("Studge Pass autofill"), 60_000, "system save dialog")
            // AOSP SaveUi's positive button id is android:id/autofill_save_yes;
            // its text is dynamic and rendered all-caps, so match by resource id.
            val sysSave = device.wait(Until.findObject(By.res("android:id/autofill_save_yes")), 10_000)
                ?: waitForObject(
                By.text(Pattern.compile("save|update", Pattern.CASE_INSENSITIVE)),
                3_000, "system dialog save button",
            )
            sysSave.click()
            waitForObject(By.textContains("Save this login"), 15_000, "save confirmation")
            waitForObject(By.text("Save"), 10_000, "save button").click()
            // The save lands in the shared session; poll the item count.
            val deadline = System.currentTimeMillis() + 15_000
            var itemsAfter = itemsBefore
            while (System.currentTimeMillis() < deadline) {
                itemsAfter = SharedVaultSession.current()?.status()?.itemCount?.toInt() ?: -1
                if (itemsAfter == itemsBefore + 1) break
                Thread.sleep(300L)
            }
            assertEquals("save must add exactly one item", itemsBefore + 1, itemsAfter)

            // ── Phase 5: locked vault → auth dataset → unlock → fill ──
            SharedVaultSession.drop()
            bringBrowserToFront(pageUrl)
            waitForJs("document.readyState === 'complete'", 90_000, "page reload")
            tapWebElement("username")
            // The web-field tap reopens the IME; a leftover IME makes the
            // a11y bounds lag the real layout, so button clicks in the auth
            // activity land on the IME window instead. Close it first.
            hideIme()
            Thread.sleep(800L)
            waitForObject(
                By.textContains(context.getString(R.string.autofill_unlock_action)),
                20_000, "auth dataset",
            ).click()
            Thread.sleep(800L) // let the auth activity settle before input
            // AutofillAuthActivity (not exported) launches via the service's
            // PendingIntent. Anchor on its title first, then search for the
            // password field INSIDE that window's subtree: a bare
            // By.clazz(EditText) search can match the background
            // MainActivity window (same app/task) whose setText action is
            // silently rejected. Nodes go stale when the IME resizes the
            // window, so every lookup re-walks from the title.
            val titleText = context.getString(R.string.unlock_to_fill_title)

            waitForObject(By.textContains(titleText), 25_000, "auth activity title")
            // 13b diagnostics run 3, experiment A: enter the password the
            // way a real user does. Focus the field, dismiss the IME with
            // the real-user BACK gesture (first BACK hides the IME, it does
            // not leave the activity), then inject the text through the
            // input system as a hardware keyboard would. Receipt is verified
            // by length only — the content is never logged.
            val field = authRoot(titleText)?.findObject(By.clazz("android.widget.EditText"))
            assertNotNull("password field inside the auth window", field)
            field!!.click()
            shell("input keyevent 4")
            waitForImeHidden(10_000)
            shell("input text '${testPassword()}'")
            val received = waitForFieldLength(titleText, testPassword().length, 10_000)
            assertTrue("password field did not receive the full input", received)
            tapUnlockOnceWhenEnabled(titleText)
            // The auth activity returns the real FillResponse in
            // EXTRA_AUTHENTICATION_RESULT; the framework replaces the
            // response and re-shows the picker (AOSP never re-issues
            // onFillRequest after an auth activity).
            waitForObject(By.textStartsWith(datasetLabel()), 25_000, "post-auth fill dataset").click()
            waitForJs(
                "document.getElementById('username').value === 'user@example.com'",
                15_000, "username filled after auth",
            )
        } finally {
            server.stop()
            runCatching {
                shell("settings put secure autofill_service ''")
            }
        }
    }
}
