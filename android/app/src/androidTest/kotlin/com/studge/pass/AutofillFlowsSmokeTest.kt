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
 * [TestBrowserActivity]) so the happy path runs with a genuine
 * browser-reported origin. Note (corrected 2026-12-30, R-1301):
 * setWebDomain can fake origin strings, which is why the service
 * verifies the caller (D-1318) rather than trusting structure strings. All secrets are built at
 * run time (testPassword()); the account is a throwaway emulator account.
 */
@RunWith(AndroidJUnit4::class)
class AutofillFlowsSmokeTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val device = UiDevice.getInstance(instrumentation)

    /** Patterned, low-entropy test passwords — never real credentials.
     *  Lengths deliberately differ from the 15-char "Master password"
     *  label so a label-node lookup cannot masquerade as the field. */
    private fun testPassword(): String = List(3) { "pw" }.joinToString("-") + "-demo"
    private fun testPassword2(): String = List(3) { "qw" }.joinToString("-") + "-demo"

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
        captureTimeoutEvidence("js-timeout-$what")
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
            captureTimeoutEvidence("missing-$what")
            dumpHierarchy("missing-$what")
            throw AssertionError("timed out waiting for UI object: $what")
        }
        return obj
    }

    /**
     * Wait for OUR Compose UI, pumping the virtual Compose clock on every
     * poll (the class note above: a bare poll reads a FROZEN accessibility
     * tree). Needed since the save confirmation shows a brief "Checking your
     * vault…" state first (A3 duplicate check, work order 2027-01-02): the
     * confirm form now appears through a recomposition, not the initial
     * composition, so only a pumped wait sees it. System windows (the save
     * dialog, the picker) keep using [waitForObject] — they are not Compose.
     */
    private fun waitForComposeObject(
        selector: BySelector,
        timeoutMillis: Long,
        what: String,
    ): UiObject2 {
        val deadline = System.currentTimeMillis() + timeoutMillis
        while (System.currentTimeMillis() < deadline) {
            composeRule.waitForIdle()
            val obj = device.findObject(selector)
            if (obj != null) return obj
            Thread.sleep(300L)
        }
        captureTimeoutEvidence("missing-$what")
        dumpHierarchy("missing-$what")
        throw AssertionError("timed out waiting for compose UI object: $what")
    }

    /**
     * Capture framework evidence at the moment of a timeout, before any
     * cleanup runs (D1): dumpsys autofill, input_method and window, the full
     * view hierarchy, a screenshot, the keyboard state and the focused field.
     *
     * UiAutomation.executeShellCommand does NOT run a shell — it splits the
     * command into words — so the old version's redirection, && and quotes
     * were passed as plain arguments and no file was ever written. The fix:
     * every dumpsys command runs plain and its output is read here; the
     * files are written from test code into the app's external files dir
     * (writable under API 34 scoped storage), then copied to
     * /sdcard/timeout-evidence-<tag> with plain-argv shell commands
     * (rm -rf / cp -r take plain arguments and work). /sdcard survives
     * Gradle removing the test app, and CI pulls that folder in its
     * collect-evidence step. The picture comes from
     * uiAutomation.takeScreenshot() and the view tree from
     * UiDevice.dumpWindowHierarchy(File) — not the shell tools.
     *
     * The state line records only the IME shown flag and the focused node's
     * class and text LENGTH: never content, origins or account ids. The
     * dumps and the hierarchy hold only this test's throwaway data
     * (patterned demo passwords, a loopback test page, a fresh emulator
     * account).
     */
    private fun captureTimeoutEvidence(tag: String) {
        runCatching {
            val safe = tag.replace(Regex("[^A-Za-z0-9._-]"), "-")
            val external = context.getExternalFilesDir(null)
                ?: error("no external files dir for evidence")
            val localDir = java.io.File(external, "timeout-evidence-$safe")
            check(localDir.mkdirs() || localDir.isDirectory) { "mkdir failed: $localDir" }

            // Plain commands only: output read here, files written here.
            java.io.File(localDir, "dumpsys-autofill.txt").writeText(shell("dumpsys autofill"))
            java.io.File(localDir, "dumpsys-input_method.txt").writeText(shell("dumpsys input_method"))
            java.io.File(localDir, "dumpsys-window.txt").writeText(shell("dumpsys window"))

            // View tree and picture through the framework APIs.
            device.dumpWindowHierarchy(java.io.File(localDir, "hierarchy.xml"))
            val bitmap = instrumentation.uiAutomation.takeScreenshot()
            java.io.FileOutputStream(java.io.File(localDir, "screenshot.png")).use { out ->
                check(bitmap.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, out)) {
                    "screenshot compress failed"
                }
            }

            val imeShown = shell("dumpsys input_method")
                .lineSequence()
                .firstOrNull { it.trim().startsWith("mInputShown") }
                ?.trim() ?: "mInputShown=unknown"
            val focused = runCatching { device.findObject(By.focused(true)) }.getOrNull()
            val focusedState = if (focused == null) {
                "focused=null"
            } else {
                "focused class=${focused.className} len=${focused.text?.length ?: -1}"
            }
            java.io.File(localDir, "state.txt").writeText("$imeShown\n$focusedState\n")

            // Plain-argv shell commands (no redirection, no &&): copy the
            // folder to /sdcard, which survives app removal and is pulled
            // by CI. rm -rf first so a re-run cannot nest folders.
            val sdDir = "/sdcard/timeout-evidence-$safe"
            shell("rm -rf $sdDir")
            shell("cp -r ${localDir.absolutePath} /sdcard/")
            val listing = shell("ls $sdDir")
            check(listing.isNotBlank()) { "copy to $sdDir produced no files" }
            Log.i("AutofillE2E", "TIMEOUT-EVIDENCE[$safe] saved to $sdDir: $imeShown; $focusedState; files: $listing")
        }.onFailure {
            Log.i("AutofillE2E", "TIMEOUT-EVIDENCE[$tag] capture failed: ${it.message}")
        }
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
     * Tap the real clickable Unlock button exactly once, after the button
     * has recomposed to enabled with stable bounds.
     *
     * Root cause of the earlier failures (CI evidence 2026-12-23/24): this
     * test class holds a Compose rule, which replaces the process
     * recomposer with a virtual test clock that only advances when the rule
     * is called. Waits that poll with Thread.sleep alone read a FROZEN
     * accessibility tree — the button kept its first (disabled) state and
     * setText read-backs stayed stale — so taps appeared to do nothing.
     * FLAG_SECURE was not the cause: injected taps reach this window (the
     * IME opened from one), and a real user's finger is never affected by
     * FLAG_SECURE. Every wait below therefore pumps the clock with
     * composeRule.waitForIdle() inside the bounded poll.
     *
     * One tap only: wait for a definite outcome (auth closed or error
     * text). No blind retries, no fixed sleeps as the solution. Every step
     * is logged under the "AutofillE2E" tag.
     */
    private fun tapUnlockWhenSettled(titleText: String) {
        val unlockText = text(R.string.unlock)
        val errorText = text(R.string.unlock_failed)
        // Wait until the button has recomposed to enabled+clickable with
        // stable bounds, pumping the virtual clock on every poll.
        val button = waitForStableClickableUnlock(titleText, unlockText, 20_000)
            ?: throw AssertionError("no stable enabled Unlock button (password input may not have landed)")
        val bounds = button.visibleBounds
        Log.i("AutofillE2E", "unlock: a11y-clicking $bounds once")
        button.click()
        // Wait for a definite outcome, pumping the clock so the outcome
        // recomposes into the accessibility tree.
        val deadline = System.currentTimeMillis() + 15_000
        while (System.currentTimeMillis() < deadline) {
            composeRule.waitForIdle()
            if (device.findObject(By.textContains(titleText)) == null) {
                Log.i("AutofillE2E", "unlock: success (auth closed)")
                return
            }
            if (device.findObject(By.text(errorText)) != null) {
                Log.i("AutofillE2E", "unlock: error text shown")
                throw AssertionError("unlock failed with error text")
            }
            Thread.sleep(300L)
        }
        dumpHierarchy("unlock-no-outcome")
        throw AssertionError("unlock tap had no definite outcome within 15s")
    }

    /** Fresh lookup of the clickable Unlock button with stable bounds.
     *  Pumps the virtual Compose clock on every poll so the button's
     *  enabled state recomposes into the accessibility tree. */
    private fun waitForStableClickableUnlock(
        titleText: String,
        unlockText: String,
        timeoutMillis: Long,
    ): UiObject2? {
        val deadline = System.currentTimeMillis() + timeoutMillis
        var lastBounds: android.graphics.Rect? = null
        while (System.currentTimeMillis() < deadline) {
            composeRule.waitForIdle()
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
            shell("input text newuser@example.com")
            tapWebElement("password")
            evalJs("document.getElementById('password').select(); 'sel'")
            shell("input text ${testPassword2()}")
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
            waitForComposeObject(By.textContains("Save this login"), 15_000, "save confirmation")
            waitForComposeObject(By.text("Save"), 10_000, "save button").click()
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
            // The web-field tap reopens the IME; hide it so it cannot cover
            // the dataset row or shrink the window while we click. (A11y
            // clicks are delivered to the node directly; the earlier theory
            // that a sliding-out IME "swallowed" button taps was wrong — the
            // real cause of the phase-5 failures was the frozen virtual
            // Compose clock, fixed by pumping it in every wait.)
            hideIme()
            waitForObject(
                By.textContains(context.getString(R.string.autofill_unlock_action)),
                20_000, "auth dataset",
            ).click()
            // Anchor on the auth activity title; waiting for it lets the
            // activity settle — no fixed sleeps.
            // AutofillAuthActivity (not exported) launches via the service's
            // PendingIntent. Anchor on its title first, then search for the
            // password field INSIDE that window's subtree: a bare
            // By.clazz(EditText) search can match the background
            // MainActivity window (same app/task) whose setText action is
            // silently rejected. Nodes go stale when the IME resizes the
            // window, so every lookup re-walks from the title.
            val titleText = context.getString(R.string.unlock_to_fill_title)

            waitForObject(By.textContains(titleText), 25_000, "auth activity title")
            val field = authRoot(titleText)?.findObject(By.clazz("android.widget.EditText"))
            assertNotNull("password field inside the auth window", field)
            // Accessibility setText on the window-scoped node lands in the
            // Compose state (verified via onValueChange); an unscoped search
            // can match the background MainActivity window instead, where
            // the action is silently rejected.
            field!!.text = testPassword()
            // Pump the virtual clock so the setText lands in Compose state
            // AND recomposes into the accessibility tree, then verify the
            // real field received the full input: length check on a fresh
            // window-scoped EditText lookup (never the label node, whose
            // text is the 15-char label "Master password").
            composeRule.waitForIdle()
            val receipt = authRoot(titleText)?.findObject(By.clazz("android.widget.EditText"))
            val receivedLen = receipt?.text?.length ?: -1
            Log.i(
                "AutofillE2E",
                "phase 5: real field length after setText = $receivedLen (expected ${testPassword().length})",
            )
            assertEquals("password field did not receive the full input", testPassword().length, receivedLen)
            tapUnlockWhenSettled(titleText)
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
                shell("settings delete secure autofill_service")
            }
        }
    }

    /**
     * D2 (2026-12-30): a real person can take 15-60 s to type a master
     * password. Open the unlock screen from the autofill suggestion, wait in
     * REAL wall-clock time, then unlock and fill; the correct value must
     * arrive in the real field. No fake clock: the wait is Thread.sleep on
     * the instrumentation thread.
     *
     * Nothing app-side may end the wait: AutofillAuthActivity has no timer
     * or request expiry, and auto-lock only acts while unlocked
     * (AutoLockPolicy.idleExpired/backgroundExpired return false when the
     * vault is locked, which is the state during this wait). If a case
     * fails, the cause is in the framework session or the flow — the
     * failure evidence (logcat, dumpsys, hierarchy, screenshot) is saved by
     * waitForObject/captureTimeoutEvidence and pulled by CI.
     *
     * The item uses a unique title/username so its dataset is
     * distinguishable from any other test's items for the same origin.
     */
    @Test
    fun autofillAuthSurvivesSlowUnlock() {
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

            // Vault ready: onboard on a fresh install, otherwise unlock.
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

            // This test's own item (unique title/username).
            val itemTitle = "Slow unlock check"
            val itemUsername = "slow@example.com"
            composeRule.onNodeWithTag("fab_add").performClick()
            waitForTextStr(text(R.string.editor_add_title), 30_000)
            composeRule.onNodeWithTag("field_title").performScrollTo()
                .performTextInput(itemTitle)
            composeRule.onNodeWithTag("field_username").performScrollTo()
                .performTextInput(itemUsername)
            composeRule.onNodeWithTag("field_password").performScrollTo()
                .performTextInput(testPassword())
            composeRule.onNodeWithTag("field_url").performScrollTo()
                .performTextInput("http://127.0.0.1/")
            composeRule.onNodeWithTag("editor_save").performScrollTo().performClick()
            waitForTextStr(itemTitle, 30_000)

            val label = context.getString(
                R.string.autofill_dataset_label, itemTitle, itemUsername
            )
            for (waitMillis in listOf(15_000L, 60_000L)) {
                slowUnlockCase(pageUrl, label, itemUsername, waitMillis)
            }
        } finally {
            server.stop()
            runCatching {
                shell("settings delete secure autofill_service")
            }
        }
    }

    /** One D2 case: lock, open the auth screen from the suggestion, wait
     *  [waitMillis] of real time, then unlock and fill. */
    private fun slowUnlockCase(
        pageUrl: String,
        label: String,
        itemUsername: String,
        waitMillis: Long,
    ) {
        SharedVaultSession.drop()
        bringBrowserToFront(pageUrl)
        // Force a real reload with an EMPTY field, so the fill below must
        // really happen (a stale value from a previous case cannot pass).
        evalJs("location.reload(); 'reloading'")
        waitForJs(
            "document.readyState === 'complete' && " +
                "document.getElementById('username').value === ''",
            90_000, "page reload with empty field",
        )
        tapWebElement("username")
        hideIme()
        waitForObject(
            By.textContains(context.getString(R.string.autofill_unlock_action)),
            20_000, "auth dataset",
        ).click()
        val titleText = context.getString(R.string.unlock_to_fill_title)
        waitForObject(By.textContains(titleText), 25_000, "auth activity title")

        // REAL time wait — wall clock, no fake clock, no clock pumping.
        val deadline = System.currentTimeMillis() + waitMillis
        while (System.currentTimeMillis() < deadline) {
            Thread.sleep(250L)
        }
        Log.i(
            "AutofillE2E",
            "slow-unlock case: waited ${waitMillis}ms of real time on the auth screen",
        )

        // The auth screen must still be there and usable after the wait.
        waitForObject(By.textContains(titleText), 25_000, "auth activity title after wait")
        val field = authRoot(titleText)?.findObject(By.clazz("android.widget.EditText"))
        assertNotNull("password field inside the auth window after wait", field)
        field!!.text = testPassword()
        composeRule.waitForIdle()
        val receipt = authRoot(titleText)?.findObject(By.clazz("android.widget.EditText"))
        val receivedLen = receipt?.text?.length ?: -1
        assertEquals(
            "password field did not receive the full input after wait",
            testPassword().length, receivedLen,
        )
        tapUnlockWhenSettled(titleText)
        waitForObject(By.textStartsWith(label), 25_000, "post-auth fill dataset").click()
        waitForJs(
            "document.getElementById('username').value === '$itemUsername'",
            15_000, "username filled after slow unlock",
        )
        assertEquals(
            "\"${testPassword()}\"",
            evalJs("document.getElementById('password').value"),
        )
    }

    /**
     * #156 (A1/A2/A4): saving a login on a website with NO saved item.
     * Before this fix the service answered null when nothing matched, so
     * the framework never armed a save session and onSaveRequest never
     * fired (issue #156, logcat "showSaveLocked: no saveInfo from
     * service"). Now the answer carries SaveInfo — alone when unlocked
     * (A1), on the locked auth response too (A2) — and the system save
     * dialog appears; nothing is saved without the confirmation UI.
     *
     * Three fresh loopback origins per run (time-derived 127.x hosts,
     * each a genuinely different web origin with no matching item):
     * - host A: unlocked new site -> type -> finish -> system dialog
     *   -> Save -> confirmation -> exactly one new item (A1).
     * - host B: new site, user says NO in the system dialog -> no item.
     * - host C: locked new site -> type -> finish -> system dialog ->
     *   Save -> "Unlock to save" -> unlock -> confirmation -> one new
     *   item (A2: the locked answer armed the save flow).
     *
     * Real key events only (`input text`): the framework registers real
     * key events as changes, JS-dispatched input events do not count
     * (found by the 13b e2e test).
     */
    @Test
    fun autofillSaveOnNewWebsiteEndToEnd() {
        // Fresh loopback hosts per run (127/8 is all loopback): the vault
        // persists between runs on a dev emulator, and a fixed host would
        // already hold an item from a previous run — the test needs origins
        // with NO matching item. Two octets from the clock make collisions
        // between runs very unlikely.
        val now = System.currentTimeMillis()
        val octetA = (now / 1000 % 180 + 30).toInt()
        val octetB = (now / 100 % 180 + 30).toInt()
        val hostA = "127.$octetA.$octetB.1"
        val hostB = "127.$octetA.$octetB.2"
        val hostC = "127.$octetA.$octetB.3"
        val serverA = TestHttpServer(hostA)
        val serverB = TestHttpServer(hostB)
        val serverC = TestHttpServer(hostC)
        serverA.start()
        serverB.start()
        serverC.start()
        try {
            shell(
                "settings put secure autofill_service " +
                    "com.studge.pass/com.studge.pass.autofill.StudgeAutofillService"
            )

            // ── Onboard or unlock (same pattern as the existing test) ──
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

            fun itemCount(): Int =
                SharedVaultSession.current()?.status()?.itemCount?.toInt() ?: -1

            /** Type a fresh credential pair into the empty form with real
             *  key events, then end the session by finishing the browser
             *  activity (the save trigger used by the 13b e2e test). */
            fun typeAndFinish(url: String, username: String, password: String) {
                bringBrowserToFront(url)
                waitForJs(
                    "document.readyState === 'complete' && !!document.getElementById('username')",
                    90_000, "login page load $url",
                )
                tapWebElement("username")
                shell("input text $username")
                tapWebElement("password")
                shell("input text $password")
                hideIme()
                runOnMainSync {
                    TestBrowserActivity.activeWebView?.let { wv ->
                        (wv.context as? android.app.Activity)?.finish()
                    }
                }
            }

            /** The system save dialog -> positive (Save) or negative
             *  (Don't save) button, matched by AOSP resource id. */
            fun systemSaveDialog(positive: Boolean) {
                waitForObject(By.textContains("Studge Pass autofill"), 60_000, "system save dialog")
                val resId = if (positive) "android:id/autofill_save_yes" else "android:id/autofill_save_no"
                val button = device.wait(Until.findObject(By.res(resId)), 10_000)
                    ?: throw AssertionError("system dialog button $resId not found")
                button.click()
            }

            // ── Phase A: unlocked, new site (host A) — A1 ──
            val beforeA = itemCount()
            typeAndFinish(
                "http://$hostA:${serverA.port}/login",
                "newuser@example.com",
                testPassword2(),
            )
            systemSaveDialog(positive = true)
            waitForComposeObject(By.textContains("Save this login"), 15_000, "save confirmation")
            waitForComposeObject(By.text("Save"), 10_000, "save button").click()
            val deadlineA = System.currentTimeMillis() + 15_000
            var afterA = beforeA
            while (System.currentTimeMillis() < deadlineA) {
                afterA = itemCount()
                if (afterA == beforeA + 1) break
                Thread.sleep(300L)
            }
            assertEquals("new-site save must add exactly one item", beforeA + 1, afterA)

            // ── Phase B: new site (host B), user says NO ──
            val beforeB = itemCount()
            typeAndFinish(
                "http://$hostB:${serverB.port}/login",
                "nouser@example.com",
                testPassword2(),
            )
            systemSaveDialog(positive = false)
            // Give any (incorrect) save a chance to land, then assert none did.
            Thread.sleep(3_000L)
            assertEquals("saying no must save nothing", beforeB, itemCount())

            // ── Phase C: locked, new site (host C) — A2 ──
            // Capture the count BEFORE locking: the session status is not
            // readable while locked.
            val beforeC = itemCount()
            SharedVaultSession.drop()
            typeAndFinish(
                "http://$hostC:${serverC.port}/login",
                "lockeduser@example.com",
                testPassword2(),
            )
            systemSaveDialog(positive = true)
            // The confirmation UI unlocks first when the vault is locked.
            val unlockTitle = context.getString(R.string.unlock_to_save_title)
            waitForComposeObject(By.textContains(unlockTitle), 25_000, "unlock-to-save screen")
            val field = authRoot(unlockTitle)?.findObject(By.clazz("android.widget.EditText"))
            assertNotNull("password field inside the unlock-to-save window", field)
            field!!.text = testPassword()
            composeRule.waitForIdle()
            tapUnlockWhenSettled(unlockTitle)
            waitForComposeObject(By.textContains("Save this login"), 25_000, "save confirmation after unlock")
            waitForComposeObject(By.text("Save"), 10_000, "save button").click()
            val deadlineC = System.currentTimeMillis() + 15_000
            var afterC = beforeC
            while (System.currentTimeMillis() < deadlineC) {
                afterC = itemCount()
                if (afterC == beforeC + 1) break
                Thread.sleep(300L)
            }
            assertEquals("locked new-site save must add exactly one item", beforeC + 1, afterC)
        } finally {
            serverA.stop()
            serverB.stop()
            serverC.stop()
            runCatching {
                shell("settings delete secure autofill_service")
            }
        }
    }
}
