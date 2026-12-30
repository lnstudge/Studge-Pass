package com.studge.pass

import android.content.Intent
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
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.studge.pass.vault.SharedVaultSession
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * R-1301 regression tests (work-order step A1): a hostile app must be offered
 * NOTHING — neither a fill dataset nor the unlock-to-fill row — while the
 * debug test browser MUST still be offered its dataset (positive control).
 *
 * Why a positive control: a "nothing was offered" result is only meaningful
 * if the pipeline (service enabled, session start on field focus, origin
 * matching, picker detection) provably works in the same run. The control
 * drives the debug [TestBrowserActivity] WebView exactly like the 13b e2e
 * test's fill phase and asserts the dataset IS offered. If the control
 * fails, the hostile-case result is invalid and the test says so loudly
 * instead of passing vacuously.
 *
 * [HostileFormActivity] (debug source set only) is an ordinary app — no
 * WebView, no browser — with username/password hints, explicit
 * IMPORTANT_FOR_AUTOFILL_YES and a real layout, calling
 * `ViewStructure.setWebDomain()` on its own views to claim the web origin of
 * a login saved in the vault. AOSP parses the scheme out of that text
 * (`AssistStructure.ViewNode.setWebDomain`), so the service receives a fully
 * app-controlled "origin".
 *
 * History (2026-12-30): the first version of this test passed pre-fix
 * without a control, which could not distinguish "attack blocked" from
 * "harness flaw". This version adds the control, tap-focus verification,
 * IME-open observation (mirroring the e2e fill phase), and a diagnostics
 * file (/sdcard/hostile-diagnostics.txt, printed by an always-run CI step)
 * holding the observations, focus state, a dumpsys autofill summary and the
 * service's DEBUG-only boolean diagnostic lines — no origins, no ids, no
 * secrets.
 *
 * All data is throwaway: a patterned test password, a loopback origin, a
 * fresh emulator account.
 */
@RunWith(AndroidJUnit4::class)
class AutofillHostileAppTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val device = UiDevice.getInstance(instrumentation)

    private companion object {
        const val ITEM_TITLE = "Bank Login"
        const val ITEM_USERNAME = "bank.user@example.com"
        const val ITEM_URL = "http://127.0.0.1/"
        const val LOG_TAG = "AutofillHostile"
        const val SERVICE_LOG_TAG = "StudgeAutofillService"
        const val DIAG_FILE = "hostile-diagnostics.txt"
        const val OFFER_WINDOW_MS = 15_000L
    }

    /** What the framework offered while watching. */
    private enum class Offer { NONE, FILL_DATASET, AUTH_ROW }

    private val diag = StringBuilder()

    private fun diag(line: String) {
        diag.append(line).append('\n')
        Log.i(LOG_TAG, line)
    }

    /** Patterned, low-entropy test password — never a real credential. */
    private fun testPassword(): String = List(3) { "pw" }.joinToString("-") + "-demo"

    private fun text(id: Int): String = context.getString(id)

    private fun datasetLabel(): String =
        context.getString(R.string.autofill_dataset_label, ITEM_TITLE, ITEM_USERNAME)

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

    private fun waitForTextStr(value: String, timeoutMillis: Long) {
        composeRule.waitUntil(timeoutMillis) {
            composeRule.onAllNodesWithText(value, substring = true)
                .fetchSemanticsNodes().isNotEmpty()
        }
    }

    // ── WebView helpers (mirroring the 13b e2e fill phase) ──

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

    private fun waitForJs(expression: String, timeoutMillis: Long, what: String) {
        val deadline = System.currentTimeMillis() + timeoutMillis
        while (System.currentTimeMillis() < deadline) {
            val value = evalJs(expression)
            if (value != null && value != "null" && value != "false" && value != "\"\"") {
                return
            }
            Thread.sleep(300L)
        }
        throw AssertionError("timed out waiting for JS: $what (last=${evalJs(expression)})")
    }

    /** Real input-pipeline tap at a web element's on-screen centre. */
    private fun tapWebElement(elementId: String) {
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

    // ── Observation and diagnostics ──

    /**
     * Watch for [windowMs] and record what the framework offered. Detects the
     * fill dataset row and the unlock-to-fill row by their label text (the
     * same detection the 13b e2e test uses). Returns as soon as a row is
     * seen; otherwise polls the whole window.
     */
    private fun observeOffer(windowMs: Long, what: String): Offer {
        val dataset = datasetLabel()
        val unlockLabel = text(R.string.autofill_unlock_action)
        val deadline = System.currentTimeMillis() + windowMs
        while (System.currentTimeMillis() < deadline) {
            composeRule.waitForIdle()
            if (device.findObject(By.textStartsWith(dataset)) != null) {
                diag("observe[$what]: FILL_DATASET seen")
                return Offer.FILL_DATASET
            }
            if (device.findObject(By.textContains(unlockLabel)) != null) {
                diag("observe[$what]: AUTH_ROW seen")
                return Offer.AUTH_ROW
            }
            Thread.sleep(300L)
        }
        diag("observe[$what]: NONE after ${windowMs}ms")
        return Offer.NONE
    }

    /** Compact dumpsys autofill summary for diagnostics (filtered lines only). */
    private fun autofillSummary(): String {
        val out = shell("dumpsys autofill")
        val lines = out.lineSequence()
            .filter { it.contains("Session") || it.contains("Studge") || it.contains("mCurrentFocus") }
            .take(12)
            .toList()
        return lines.joinToString(" | ").ifEmpty { "(no matching dumpsys lines)" }
    }

    /** Write the diagnostics file to /sdcard (plain-argv copy, like the e2e
     *  evidence helper) so the always-run CI step can print it on green runs. */
    private fun flushDiagnostics() {
        runCatching {
            diag("--- service diagnostic log (DEBUG-only booleans) ---")
            diag(shell("logcat -d -s $SERVICE_LOG_TAG").takeLast(2000))
            diag("--- dumpsys autofill summary ---")
            diag(autofillSummary())
            val dir = context.getExternalFilesDir(null)
            if (dir != null) {
                val local = java.io.File(dir, DIAG_FILE)
                local.writeText(diag.toString())
                shell("rm -f /sdcard/$DIAG_FILE")
                shell("cp ${local.absolutePath} /sdcard/$DIAG_FILE")
                Log.i(LOG_TAG, "diagnostics written to /sdcard/$DIAG_FILE (${diag.length} chars)")
            }
        }.onFailure {
            Log.i(LOG_TAG, "flushDiagnostics failed: ${it.message}")
        }
    }

    // ── Shared setup ──

    private fun enableService() {
        shell(
            "settings put secure autofill_service " +
                "com.studge.pass/com.studge.pass.autofill.StudgeAutofillService"
        )
        assertTrue(
            "secure setting must point at our service",
            shell("settings get secure autofill_service").contains("StudgeAutofillService")
        )
    }

    private fun bringMainToFront() {
        context.startActivity(
            Intent(context, MainActivity::class.java)
                .addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_REORDER_TO_FRONT
                )
        )
        composeRule.waitForIdle()
    }

    /** Onboard on a fresh install, unlock when locked, no-op when already
     *  unlocked; leaves MainActivity in front on the vault screen. */
    private fun ensureVaultReady() {
        bringMainToFront()
        if (SharedVaultSession.isUnlocked()) {
            waitForTextStr(text(R.string.nav_vault), 60_000)
            return
        }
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
    }

    /** Add the throwaway login for the claimed origin unless it exists. */
    private fun ensureBankLoginItem() {
        bringMainToFront()
        val exists = composeRule.onAllNodesWithText(ITEM_TITLE)
            .fetchSemanticsNodes().isNotEmpty()
        if (exists) return
        composeRule.onNodeWithTag("fab_add").performClick()
        waitForTextStr(text(R.string.editor_add_title), 30_000)
        composeRule.onNodeWithTag("field_title").performScrollTo()
            .performTextInput(ITEM_TITLE)
        composeRule.onNodeWithTag("field_username").performScrollTo()
            .performTextInput(ITEM_USERNAME)
        composeRule.onNodeWithTag("field_password").performScrollTo()
            .performTextInput(testPassword())
        composeRule.onNodeWithTag("field_url").performScrollTo()
            .performTextInput(ITEM_URL)
        composeRule.onNodeWithTag("editor_save").performScrollTo().performClick()
        waitForTextStr(ITEM_TITLE, 30_000)
    }

    private fun launchHostileForm() {
        context.startActivity(
            Intent(context, HostileFormActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        )
        val shown = device.wait(
            Until.hasObject(By.desc(HostileFormActivity.USERNAME_FIELD_DESC)), 10_000
        )
        assertTrue("hostile form must be shown", shown)
    }

    /**
     * Real input-pipeline tap at the hostile field's centre, then VERIFY the
     * field actually gained focus — without focus no session starts and a
     * "nothing offered" result would prove nothing.
     */
    private fun tapHostileUsernameField() {
        val field = device.wait(
            Until.findObject(By.desc(HostileFormActivity.USERNAME_FIELD_DESC)), 10_000
        ) ?: throw AssertionError("hostile username field not found")
        val bounds = field.visibleBounds
        diag("hostile tap at $bounds")
        device.click(bounds.centerX(), bounds.centerY())
        Thread.sleep(600L)
        val focused = device.findObject(By.focused(true))
        val focusedClass = focused?.className
        diag("after hostile tap: focused=$focusedClass")
        if (focusedClass != "android.widget.EditText") {
            throw AssertionError(
                "harness error: tap did not focus the hostile username field " +
                    "(focused=$focusedClass) — a nothing-offered result would be meaningless"
            )
        }
    }

    private fun hideIme() {
        runOnMainSync {
            val root = HostileFormActivity.activeRoot
            if (root != null) {
                val imm = context.getSystemService(
                    android.view.inputmethod.InputMethodManager::class.java
                )
                imm.hideSoftInputFromWindow(root.windowToken, 0)
            }
        }
        Thread.sleep(300L)
    }

    /** Close any open autofill UI, then leave the hostile activity. */
    private fun dismissAutofillUi() {
        val dataset = datasetLabel()
        val unlockLabel = text(R.string.autofill_unlock_action)
        var guard = 0
        while (guard < 4 && (
                device.findObject(By.textStartsWith(dataset)) != null ||
                    device.findObject(By.textContains(unlockLabel)) != null)
        ) {
            device.pressBack()
            Thread.sleep(400L)
            composeRule.waitForIdle()
            guard++
        }
        if (device.findObject(By.desc(HostileFormActivity.USERNAME_FIELD_DESC)) != null) {
            device.pressBack()
            Thread.sleep(500L)
            composeRule.waitForIdle()
        }
        // Also leave the browser activity if the control left it open.
        if (TestBrowserActivity.activeWebView != null) {
            device.pressBack()
            Thread.sleep(500L)
            composeRule.waitForIdle()
        }
    }

    // ── Tests ──

    /**
     * POSITIVE CONTROL: the debug test browser must be offered the dataset for
     * the saved login. Proves the service, session start, origin matching and
     * picker detection all work in this run — without it a nothing-offered
     * result in the hostile case is meaningless. Mirrors the 13b e2e fill
     * phase (IME stays open during observation).
     */
    @Test
    fun positiveControlTestBrowserIsOfferedDataset() {
        val server = TestHttpServer()
        server.start()
        try {
            enableService()
            ensureVaultReady()
            ensureBankLoginItem()
            assertTrue("vault must be unlocked for the control", SharedVaultSession.isUnlocked())
            diag("control: vault ready, item present")

            bringBrowserToFront("http://127.0.0.1:${server.port}/login")
            waitForJs(
                "document.readyState === 'complete' && !!document.getElementById('username')",
                90_000, "control page load",
            )
            tapWebElement("username")
            val offer = observeOffer(20_000, "control")
            diag("control offer: $offer")
            assertEquals(
                "POSITIVE CONTROL FAILED: the debug test browser was not offered the " +
                    "dataset — the pipeline (service/session/matching/detection) does not " +
                    "work in this run, so any nothing-offered result in the hostile case " +
                    "would be invalid. dumpsys: ${autofillSummary()}",
                Offer.FILL_DATASET,
                offer,
            )
        } finally {
            dismissAutofillUi()
            flushDiagnostics()
            server.stop()
        }
    }

    /**
     * The R-1301 attack test: the hostile app (ordinary views, no WebView,
     * claiming the saved login's origin via setWebDomain) must be offered
     * NOTHING — unlocked, and through unlock-to-fill when locked.
     *
     * Pre-fix this fails with the attack succeeding (a fill dataset when
     * unlocked, the unlock-to-fill row when locked) — that red run is the
     * test-first evidence. Post-fix both observations are NONE.
     */
    @Test
    fun hostileAppIsOfferedNothing() {
        try {
            enableService()
            ensureVaultReady()
            ensureBankLoginItem()

            // Case A: vault unlocked. IME stays open during the first
            // observation window (mirrors the e2e fill phase), then a second
            // window with the IME hidden covers inline-suggestion rendering.
            assertTrue("vault must be unlocked for case A", SharedVaultSession.isUnlocked())
            launchHostileForm()
            tapHostileUsernameField()
            val unlockedOfferImeOpen = observeOffer(OFFER_WINDOW_MS, "hostile-unlocked-ime-open")
            hideIme()
            val unlockedOfferImeHidden = observeOffer(8_000, "hostile-unlocked-ime-hidden")
            val unlockedOffer =
                if (unlockedOfferImeOpen != Offer.NONE) unlockedOfferImeOpen else unlockedOfferImeHidden
            diag("case A (unlocked) offer: $unlockedOffer")
            dismissAutofillUi()

            // Case B: vault locked — the unlock-to-fill path (mirrors the e2e
            // auth phase: hide the IME, then watch for the auth row).
            SharedVaultSession.drop()
            launchHostileForm()
            tapHostileUsernameField()
            hideIme()
            val lockedOffer = observeOffer(OFFER_WINDOW_MS, "hostile-locked")
            diag("case B (locked) offer: $lockedOffer")
            dismissAutofillUi()

            assertEquals(
                "R-1301: a hostile app must be offered nothing " +
                    "(unlocked case=$unlockedOffer, locked case=$lockedOffer). " +
                    "dumpsys: ${autofillSummary()}",
                Offer.NONE to Offer.NONE,
                unlockedOffer to lockedOffer,
            )
        } finally {
            flushDiagnostics()
        }
    }
}
