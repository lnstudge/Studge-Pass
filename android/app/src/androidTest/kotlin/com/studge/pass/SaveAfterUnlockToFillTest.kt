package com.studge.pass

import android.content.Intent
import android.os.ParcelFileDescriptor
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.BySelector
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.UiObject2
import androidx.test.uiautomator.Until
import com.studge.pass.ui.AutoLockConfig
import com.studge.pass.ui.AutoLockPrefs
import com.studge.pass.vault.SharedVaultSession
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * A4 (work order 2027-01-02): the path that was still untested — locked
 * vault, NEW website (no saved item), the user taps "Unlock Studge Pass to
 * fill" FIRST, then types a new login and submits. The login must be
 * offered (system save dialog) and saved exactly once.
 *
 * Flow under test:
 *  1. lock the session; open the browser on a fresh origin with no item;
 *  2. tap the username field -> the locked answer's auth dataset
 *     ("Unlock Studge Pass to fill") -> tap it;
 *  3. unlock in AutofillAuthActivity -> it returns the SaveInfo-only
 *     response (no match after unlock, D-0628), so nothing is filled;
 *  4. type a NEW login into the empty fields and end the session ->
 *     the system save dialog must appear (offered);
 *  5. Save -> the confirmation screen (vault now unlocked, no duplicate
 *     for this origin) -> Save -> exactly one item added.
 *
 * HARNESS NOTE (13b lesson, see AutofillFlowsSmokeTest): the Compose rule
 * replaces the recomposer with a virtual test clock that only advances
 * when the rule is called — every wait that targets OUR Compose UI pumps
 * the clock with composeRule.waitForIdle() inside the poll. System windows
 * (save dialog, autofill picker) poll fine without it.
 *
 * Run against a fresh app state:
 *   adb shell pm clear com.studge.pass
 *   .\\gradlew.bat connectedDebugAndroidTest \
 *     -Pandroid.testInstrumentationRunnerArguments.class=com.studge.pass.SaveAfterUnlockToFillTest
 */
@RunWith(AndroidJUnit4::class)
class SaveAfterUnlockToFillTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val device = UiDevice.getInstance(instrumentation)

    private fun testPassword(): String = List(3) { "pw" }.joinToString("-") + "-demo"
    private fun newPassword(): String = List(3) { "qw" }.joinToString("-") + "-demo"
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

    private fun evalJs(script: String): String? {
        val webView = TestBrowserActivity.activeWebView ?: return null
        val result = arrayOfNulls<String>(1)
        val latch = CountDownLatch(1)
        instrumentation.runOnMainSync {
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

    private fun tapWebElement(elementId: String) {
        val rectRaw = evalJs(
            "(r => [r.left, r.top, r.width, r.height].join(','))" +
                "(document.getElementById('$elementId').getBoundingClientRect())"
        ) ?: throw AssertionError("no WebView for tap on $elementId")
        val parts = rectRaw.trim('"').split(',')
        require(parts.size == 4) { "bad rect: $rectRaw" }
        val density = context.resources.displayMetrics.density
        val location = IntArray(2)
        instrumentation.runOnMainSync {
            TestBrowserActivity.activeWebView?.getLocationOnScreen(location)
        }
        val x = (location[0] + (parts[0].toDouble() + parts[2].toDouble() / 2) * density).toInt()
        val y = (location[1] + (parts[1].toDouble() + parts[3].toDouble() / 2) * density).toInt()
        device.click(x, y)
    }

    private fun hideIme() {
        instrumentation.runOnMainSync {
            val webView = TestBrowserActivity.activeWebView
            if (webView != null) {
                val imm = context.getSystemService(android.view.inputmethod.InputMethodManager::class.java)
                imm.hideSoftInputFromWindow(webView.windowToken, 0)
            }
        }
        Thread.sleep(300L)
    }

    /** System window wait (save dialog, autofill picker): plain poll. */
    private fun waitForSystemObject(selector: BySelector, timeoutMillis: Long, what: String): UiObject2 {
        val obj = device.wait(Until.findObject(selector), timeoutMillis)
            ?: throw AssertionError("timed out waiting for system UI object: $what")
        return obj
    }

    /** OUR Compose UI wait: pumps the virtual compose clock on every poll. */
    private fun waitForCompose(selector: BySelector, timeoutMillis: Long, what: String): UiObject2 {
        val deadline = System.currentTimeMillis() + timeoutMillis
        while (System.currentTimeMillis() < deadline) {
            composeRule.waitForIdle()
            val obj = device.findObject(selector)
            if (obj != null) return obj
            Thread.sleep(300L)
        }
        runCatching {
            val dir = context.getExternalFilesDir(null)
            val f = java.io.File(dir, "timeout-${what.replace(Regex("[^A-Za-z0-9._-]"), "-")}.xml")
            device.dumpWindowHierarchy(f)
            val texts = Regex("text=\"([^\"]{1,80})\"").findAll(f.readText())
                .map { it.groupValues[1] }.toList()
            android.util.Log.e("WaitFail", "TIMEOUT[$what] screen texts: $texts")
        }
        throw AssertionError("timed out waiting for compose UI: $what")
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

    /** Tap the real clickable Unlock button once, after it settles (13b pattern). */
    private fun tapUnlockWhenSettled(titleText: String) {
        val unlockText = text(R.string.unlock)
        val errorText = text(R.string.unlock_failed)
        val deadline = System.currentTimeMillis() + 20_000
        var lastBounds: android.graphics.Rect? = null
        var button: UiObject2? = null
        while (System.currentTimeMillis() < deadline) {
            composeRule.waitForIdle()
            val label = authRoot(titleText)?.findObject(By.text(unlockText))
            var node: UiObject2? = label
            while (node != null && !node.isClickable) node = node.parent
            if (node != null && node.isClickable && node.isEnabled) {
                val bounds = node.visibleBounds
                if (bounds == lastBounds) {
                    button = node
                    break
                }
                lastBounds = bounds
            }
            Thread.sleep(400L)
        }
        val target = button ?: throw AssertionError("no stable enabled Unlock button")
        target.click()
        val outcomeDeadline = System.currentTimeMillis() + 15_000
        while (System.currentTimeMillis() < outcomeDeadline) {
            composeRule.waitForIdle()
            if (device.findObject(By.textContains(titleText)) == null) {
                return
            }
            if (device.findObject(By.text(errorText)) != null) {
                throw AssertionError("unlock failed with error text")
            }
            Thread.sleep(300L)
        }
        throw AssertionError("unlock tap had no definite outcome within 15s")
    }

    @Test
    fun lockedVaultUnlockToFillFirstThenSaveNewLoginOnce() {
        // Test environment: generous auto-lock grace so this slow emulator
        // cannot lock the vault mid-flow (policy covered by its own tests).
        AutoLockPrefs.write(context, AutoLockConfig(idleTimeoutMinutes = 30, backgroundGraceSeconds = 300))
        shell(
            "settings put secure autofill_service " +
                "com.studge.pass/com.studge.pass.autofill.StudgeAutofillService"
        )
        val now = System.currentTimeMillis()
        val host = "127.${(now / 1000 % 150 + 40).toInt()}.${(now / 100 % 150 + 40).toInt()}.7"
        val server = TestHttpServer(host)
        server.start()
        try {
            // ── Onboard or unlock ──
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

            // ── Lock the vault, then open the browser on a NEW origin ──
            val before = itemCount()
            SharedVaultSession.drop()
            bringBrowserToFront("http://$host:${server.port}/login")
            waitForJs(
                "document.readyState === 'complete' && !!document.getElementById('username')",
                90_000, "login page load",
            )

            // ── Tap the field -> auth dataset -> tap "Unlock Studge Pass to fill" ──
            tapWebElement("username")
            hideIme()
            waitForSystemObject(
                By.textContains(text(R.string.autofill_unlock_action)),
                25_000, "auth dataset",
            ).click()

            // ── Unlock in the auth activity (Compose UI: pump the clock) ──
            val titleText = text(R.string.unlock_to_fill_title)
            waitForCompose(By.textContains(titleText), 25_000, "auth activity title")
            composeRule.waitForIdle()
            val field = authRoot(titleText)?.findObject(By.clazz("android.widget.EditText"))
            assertNotNull("password field inside the auth window", field)
            field!!.text = testPassword()
            composeRule.waitForIdle()
            tapUnlockWhenSettled(titleText)

            // ── After unlock: SaveInfo-only response; type a NEW login ──
            waitForJs(
                "document.readyState === 'complete' && !!document.getElementById('username')",
                30_000, "page still loaded after auth",
            )
            tapWebElement("username")
            shell("input text afterunlock@example.com")
            tapWebElement("password")
            shell("input text ${newPassword()}")
            hideIme()
            instrumentation.runOnMainSync {
                TestBrowserActivity.activeWebView?.let { wv ->
                    (wv.context as? android.app.Activity)?.finish()
                }
            }

            // ── The save must be OFFERED (system dialog) ──
            waitForSystemObject(By.textContains("Studge Pass autofill"), 60_000, "system save dialog")
            val sysSave = device.wait(Until.findObject(By.res("android:id/autofill_save_yes")), 10_000)
                ?: throw AssertionError("system dialog Save button not found")
            sysSave.click()

            // ── Confirmation (vault unlocked now, no duplicate) -> Save ──
            waitForCompose(By.textContains("Save this login"), 25_000, "save confirmation")
            waitForCompose(By.text("Save"), 10_000, "save button").click()
            val deadline = System.currentTimeMillis() + 15_000
            var after = before
            while (System.currentTimeMillis() < deadline) {
                composeRule.waitForIdle()
                after = itemCount()
                if (after == before + 1) break
                Thread.sleep(300L)
            }
            assertEquals("unlock-to-fill then save must add exactly one item", before + 1, after)
        } finally {
            server.stop()
            runCatching { shell("settings delete secure autofill_service") }
        }
    }
}
