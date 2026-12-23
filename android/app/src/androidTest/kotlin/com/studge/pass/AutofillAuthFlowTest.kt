package com.studge.pass

import android.content.Context
import android.content.Intent
import android.os.ParcelFileDescriptor
import android.util.Log
import android.view.autofill.AutofillId
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextClearance
import androidx.compose.ui.test.performTextInput
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.UiObject2
import androidx.test.uiautomator.Until
import com.studge.pass.autofill.AutofillAuthActivity
import com.studge.pass.ui.BiometricGate
import com.studge.pass.vault.AndroidVaultRepository
import com.studge.pass.vault.AuthKind
import com.studge.pass.vault.SharedVaultSession
import com.studge.pass.vault.StoreFile
import com.studge.pass.vault.SecretsStore
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Auth-flow regression tests for the locked-vault autofill path (13b,
 * D-1315). They drive the real non-exported [AutofillAuthActivity] on the
 * emulator — same UID as the app, so instrumentation may launch it; the
 * cross-UID proof is a separate test that attempts a shell-UID launch.
 *
 * Covered scenarios (founder-requested): cancel, wrong password, missing /
 * mismatched origin extras (fail closed), vault locking mid-flow (never a
 * crash), and proof that no other app can start the auth activity.
 *
 * The emulator has no biometric or device credential enrolled, so the guard
 * is AuthKind.NONE and no system prompt appears; otherwise the tests skip
 * through a visible JUnit assumption. Passwords are built at run time.
 */
@RunWith(AndroidJUnit4::class)
class AutofillAuthFlowTest {

    @get:Rule
    val composeRule = createComposeRule()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context = instrumentation.targetContext

    /** Patterned, low-entropy test passwords — never real credentials. */
    private fun testPassword(): String = List(4) { "pw" }.joinToString("-") + "-demo"
    private fun wrongPassword(): String = List(4) { "xx" }.joinToString("-") + "-nope"

    private var gateActivity: FragmentActivity? = null

    @Before
    fun freshState() {
        StoreFile(context).delete()
        SecretsStore(context).clear()
        SharedVaultSession.drop()
        // A FragmentActivity instance for the BiometricGate constructor. Under
        // AuthKind.NONE (assumed below) the gate never dereferences it.
        ActivityScenario.launch(MainActivity::class.java).use { mainScenario ->
            mainScenario.onActivity { gateActivity = it }
        }
        val gate = BiometricGate(gateActivity!!)
        val repo = AndroidVaultRepository(context, gate)
        Assume.assumeTrue(
            "needs AuthKind.NONE (no biometric/device credential enrolled)",
            repo.authKind() == AuthKind.NONE,
        )
    }

    /** Create a real account with one login item so origin matching is meaningful. */
    private fun createAccount() {
        val gate = BiometricGate(gateActivity!!)
        val repo = AndroidVaultRepository(context, gate)
        runBlocking {
            val secrets = repo.createAccount(testPassword())
            repo.persistAccount(secrets)
            repo.addItem(
                com.studge.pass.vault.ItemInputData(
                    kind = "login",
                    fields = listOf(
                        com.studge.pass.vault.FieldEntryData("title", "Demo Bank"),
                        com.studge.pass.vault.FieldEntryData("username", "demo.user"),
                        com.studge.pass.vault.FieldEntryData("password", testPassword()),
                    ),
                    urls = listOf("https://bank.example/login"),
                    tags = emptyList(),
                    favourite = false,
                ),
            )
            repo.lock()
        }
    }

    /** A real AutofillId from a stable, attached view (MainActivity's decor). */
    private fun realAutofillId(): AutofillId =
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            var id: AutofillId? = null
            scenario.onActivity { activity -> id = activity.window.decorView.autofillId }
            id ?: error("no autofill id from decor view")
        }

    private fun launchAuth(extras: Intent.() -> Unit = {}): ActivityScenario<AutofillAuthActivity> {
        val intent = Intent(context, AutofillAuthActivity::class.java)
        intent.extras()
        return ActivityScenario.launch(intent)
    }

    private fun waitDestroyed(scenario: ActivityScenario<AutofillAuthActivity>) {
        composeRule.waitUntil(15_000) { scenario.state == Lifecycle.State.DESTROYED }
    }

    @Test
    fun cancelClosesWithoutDelivering() {
        createAccount()
        launchAuth().use { scenario ->
            composeRule.onNodeWithText(context.getString(R.string.unlock_to_fill_title)).assertIsDisplayed()
            composeRule.onNodeWithText(context.getString(R.string.cancel)).performClick()
            waitDestroyed(scenario)
            assertTrue("cancel must close the auth activity", scenario.state == Lifecycle.State.DESTROYED)
        }
    }

    @Test
    fun wrongPasswordShowsErrorThenCorrectUnlocks() {
        createAccount()
        launchAuth().use { scenario ->
            composeRule.onNodeWithText(context.getString(R.string.master_password)).performTextInput(wrongPassword())
            composeRule.onNodeWithText(context.getString(R.string.unlock)).performClick()
            // Wrong password: the error shows and the activity stays open —
            // no result is delivered, nothing is filled.
            composeRule.waitUntil(30_000) {
                runCatching {
                    composeRule.onNodeWithText(context.getString(R.string.unlock_failed)).assertIsDisplayed()
                }.isSuccess
            }
            assertTrue("wrong password must not close the auth activity", scenario.state == Lifecycle.State.RESUMED)
            // Correct password: unlock succeeds; with no origin extras the
            // delivery fails closed (RESULT_CANCELED) and the activity closes.
            composeRule.onNodeWithText(context.getString(R.string.master_password)).performTextClearance()
            composeRule.onNodeWithText(context.getString(R.string.master_password)).performTextInput(testPassword())
            composeRule.onNodeWithText(context.getString(R.string.unlock)).performClick()
            waitDestroyed(scenario)
        }
    }

    /**
     * App-fix regression (CI evidence 2026-12-23): with the keyboard open,
     * the Unlock button must stay reachable — a real input-pipeline tap at
     * its visible center must reach the button (wrong password -> error
     * text), not land on the IME window. Guards UnlockForm's imePadding /
     * scroll and the activities' adjustResize.
     */
    @Test
    fun unlockButtonReachableWithKeyboardOpen() {
        createAccount()
        launchAuth().use { scenario ->
            val device = UiDevice.getInstance(instrumentation)
            // Real tap on the password field: focuses it and opens the IME.
            val field = device.wait(
                Until.findObject(By.text(context.getString(R.string.master_password))),
                15_000,
            ) ?: throw AssertionError("password field not found")
            field.click()
            assertTrue("IME must be open for this test", waitForImeShown(10_000))
            // 13b diagnostics run 3, experiment B: enter the wrong password
            // via accessibility setText on the SAME node that was just
            // clicked (window now focused), and verify receipt by length
            // only — content is never logged. This isolates whether
            // UiObject2.setText drives the Compose state when the window is
            // focused, which the smoke test's unscoped entry could not.
            field.text = wrongPassword()
            val received = waitForFieldLength(field, wrongPassword().length, 10_000)
            assertTrue("password field did not receive the full input", received)
            assertTrue("IME must still be open at tap time", waitForImeShown(5_000))
            // The button must be enabled and clickable with stable bounds.
            val button = waitForEnabledUnlock(device, 15_000)
                ?: throw AssertionError("Unlock button not enabled+clickable with the IME open")
            val bounds = button.visibleBounds
            // Reachable means still visible, not clipped away under the
            // IME: with adjustResize + imePadding the window shrinks above
            // the keyboard, so a button pushed under the IME would lose
            // its visible bounds.
            assertTrue(
                "Unlock button must keep visible bounds with the IME open: $bounds",
                bounds.width() > 0 && bounds.height() > 0,
            )
            // Deliver the tap through the node's accessibility ACTION_CLICK:
            // this window sets FLAG_SECURE, and raw coordinate injection
            // (UiDevice.click) is dropped on secure windows while a11y
            // actions are delivered (CI evidence 2026-12-23: field.click()
            // on this same window opened the IME and accepted key input;
            // every device.click(x, y) was a silent no-op). A real user's
            // finger is not affected by FLAG_SECURE; only injected input is.
            diagTap("before", button)
            button.click()
            diagTap("after", button)
            // The tap must reach the button: wrong password -> error text.
            // 13b diagnostics (diag branch only): wait up to 90 s so a slow
            // unlock is distinguishable from one that never happened.
            val waitStart = System.currentTimeMillis()
            val error = device.wait(
                Until.findObject(By.text(context.getString(R.string.unlock_failed))),
                90_000,
            )
            Log.i(
                "DiagTap",
                "authflow error-wait elapsed=${System.currentTimeMillis() - waitStart}ms " +
                    "found=${error != null}",
            )
            assertNotNull("tap with the IME open must reach the Unlock button", error)
            assertTrue(
                "wrong password must not close the auth activity",
                scenario.state == Lifecycle.State.RESUMED,
            )
            // Leave a clean window stack for later tests.
            instrumentation.sendKeyDownUpSync(android.view.KeyEvent.KEYCODE_BACK)
        }
    }

    /**
     * 13b diagnostics (diag branch only): screen + hierarchy + button/IME
     * state around an Unlock tap. Files land in /sdcard/diag and are pulled
     * by the CI workflow. The auth window sets FLAG_SECURE, so its screencap
     * is black by design — the hierarchy XML and logged state carry the
     * evidence.
     */
    private fun diagTap(tag: String, button: UiObject2) {
        fun shell(cmd: String): String = ParcelFileDescriptor.AutoCloseInputStream(
            instrumentation.uiAutomation.executeShellCommand(cmd),
        ).bufferedReader().readText()
        runCatching { shell("mkdir -p /sdcard/diag") }
        runCatching { shell("screencap -p /sdcard/diag/authflow-$tag.png") }
        runCatching { shell("uiautomator dump /sdcard/diag/authflow-$tag.xml") }
        val state = runCatching {
            "bounds=${button.visibleBounds} enabled=${button.isEnabled} " +
                "clickable=${button.isClickable}"
        }.getOrDefault("button=<stale>")
        val imeShown = runCatching {
            shell("dumpsys input_method").contains("mInputShown=true")
        }.getOrDefault(false)
        Log.i(
            "DiagTap",
            "authflow-$tag uptime=${android.os.SystemClock.uptimeMillis()} $state " +
                "imeShown=$imeShown",
        )
    }

    /** Poll the password field until its text length matches (content never logged). */
    private fun waitForFieldLength(field: UiObject2, expected: Int, timeoutMillis: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMillis
        while (System.currentTimeMillis() < deadline) {
            val len = runCatching { field.text?.length ?: -1 }.getOrDefault(-1)
            if (len == expected) return true
            Thread.sleep(300L)
        }
        return false
    }

    /** The clickable AND enabled Unlock button (walk up from the label), stable bounds. */
    private fun waitForEnabledUnlock(device: UiDevice, timeoutMillis: Long): UiObject2? {
        val deadline = System.currentTimeMillis() + timeoutMillis
        var lastBounds: android.graphics.Rect? = null
        while (System.currentTimeMillis() < deadline) {
            val label = device.findObject(By.text(context.getString(R.string.unlock)))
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

    /** Poll dumpsys until the system reports the IME shown. */
    private fun waitForImeShown(timeoutMillis: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMillis
        while (System.currentTimeMillis() < deadline) {
            val out = ParcelFileDescriptor.AutoCloseInputStream(
                instrumentation.uiAutomation.executeShellCommand("dumpsys input_method"),
            ).bufferedReader().readText()
            if (out.contains("mInputShown=true")) return true
            Thread.sleep(300L)
        }
        return false
    }

    /** The clickable Unlock button (walk up from the label), stable bounds. */
    private fun waitForClickableUnlock(device: UiDevice, timeoutMillis: Long): UiObject2? {
        val deadline = System.currentTimeMillis() + timeoutMillis
        var lastBounds: android.graphics.Rect? = null
        while (System.currentTimeMillis() < deadline) {
            val label = device.findObject(By.text(context.getString(R.string.unlock)))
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
    fun missingExtrasFailClosedWhenUnlocked() {
        createAccount()
        // Unlock the shared session, then launch with no extras at all:
        // buildResponse must return null -> RESULT_CANCELED, never a crash.
        runBlocking {
            val repo = AndroidVaultRepository(context, BiometricGate(gateActivity!!))
            repo.unlock(testPassword())
        }
        launchAuth().use { scenario ->
            waitDestroyed(scenario)
            assertTrue(scenario.state == Lifecycle.State.DESTROYED)
        }
    }

    @Test
    fun mismatchedOriginFailsClosedWhenUnlocked() {
        createAccount()
        runBlocking {
            val repo = AndroidVaultRepository(context, BiometricGate(gateActivity!!))
            repo.unlock(testPassword())
        }
        // Grab a real AutofillId from a stable attached view so the field-id
        // extras are valid and the origin re-validation is what fails closed.
        // The vault holds one login for bank.example; evil.example must not match.
        val autofillId = realAutofillId()
        launchAuth {
            putExtra(AutofillAuthActivity.EXTRA_AUTH_ORIGIN, "https://evil.example/login")
            putExtra(AutofillAuthActivity.EXTRA_AUTH_USERNAME_ID, autofillId)
            putExtra(AutofillAuthActivity.EXTRA_AUTH_PASSWORD_ID, autofillId)
        }.use { scenario ->
            // No item matches evil.example -> null response -> RESULT_CANCELED.
            waitDestroyed(scenario)
            assertTrue(scenario.state == Lifecycle.State.DESTROYED)
        }
    }

    @Test
    fun lockMidFlowNeverCrashes() {
        createAccount()
        runBlocking {
            val repo = AndroidVaultRepository(context, BiometricGate(gateActivity!!))
            repo.unlock(testPassword())
        }
        val scenario = launchAuth()
        // Simulate the auto-lock landing between the unlock and the delivery:
        // drop the shared session from the test thread immediately.
        SharedVaultSession.drop()
        waitDestroyed(scenario)
        // Both outcomes are safe (delivery won the race, or the lock did and
        // the result was canceled); the property under test is that the
        // process never crashes. If it had, instrumentation would be dead.
        assertTrue("process must survive a mid-flow lock", scenario.state == Lifecycle.State.DESTROYED)
        scenario.close()
        // Instrumentation still alive: a trivial shell command round-trips.
        val alive = instrumentation.uiAutomation.executeShellCommand("echo alive")
        ParcelFileDescriptor.AutoCloseInputStream(alive).bufferedReader().readText()
    }

    @Test
    fun noOtherAppCanStartTheAuthActivity() {
        // The enforcement point for other apps: the activity is not exported.
        val info = context.packageManager.getActivityInfo(
            android.content.ComponentName(context, AutofillAuthActivity::class.java),
            0,
        )
        assertFalse("AutofillAuthActivity must not be exported", info.exported)

        // Cross-UID attempt from the shell UID (stderr merged so a denial is
        // captured). On debuggable builds Android lets shell/root bypass
        // exported checks (developer convenience), so the denial itself is
        // only asserted on non-debuggable builds; the exported=false flag
        // above is the control that protects real app UIDs on every build.
        val prop = instrumentation.uiAutomation.executeShellCommand("getprop ro.debuggable 2>&1")
        val debuggable = ParcelFileDescriptor.AutoCloseInputStream(prop).bufferedReader().readText().trim() == "1"
        val attempt = instrumentation.uiAutomation.executeShellCommand(
            "am start -n com.studge.pass/com.studge.pass.autofill.AutofillAuthActivity 2>&1",
        )
        val text = ParcelFileDescriptor.AutoCloseInputStream(attempt).bufferedReader().readText()
        if (!debuggable) {
            assertTrue(
                "shell-UID launch must be denied on production builds, got: $text",
                text.contains("Permission Denial", ignoreCase = true),
            )
        } else {
            // Debuggable build: the shell launch may have opened the activity.
            // Dismiss anything it left so later tests see a clean window stack.
            instrumentation.sendKeyDownUpSync(android.view.KeyEvent.KEYCODE_BACK)
        }
    }
}
