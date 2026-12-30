package com.studge.pass

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.service.autofill.FillResponse
import android.view.autofill.AutofillManager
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
import org.junit.Assert.assertEquals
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

    /** Patterned, low-entropy test passwords — never real credentials.
     *  Lengths differ from the label "Master password" (15 chars) so a
     *  label-node read can never masquerade as typed input:
     *  correct = 13 chars, wrong = 10 chars. */
    private fun testPassword(): String = List(3) { "pw" }.joinToString("-") + "-demo"
    private fun wrongPassword(): String = List(2) { "xx" }.joinToString("-") + "-nope"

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

    /**
     * A2: the calling-component extras the service now passes in its own
     * PendingIntent. The debug test-browser component is allowlisted by the
     * debug-source-set asset only, so these instrumented tests (debug builds)
     * verify as callers; release builds have no such exception.
     */
    private fun Intent.withVerifiedCallerExtras(): Intent {
        putExtra(AutofillAuthActivity.EXTRA_AUTH_CALLING_PACKAGE, "com.studge.pass")
        putExtra(
            AutofillAuthActivity.EXTRA_AUTH_CALLING_CLASS,
            "com.studge.pass.TestBrowserActivity",
        )
        return this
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
     * App-fix regression (CI evidence 2026-12-23/24): with the keyboard open,
     * the Unlock button must stay reachable — a real tap at its visible
     * center must reach the button (wrong password -> error text), not land
     * on the IME window. Guards UnlockForm's imePadding / scroll and the
     * activities' adjustResize.
     *
     * Mechanics (corrected 2026-12-24): the password field is found as the
     * FOCUSED node after tapping the label area — By.text(label) matches the
     * label TextView itself, not the input. Every UiAutomator wait pumps the
     * virtual Compose clock (composeRule.waitForIdle) because this class
     * holds a Compose rule whose clock only advances on rule calls; without
     * pumping, the button's enabled state stays frozen in the a11y tree.
     */
    @Test
    fun unlockButtonReachableWithKeyboardOpen() {
        createAccount()
        launchAuth().use { scenario ->
            val device = UiDevice.getInstance(instrumentation)
            // Tap the label area (inside the field bounds) to focus the real
            // input, then take the focused node — never the label node.
            val label = device.wait(
                Until.findObject(By.text(context.getString(R.string.master_password))),
                15_000,
            ) ?: throw AssertionError("password label not found")
            label.click()
            val field = device.wait(Until.findObject(By.focused(true)), 10_000)
                ?: throw AssertionError("no focused field after tapping the label area")
            Log.i("AutofillAuthFlow", "field node class=${field.className} focused=${field.isFocused}")
            assertTrue("IME must be open for this test", waitForImeShown(10_000))
            // Real key events into the focused field (wrong password, 10
            // chars — the label is 15, so a label read cannot hide here).
            instrumentation.sendStringSync(wrongPassword())
            instrumentation.waitForIdleSync()
            composeRule.waitForIdle()
            // The button must be enabled and clickable with stable bounds;
            // the poll pumps the virtual clock so enabled recomposes.
            val button = waitForClickableUnlock(device, 20_000)
                ?: throw AssertionError("Unlock button not clickable with the IME open")
            val bounds = button.visibleBounds
            // Reachable means still visible, not clipped away under the
            // IME: with adjustResize + imePadding the window shrinks above
            // the keyboard, so a button pushed under the IME would lose
            // its visible bounds.
            assertTrue(
                "Unlock button must keep visible bounds with the IME open: $bounds",
                bounds.width() > 0 && bounds.height() > 0,
            )
            // One tap through the node's accessibility ACTION_CLICK. The
            // earlier comment blamed FLAG_SECURE for dropped raw clicks —
            // that theory was wrong (injected taps reach this window; the
            // IME opened from one). The real cause of the old failures was
            // the frozen virtual clock, now pumped in every wait above.
            button.click()
            // The tap must reach the button: wrong password -> error text.
            // waitUntil pumps the clock so the error recomposes into view.
            composeRule.waitUntil(15_000) {
                runCatching {
                    composeRule.onNodeWithText(context.getString(R.string.unlock_failed)).assertIsDisplayed()
                }.isSuccess
            }
            assertTrue(
                "wrong password must not close the auth activity",
                scenario.state == Lifecycle.State.RESUMED,
            )
            // Leave a clean window stack for later tests.
            instrumentation.sendKeyDownUpSync(android.view.KeyEvent.KEYCODE_BACK)
        }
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

    /** The clickable, ENABLED Unlock button (walk up from the label), stable
     *  bounds. Pumps the virtual Compose clock on every poll so the enabled
     *  state recomposes into the accessibility tree. */
    private fun waitForClickableUnlock(device: UiDevice, timeoutMillis: Long): UiObject2? {
        val deadline = System.currentTimeMillis() + timeoutMillis
        var lastBounds: android.graphics.Rect? = null
        while (System.currentTimeMillis() < deadline) {
            composeRule.waitForIdle()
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
            // A2: verified caller, so the ORIGIN re-validation is what fails
            // closed here (the test's intent), not the caller gate.
            withVerifiedCallerExtras()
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

        // Cross-UID attempt from the shell UID. executeShellCommand does not
        // run a shell (D1): it splits the command into words, so a trailing
        // "2>&1" was passed as a literal argument and merged nothing. The
        // commands below are plain argv, and the non-debuggable assertion
        // checks the observable outcome (the activity never takes the
        // foreground) instead of parsing a stream that was never merged.
        // On debuggable builds Android lets shell/root bypass exported
        // checks (developer convenience), so the denial itself is only
        // asserted on non-debuggable builds; the exported=false flag above
        // is the control that protects real app UIDs on every build.
        val prop = instrumentation.uiAutomation.executeShellCommand("getprop ro.debuggable")
        val debuggable = ParcelFileDescriptor.AutoCloseInputStream(prop).bufferedReader().readText().trim() == "1"
        val attempt = instrumentation.uiAutomation.executeShellCommand(
            "am start -n com.studge.pass/com.studge.pass.autofill.AutofillAuthActivity",
        )
        ParcelFileDescriptor.AutoCloseInputStream(attempt).bufferedReader().readText()
        if (!debuggable) {
            // Bounded poll: the auth activity must never take the foreground.
            val deadline = System.currentTimeMillis() + 5_000
            var foregrounded = false
            while (System.currentTimeMillis() < deadline && !foregrounded) {
                val windows = ParcelFileDescriptor.AutoCloseInputStream(
                    instrumentation.uiAutomation.executeShellCommand("dumpsys window"),
                ).bufferedReader().readText()
                foregrounded = windows.lineSequence()
                    .filter { it.contains("mCurrentFocus") }
                    .any { it.contains("AutofillAuthActivity") }
                if (!foregrounded) Thread.sleep(300L)
            }
            assertFalse(
                "shell-UID launch must not open the auth activity on production builds",
                foregrounded,
            )
        } else {
            // Debuggable build: the shell launch may have opened the activity.
            // Dismiss anything it left so later tests see a clean window stack.
            instrumentation.sendKeyDownUpSync(android.view.KeyEvent.KEYCODE_BACK)
        }
    }

    /**
     * A2/R-1301: the auth activity re-verifies the caller before building a
     * response. Valid origin + field-id extras from an UNVERIFIED caller
     * must still fail closed with CALLER_NOT_VERIFIED — the extras travel in
     * our own immutable PendingIntent, so this proves the second gate works.
     */
    @Test
    fun unverifiedCallerIsRefusedEvenWithValidOriginExtras() {
        createAccount()
        runBlocking {
            val repo = AndroidVaultRepository(context, BiometricGate(gateActivity!!))
            repo.unlock(testPassword())
        }
        assertTrue("vault must be unlocked for this test", SharedVaultSession.isUnlocked())
        val autofillId = realAutofillId()
        val intent = Intent(context, AutofillAuthActivity::class.java)
        intent.putExtra(AutofillAuthActivity.EXTRA_AUTH_ORIGIN, "https://bank.example/login")
        intent.putExtra(AutofillAuthActivity.EXTRA_AUTH_USERNAME_ID, autofillId)
        intent.putExtra(AutofillAuthActivity.EXTRA_AUTH_PASSWORD_ID, autofillId)
        // A hostile caller claims valid-looking extras but is not a verified
        // browser (unknown package, and not the debug test component).
        intent.putExtra(AutofillAuthActivity.EXTRA_AUTH_CALLING_PACKAGE, "com.hostile.app")
        intent.putExtra(AutofillAuthActivity.EXTRA_AUTH_CALLING_CLASS, "com.hostile.app.MainActivity")
        ActivityScenario.launchActivityForResult<AutofillAuthActivity>(intent).use { scenario ->
            waitDestroyed(scenario)
            assertEquals(
                "unverified caller must be RESULT_CANCELED",
                Activity.RESULT_CANCELED,
                scenario.result.resultCode,
            )
        }
        val log = ParcelFileDescriptor.AutoCloseInputStream(
            instrumentation.uiAutomation.executeShellCommand("logcat -d -s AutofillAuth"),
        ).bufferedReader().readText()
        val last = log.lineSequence().lastOrNull { it.contains("auth result:") }
            ?: error("no auth result line in logcat")
        assertTrue(
            "delivery must fail with reason=CALLER_NOT_VERIFIED: $last",
            last.contains("code=RESULT_CANCELED") && last.contains("reason=CALLER_NOT_VERIFIED"),
        )
    }

    /**
     * 3.2 (founder, 2026-12-27): the SUCCESS path is tested, not only
     * cancel and fail-closed. With the vault already unlocked and valid
     * extras for the one item's origin, AutofillAuthActivity must return
     * RESULT_OK with a FillResponse that holds a dataset for that origin.
     * A decoy item with a DIFFERENT origin is added on purpose: if origin
     * matching were broken the factory would build two datasets. The count
     * is proven from the factory's own report (the activity logs it under
     * tag AutofillAuth) — no reflection on hidden FillResponse APIs.
     * CI auth-flow on 518d3fe failed here with IllegalStateException:
     * plain ActivityScenario.launch() captures no result, so the launch
     * must be launchActivityForResult().
     */
    @Test
    fun unlockedWithValidExtrasReturnsOkWithDataset() {
        createAccount()
        // Unlock outside the activity so it starts in the unlocked state
        // and delivers immediately.
        runBlocking {
            val repo = AndroidVaultRepository(context, BiometricGate(gateActivity!!))
            repo.unlock(testPassword())
            // Decoy: a second login item with ANOTHER origin.
            repo.addItem(
                com.studge.pass.vault.ItemInputData(
                    kind = "login",
                    fields = listOf(
                        com.studge.pass.vault.FieldEntryData("title", "Decoy Site"),
                        com.studge.pass.vault.FieldEntryData("username", "decoy.user"),
                        com.studge.pass.vault.FieldEntryData("password", testPassword()),
                    ),
                    urls = listOf("https://other.example/login"),
                    tags = emptyList(),
                    favourite = false,
                ),
            )
        }
        assertTrue("vault must be unlocked for this test", SharedVaultSession.isUnlocked())
        val autofillId = realAutofillId()
        val intent = Intent(context, AutofillAuthActivity::class.java)
        intent.putExtra(AutofillAuthActivity.EXTRA_AUTH_ORIGIN, "https://bank.example/login")
        intent.putExtra(AutofillAuthActivity.EXTRA_AUTH_USERNAME_ID, autofillId)
        intent.putExtra(AutofillAuthActivity.EXTRA_AUTH_PASSWORD_ID, autofillId)
        // A2: verified caller extras, without which the activity now fails
        // closed at the caller gate before matching.
        intent.withVerifiedCallerExtras()
        ActivityScenario.launchActivityForResult<AutofillAuthActivity>(intent).use { scenario ->
            waitDestroyed(scenario)
            val result = scenario.result
            assertEquals("success must be RESULT_OK", Activity.RESULT_OK, result.resultCode)
            @Suppress("DEPRECATION")
            val response = result.resultData
                ?.getParcelableExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT) as? FillResponse
            // FillResponse exposes no dataset getter, so the dataset proof is
            // the delivery invariant plus the factory's own count below.
            assertNotNull("RESULT_OK must carry the FillResponse (>= 1 dataset built)", response)
        }
        // The factory reports the dataset count it built; the activity logs
        // it (tag AutofillAuth). The decoy item has another origin, so a
        // count of exactly 1 proves the dataset belongs to the right origin.
        val log = ParcelFileDescriptor.AutoCloseInputStream(
            instrumentation.uiAutomation.executeShellCommand("logcat -d -s AutofillAuth"),
        ).bufferedReader().readText()
        val last = log.lineSequence().lastOrNull { it.contains("auth result:") }
            ?: error("no auth result line in logcat")
        assertTrue(
            "delivery must be RESULT_OK with reason NONE: $last",
            last.contains("code=RESULT_OK") && last.contains("reason=NONE"),
        )
        assertTrue(
            "exactly one dataset must be built (decoy origin excluded): $last",
            last.contains("datasets=1"),
        )
    }
}
