package com.studge.pass

import android.content.Context
import android.content.Intent
import android.os.ParcelFileDescriptor
import android.util.Log
import android.view.KeyEvent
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
import com.studge.pass.vault.SecretsStore
import com.studge.pass.vault.SharedVaultSession
import com.studge.pass.vault.StoreFile
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Permanent regression tests for the autofill auth unlock flow (13b) on the
 * app's NORMAL clock, plus the accessibility SetText check on the real
 * password field.
 *
 * This class deliberately has NO Compose test rule. Compose rules replace
 * the process recomposer with a virtual test clock that only advances when
 * the rule is called, which freezes recomposition for UiAutomator-only
 * waits (in compose-rule classes the Unlock button stayed enabled=false
 * no matter how long the test slept). Here only UiAutomator and real key
 * events are used, like a real phone.
 *
 * FIELD LOOKUP (corrected 2026-12-24): the password input is found as the
 * FOCUSED node after tapping the label area — never via By.text(label),
 * which matches the label TextView itself (class android.widget.TextView,
 * focusable=false). The label text "Master password" is 15 characters,
 * which is why every earlier "field length = 15" reading was the label,
 * not typed text; those readings are NOT evidence of input landing. Test
 * passwords below deliberately have lengths (13 and 10) different from the
 * label (15) so this mistake cannot hide again.
 *
 * Never logs passwords, keys or vault data — lengths, class names and
 * boolean states only. Passwords are patterned and built at run time.
 */
@RunWith(AndroidJUnit4::class)
class AutofillAuthRealClockTest {

    private companion object {
        const val LOG_TAG = "AutofillRealClock"
        const val FIELD_CLASS = "android.widget.EditText"
    }

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context = instrumentation.targetContext
    private val titleText: String by lazy { context.getString(R.string.unlock_to_fill_title) }

    /** Patterned, low-entropy test passwords — never real credentials.
     *  Lengths differ from the label "Master password" (15 chars):
     *  correct = 13, wrong = 10. */
    private fun testPassword(): String = List(3) { "pw" }.joinToString("-") + "-demo"
    private fun wrongPassword(): String = List(2) { "xx" }.joinToString("-") + "-nope"

    private var gateActivity: FragmentActivity? = null

    @Before
    fun freshState() {
        StoreFile(context).delete()
        SecretsStore(context).clear()
        SharedVaultSession.drop()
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

    private fun launchAuth(): ActivityScenario<AutofillAuthActivity> =
        ActivityScenario.launch(Intent(context, AutofillAuthActivity::class.java))

    /**
     * Root of the auth window's Compose tree. Every field read in this class
     * is scoped to this subtree: a global `By.focused(true)` query can return
     * the window's DecorView (a FrameLayout) or a foreign window's node while
     * the IME is correctly connected to this app's field — both failure
     * signatures were captured on the loaded emulator (evidence in the PR
     * notes: GATE timeout reading focused=FrameLayout for 30 s while
     * onStartInput showed packageName=com.studge.pass inputType=Password;
     * fieldLength reading -1 for 10 s after the gate had passed).
     */
    private fun authRoot(device: UiDevice): UiObject2? {
        val title = device.findObject(By.textContains(titleText)) ?: return null
        var node = title
        while (node.parent != null &&
            node.className != "androidx.compose.ui.platform.ComposeView"
        ) {
            node = node.parent
        }
        return node
    }

    /** The real password field inside the auth window, class- and package-validated. */
    private fun realFieldNode(device: UiDevice): UiObject2? {
        val root = authRoot(device) ?: return null
        val field = runCatching { root.findObject(By.clazz(FIELD_CLASS)) }.getOrNull() ?: return null
        return if (field.applicationPackage == context.packageName) field else null
    }

    /**
     * Finds the REAL editable password field. When the field is already
     * focused, returns a fresh node for it WITHOUT tapping: a tap
     * re-triggers the IME show request and restarts the insets animation
     * (CI evidence on 53e4587: ImeTracker onRequestShow 60 ms after the
     * tap, then FrameTracker IME_INSETS_ANIMATION timeouts; the
     * setText dispatched into that still-running animation was dropped by
     * the framework on the loaded emulator — it returned in ~3 ms without
     * the app ever receiving the action, while the same dispatch takes
     * 67-448 ms when actually processed). Re-fetching the field node is
     * enough to obtain a current node for setText. When the field is not
     * focused, clicks the field node itself (a real user clicks the field),
     * then polls — with class and package validation — until THAT node
     * reports focused, instead of accepting whatever node a global focused
     * query returns first. The label node is a non-focusable TextView and
     * must never be used for text reads or setText. Logs the field node's
     * class name once per call site.
     */
    private fun findPasswordField(device: UiDevice, tag: String): UiObject2 {
        realFieldNode(device)?.let { field ->
            if (field.isFocused) {
                Log.i(tag, "field node class=${field.className} focused=true (already focused; no tap)")
                return field
            }
        }
        val field = realFieldNode(device)
            ?: throw AssertionError("password field not found in the auth window")
        field.click()
        val deadline = System.currentTimeMillis() + 10_000
        while (System.currentTimeMillis() < deadline) {
            val fresh = realFieldNode(device)
            if (fresh != null && fresh.isFocused) {
                Log.i(tag, "field node class=${fresh.className} focused=true")
                return fresh
            }
            Thread.sleep(200L)
        }
        throw AssertionError("password field did not take focus after the click")
    }

    /** Current text length of the REAL field, or -1 when unreadable. Content never logged. */
    private fun fieldLength(device: UiDevice): Int {
        val field = realFieldNode(device) ?: return -1
        return runCatching { field.text?.length ?: -1 }.getOrDefault(-1)
    }

    @Test
    fun unlockFlowRunsOnTheNormalClock() {
        createAccount()
        launchAuth().use { scenario ->
            val device = UiDevice.getInstance(instrumentation)
            val titleText = context.getString(R.string.unlock_to_fill_title)
            device.wait(Until.findObject(By.textContains(titleText)), 25_000)
                ?: throw AssertionError("auth activity title not found")

            // Focus the real password field like a real user: the IME opens.
            val field = findPasswordField(device, LOG_TAG)
            assertTrue("IME not ready for typing", waitForTypingReady(device, 30_000))

            // Real key events with the IME open (soft-keyboard user).
            instrumentation.sendStringSync(wrongPassword())
            instrumentation.waitForIdleSync()
            val typedLen = pollUntil(10_000) { fieldLength(device) == wrongPassword().length }
            Log.i(LOG_TAG, "real field length after typing = ${fieldLength(device)} (wrong password is ${wrongPassword().length} chars, label is 15)")
            assertTrue("typed text did not reach the real field", typedLen)

            // On the normal clock the button must recompose to enabled.
            val enabled = pollUntil(15_000) { findUnlockButton(device)?.isEnabled == true }
            Log.i(LOG_TAG, "Unlock enabled after typing = $enabled")
            assertTrue("Unlock did not become enabled on the normal clock", enabled)

            // Tap once; the wrong-password error must appear.
            findUnlockButton(device)!!.click()
            val errorShown = pollUntil(30_000) {
                device.findObject(By.text(context.getString(R.string.unlock_failed))) != null
            }
            Log.i(LOG_TAG, "error shown after single tap = $errorShown")
            assertTrue("error text did not appear after the tap", errorShown)
            assertTrue(
                "activity must stay open on a wrong password",
                scenario.state == Lifecycle.State.RESUMED,
            )

            // Clear the REAL field with real key events until it is empty:
            // re-focus, cursor to end, then backspace until the real field
            // reads empty (bounded by the wrong password length + margin).
            findPasswordField(device, LOG_TAG)
            device.pressKeyCode(KeyEvent.KEYCODE_MOVE_END)
            var cleared = false
            var presses = 0
            val maxPresses = wrongPassword().length + 12
            while (presses < maxPresses && !cleared) {
                device.pressKeyCode(KeyEvent.KEYCODE_DEL)
                presses++
                cleared = pollUntil(1_500) { fieldLength(device) == 0 }
            }
            Log.i(LOG_TAG, "real field cleared after $presses DEL presses = $cleared (len=${fieldLength(device)})")
            assertTrue("real field did not clear with real key events", cleared)
            // The button must be disabled while the real field is empty.
            val disabledWhenEmpty = pollUntil(10_000) { findUnlockButton(device)?.isEnabled == false }
            Log.i(LOG_TAG, "Unlock disabled while real field empty = $disabledWhenEmpty")
            assertTrue("Unlock must be disabled while the password field is empty", disabledWhenEmpty)

            // Type the correct password (13 chars, label is 15), wait for
            // enabled, tap once, and the screen must close.
            findPasswordField(device, LOG_TAG)
            assertTrue("IME not ready for typing", waitForTypingReady(device, 30_000))
            instrumentation.sendStringSync(testPassword())
            instrumentation.waitForIdleSync()
            val typedCorrect = pollUntil(10_000) { fieldLength(device) == testPassword().length }
            Log.i(LOG_TAG, "real field length after correct password = ${fieldLength(device)} (expected ${testPassword().length})")
            assertTrue("correct password did not reach the real field", typedCorrect)
            val enabled2 = pollUntil(15_000) { findUnlockButton(device)?.isEnabled == true }
            Log.i(LOG_TAG, "Unlock re-enabled for correct password = $enabled2")
            assertTrue("Unlock did not re-enable for the correct password", enabled2)
            findUnlockButton(device)!!.click()
            val closed = pollUntil(30_000) { scenario.state == Lifecycle.State.DESTROYED }
            Log.i(LOG_TAG, "screen closed after correct password = $closed")
            assertTrue("screen did not close after the correct password", closed)
        }
    }

    /**
     * Accessibility SetText on the REAL password field (founder question,
     * Part 2.4): earlier probes called setText on the label TextView by
     * mistake (a no-op by design), so those results were not evidence.
     * This test targets the real focused field and asserts the answer:
     * setText("") clears it and setText replaces the text — the action a
     * screen reader or password tool uses works on this field.
     */
    @Test
    fun accessibilitySetTextWorksOnTheRealField() {
        createAccount()
        launchAuth().use { scenario ->
            val device = UiDevice.getInstance(instrumentation)
            val titleText = context.getString(R.string.unlock_to_fill_title)
            device.wait(Until.findObject(By.textContains(titleText)), 25_000)
                ?: throw AssertionError("auth activity title not found")
            val field = findPasswordField(device, LOG_TAG)
            Log.i(
                LOG_TAG,
                "A11Y: real field class=${field.className} focusable=${field.isFocusable} " +
                    "enabled=${field.isEnabled} clickable=${field.isClickable}",
            )
            assertEquals(FIELD_CLASS, field.className)
            assertTrue("IME not ready for typing", waitForTypingReady(device, 30_000))
            instrumentation.sendStringSync(wrongPassword())
            instrumentation.waitForIdleSync()
            val typed = pollUntil(15_000) { fieldLength(device) == wrongPassword().length }
            assertTrue("typed text did not reach the real field", typed)

            // setText("") on the REAL field must clear it.
            val fresh = findPasswordField(device, LOG_TAG)
            fresh.text = ""
            val cleared = pollUntil(8_000) { fieldLength(device) == 0 }
            Log.i(LOG_TAG, "A11Y: setText(\"\") on the real field cleared it = $cleared")
            assertTrue("a11y setText(\"\") must clear the real field", cleared)

            // setText with a replacement value must replace the text.
            val fresh2 = findPasswordField(device, LOG_TAG)
            fresh2.text = "zz"
            val replaced = pollUntil(8_000) { fieldLength(device) == 2 }
            Log.i(LOG_TAG, "A11Y: setText replacement on the real field = $replaced (len=${fieldLength(device)})")
            assertTrue("a11y setText must replace the real field text", replaced)
        }
    }

    /** Single lookup of the clickable Unlock button (walk up from the label). */
    private fun findUnlockButton(device: UiDevice): UiObject2? {
        val label = device.findObject(By.text(context.getString(R.string.unlock))) ?: return null
        var node: UiObject2? = label
        while (node != null && !node.isClickable) node = node.parent
        return if (node?.isClickable == true) node else null
    }

    /** Bounded poll on the normal clock — no Compose rule anywhere in this class. */
    private fun pollUntil(timeoutMillis: Long, condition: () -> Boolean): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMillis
        while (System.currentTimeMillis() < deadline) {
            if (runCatching(condition).getOrDefault(false)) return true
            Thread.sleep(300L)
        }
        return false
    }

    private fun shell(cmd: String): String = ParcelFileDescriptor.AutoCloseInputStream(
        instrumentation.uiAutomation.executeShellCommand(cmd),
    ).bufferedReader().readText()

    /**
     * Bounded wait until injected key events can actually reach the field:
     * the real field (scoped to the auth window, class- and package-validated)
     * is stably focused AND the IME window surface is ready (parsed from the
     * IME window's own dumpsys state section).
     *
     * Why this gate exists (diagnostic evidence on the CI-style emulator,
     * recorded in the PR notes): after the password field gains focus, Gboard
     * rebuilds its input view for the password keyboard mode and the IME
     * window surface can take seconds to become ready on the software-rendered
     * emulator (logcat: SurfaceSyncGroup "Failed to receive transaction ready
     * in 1000ms" for VRI[InputMethod]). Key events injected before that are
     * dropped, and UiAutomator then reports no focused window for 10+ s even
     * though dumpsys shows the activity RESUMED and visible and no ON_STOP
     * ever fires — the app never stops or clears the field, so this is a
     * test-environment race, not an app bug; a real user cannot type before
     * the keyboard is visible. mInputShown flips true when the IME window is
     * requested, before the surface is ready, so it is not a sufficient gate.
     * The wait ends as soon as both conditions hold — it is not a fixed
     * sleep — and nothing is ever retyped.
     */
    private fun waitForTypingReady(device: UiDevice, timeoutMillis: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMillis
        var firstStableLook = 0L
        // Log which gate condition fails, so a timeout is diagnosable from
        // logcat. State changes only, plus a summary on timeout. Class names
        // only — text content is never read into a log line.
        var lastLogged = ""
        var sawStableField = false
        var sawImeSurfaceReady = false
        while (System.currentTimeMillis() < deadline) {
            // Scoped read of the field node itself (class- and
            // package-validated). An earlier revision also required dumpsys
            // to name this app as the IME's focused window; CI evidence
            // showed that heuristic reading a stale per-window list entry
            // (a settings activity) while the IME was verifiably connected
            // to this field (onStartInput packageName=com.studge.pass,
            // inputType=Password), so it was removed as wrong ground truth.
            val field = realFieldNode(device)
            val focusedClass = field?.className?.toString() ?: "null"
            val fieldOk = field != null && field.isFocused &&
                runCatching { field.text != null }.getOrDefault(false)
            var stableNow = false
            var imeOk = false
            if (fieldOk) {
                val now = System.currentTimeMillis()
                if (firstStableLook == 0L) {
                    firstStableLook = now
                } else if (now - firstStableLook >= 400L) {
                    stableNow = true
                    imeOk = imeSurfaceReady()
                }
            } else {
                firstStableLook = 0L
            }
            if (stableNow) sawStableField = true
            if (imeOk) sawImeSurfaceReady = true
            val state = "focused=$focusedClass stableNow=$stableNow imeSurfaceOk=$imeOk"
            if (state != lastLogged) {
                Log.i(LOG_TAG, "GATE $state")
                lastLogged = state
            }
            if (stableNow && imeOk) return true
            Thread.sleep(200L)
        }
        Log.i(
            LOG_TAG,
            "GATE TIMEOUT after ${timeoutMillis}ms: sawStableField=$sawStableField " +
                "sawImeSurfaceReady=$sawImeSurfaceReady last=[$lastLogged]",
        )
        return false
    }

    /**
     * True when the IME window is visible with a ready surface (dumpsys).
     * The section must be targeted by its state header
     * ("Window #N Window{... u0 InputMethod}:", note the colon): matching
     * "u0 InputMethod}" without the colon lands on insets-provider lines
     * first, and the following lines then never contain the surface flags —
     * CI evidence showed the gate reading imeSurfaceOk=false for 30 s while
     * logcat proved the IME was up (onStartInputView had fired).
     */
    private fun imeSurfaceReady(): Boolean {
        val block = shell("dumpsys window windows").lineSequence()
            .dropWhile { !it.contains("u0 InputMethod}:") }
            .take(60)
            .joinToString("\n")
        if (block.isEmpty()) return false
        return block.contains("mHasSurface=true") &&
            block.contains("isReadyForDisplay()=true")
    }
}
