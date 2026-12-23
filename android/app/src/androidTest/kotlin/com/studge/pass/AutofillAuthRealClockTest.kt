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
import org.junit.Assert.assertTrue
import org.junit.Assume
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * 13b diagnostics run 4 + permanent regression test (founder, 2026-12-23):
 * the autofill auth flow on the app's NORMAL clock.
 *
 * This class deliberately has NO Compose test rule. Compose rules replace
 * the process recomposer with a virtual test clock that only advances when
 * the rule is called, which freezes recomposition for UiAutomator-only
 * tests (the enabled=false captures in runs 1-2). Here only UiAutomator and
 * real key events are used, like a real phone.
 *
 * Never logs passwords, keys or vault data — lengths and boolean states
 * only. Passwords are patterned and built at run time.
 */
@RunWith(AndroidJUnit4::class)
class AutofillAuthRealClockTest {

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

    @Test
    fun unlockFlowRunsOnTheNormalClock() {
        createAccount()
        launchAuth().use { scenario ->
            val device = UiDevice.getInstance(instrumentation)
            val titleText = context.getString(R.string.unlock_to_fill_title)
            device.wait(Until.findObject(By.textContains(titleText)), 25_000)
                ?: throw AssertionError("auth activity title not found")

            // Focus the password field like a real user: the IME opens.
            val field = device.wait(
                Until.findObject(By.text(context.getString(R.string.master_password))),
                15_000,
            ) ?: throw AssertionError("password field not found")
            field.click()
            assertTrue("IME should open on field focus", waitForImeShown(10_000))

            // Probe 1: real key events with the IME open (soft-keyboard user).
            instrumentation.sendStringSync(wrongPassword())
            instrumentation.waitForIdleSync()
            Thread.sleep(2_000)
            var typedLen = fieldLength(device)
            Log.i("DiagClock", "B: field length after key events with IME open = $typedLen")
            if (typedLen == 0) {
                // Probe 2: same key events with the IME dismissed by the
                // real-user BACK gesture (hardware-keyboard path). Logged
                // separately so an IME-routing artifact is distinguishable
                // from an app bug.
                shell("input keyevent 4")
                waitForImeHidden(10_000)
                instrumentation.sendStringSync(wrongPassword())
                instrumentation.waitForIdleSync()
                Thread.sleep(2_000)
                typedLen = fieldLength(device)
                Log.i("DiagClock", "B: field length after key events with IME hidden = $typedLen")
            }
            assertTrue("typed text did not reach the field (length $typedLen)", typedLen > 0)

            // On the normal clock the button must recompose to enabled.
            val enabled = pollUntil(15_000) { findUnlockButton(device)?.isEnabled == true }
            Log.i("DiagClock", "B: Unlock enabled after typing = $enabled")
            assertTrue("Unlock did not become enabled on the normal clock", enabled)

            // Tap once; the wrong-password error must appear.
            findUnlockButton(device)!!.click()
            val errorShown = pollUntil(30_000) {
                device.findObject(By.text(context.getString(R.string.unlock_failed))) != null
            }
            Log.i("DiagClock", "B: error shown after single tap = $errorShown")
            assertTrue("error text did not appear after the tap", errorShown)
            assertTrue(
                "activity must stay open on a wrong password",
                scenario.state == Lifecycle.State.RESUMED,
            )

            // Clear with real key events, like a real user: focus, select all,
            // delete (founder-approved probe, 2026-12-23). Run 4 saw the
            // accessibility setText("") not register; this replaces it.
            val field2 = device.findObject(By.text(context.getString(R.string.master_password)))
                ?: throw AssertionError("password field not found for clearing")
            field2.click()
            device.pressKeyCode(KeyEvent.KEYCODE_A, KeyEvent.META_CTRL_ON)
            device.pressKeyCode(KeyEvent.KEYCODE_DEL)
            val cleared = pollUntil(10_000) { fieldLength(device) == 0 }
            Log.i("DiagClock", "B: field cleared via focus+selectAll+delete = $cleared")
            assertTrue("field did not clear with real key events", cleared)
            // The button must be disabled while the field is empty.
            val disabledWhenEmpty = pollUntil(10_000) { findUnlockButton(device)?.isEnabled == false }
            Log.i("DiagClock", "B: Unlock disabled while field empty = $disabledWhenEmpty")
            assertTrue("Unlock must be disabled while the password field is empty", disabledWhenEmpty)
            instrumentation.sendStringSync(testPassword())
            instrumentation.waitForIdleSync()
            val enabled2 = pollUntil(15_000) { findUnlockButton(device)?.isEnabled == true }
            Log.i("DiagClock", "B: Unlock re-enabled for correct password = $enabled2")
            assertTrue("Unlock did not re-enable for the correct password", enabled2)
            findUnlockButton(device)!!.click()
            val closed = pollUntil(30_000) { scenario.state == Lifecycle.State.DESTROYED }
            Log.i("DiagClock", "B: screen closed after correct password = $closed")
            assertTrue("screen did not close after the correct password", closed)
        }
    }

    /**
     * Founder question (2026-12-23, Part 2.4): does the accessibility
     * SetText action work on this password field on the normal clock?
     * Run 4 saw UiObject2.setText("") not register within 10 s. This probe
     * only LOGS the answer (tag DiagA11y) and asserts nothing, so it can
     * never mask the flow test above. Evidence for a possible
     * accessibility issue; does not block #109.
     */
    @Test
    fun accessibilitySetTextProbe() {
        createAccount()
        launchAuth().use { scenario ->
            val device = UiDevice.getInstance(instrumentation)
            val titleText = context.getString(R.string.unlock_to_fill_title)
            device.wait(Until.findObject(By.textContains(titleText)), 25_000)
                ?: throw AssertionError("auth activity title not found")
            val field = device.wait(
                Until.findObject(By.text(context.getString(R.string.master_password))),
                15_000,
            ) ?: throw AssertionError("password field not found")
            Log.i(
                "DiagA11y",
                "A11Y: node class=${field.className} focusable=${field.isFocusable} " +
                    "enabled=${field.isEnabled} clickable=${field.isClickable}",
            )
            field.click()
            instrumentation.sendStringSync(wrongPassword())
            instrumentation.waitForIdleSync()
            val typed = pollUntil(15_000) { fieldLength(device) > 0 }
            Log.i("DiagA11y", "A11Y: typed via key events, text present = $typed")

            // Probe 1: a11y setText("") — the exact call that failed in run 4.
            val fresh = device.findObject(By.text(context.getString(R.string.master_password)))
                ?: throw AssertionError("password field not found for a11y probe")
            fresh.text = ""
            val cleared = pollUntil(8_000) { fieldLength(device) == 0 }
            Log.i("DiagA11y", "A11Y: setText(\"\") cleared the field = $cleared")

            // Probe 2: a11y setText with a replacement value, on a fresh node.
            val fresh2 = device.findObject(By.text(context.getString(R.string.master_password)))
                ?: throw AssertionError("password field not found for a11y probe 2")
            fresh2.text = "zz"
            val replaced = pollUntil(8_000) { fieldLength(device) == 2 }
            Log.i(
                "DiagA11y",
                "A11Y: setText(\"zz\") replaced the text = $replaced (len=${fieldLength(device)})",
            )
        }
    }

    /** Single lookup of the clickable Unlock button (walk up from the label). */
    private fun findUnlockButton(device: UiDevice): UiObject2? {
        val label = device.findObject(By.text(context.getString(R.string.unlock))) ?: return null
        var node: UiObject2? = label
        while (node != null && !node.isClickable) node = node.parent
        return if (node?.isClickable == true) node else null
    }

    /** Current password-field text length, or -1 when unreadable. Content never logged. */
    private fun fieldLength(device: UiDevice): Int {
        val field = device.findObject(By.text(context.getString(R.string.master_password)))
        return runCatching { field?.text?.length ?: -1 }.getOrDefault(-1)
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

    /** Poll dumpsys until the system reports the IME shown. */
    private fun waitForImeShown(timeoutMillis: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMillis
        while (System.currentTimeMillis() < deadline) {
            if (shell("dumpsys input_method").contains("mInputShown=true")) return true
            Thread.sleep(300L)
        }
        return false
    }

    /** Poll dumpsys until no visible InputMethod window surface remains. */
    private fun waitForImeHidden(timeoutMillis: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMillis
        while (System.currentTimeMillis() < deadline) {
            val windows = shell("dumpsys window windows")
            val start = windows.indexOf("u0 InputMethod}:")
            if (start < 0) return true
            val end = windows.indexOf("Window #", start + 1)
            val block = windows.substring(start, if (end < 0) windows.length else end)
            if (block.contains("mDrawState=NO_SURFACE") && block.contains("isOnScreen=false")) {
                return true
            }
            Thread.sleep(300L)
        }
        return false
    }
}
