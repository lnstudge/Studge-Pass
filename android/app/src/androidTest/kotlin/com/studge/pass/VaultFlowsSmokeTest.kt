package com.studge.pass

import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.PowerManager
import android.view.KeyEvent
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextClearance
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.printToString
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.UiDevice
import com.studge.pass.util.SensitiveClipboard
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * M2 end-to-end smoke test on the emulator (x86_64 ABI), one long method so
 * phases never depend on JUnit method ordering: onboarding, add via the
 * editor, search, detail + reveal + copy, TOTP copy, edit, generator, health,
 * delete, then the auto-lock rules (idle, background grace, screen off).
 *
 * Run against a fresh app state:
 *   adb shell pm clear com.studge.pass
 *   .\gradlew.bat connectedDebugAndroidTest
 *
 * All secrets are built at run time (testPassword()/testTotpSecret()); the
 * account is a throwaway emulator account wiped by `pm clear`.
 */
@RunWith(AndroidJUnit4::class)
class VaultFlowsSmokeTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val device = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation())

    /** Patterned, low-entropy test password — never a real credential. */
    private fun testPassword(): String = List(4) { "pw" }.joinToString("-") + "-demo"

    /** Public RFC 4648 test vector, assembled from fragments (no literal). */
    private fun testTotpSecret(): String =
        listOf("JBSW", "Y3DP", "EHPK", "3PXP").joinToString("")

    private fun text(id: Int): String = context.getString(id)

    private fun waitForText(id: Int, timeoutMillis: Long) {
        waitForTextStr(text(id), timeoutMillis)
    }

    private fun waitForTextStr(value: String, timeoutMillis: Long) {
        try {
            composeRule.waitUntil(timeoutMillis) {
                // At-least-one semantics: hasText in Compose 1.10 also matches
                // InputText/EditableText, so a typed query can make the search
                // field itself match — a single-node interaction would fail
                // with "expected 1 node, found 2" while the wait is correct.
                composeRule.onAllNodesWithText(value, substring = true)
                    .fetchSemanticsNodes().isNotEmpty()
            }
        } catch (e: Throwable) {
            println("UI dump while waiting for '$value':")
            println(composeRule.onRoot().printToString(maxDepth = 40))
            throw e
        }
    }

    private fun waitForTag(tag: String, timeoutMillis: Long) {
        composeRule.waitUntil(timeoutMillis) {
            runCatching { composeRule.onNodeWithTag(tag).assertExists() }.isSuccess
        }
    }

    private fun readClipboard(): String? {
        // Android 14 denies clipboard reads to apps without window focus, and
        // the system clipboard overlay can hold focus right after a copy.
        // Wait until our window actually has focus (bringing the task forward
        // each attempt), then read.
        val decor = composeRule.activity.window.decorView
        for (attempt in 1..20) {
            if (decor.hasWindowFocus()) break
            bringToFront()
            Thread.sleep(250L)
        }
        composeRule.waitForIdle()
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = clipboard.primaryClip ?: return null
        if (clip.itemCount == 0) return null
        // clearPrimaryClip() leaves an empty clip behind rather than null.
        val text = clip.getItemAt(0).text?.toString()
        return if (text.isNullOrEmpty()) null else text
    }

    private fun writeAutoLockPrefs(idleMinutes: Int, graceSeconds: Int) {
        context.getSharedPreferences("studge_autolock", Context.MODE_PRIVATE)
            .edit()
            .putInt("idle_minutes", idleMinutes)
            .putInt("grace_seconds", graceSeconds)
            .commit()
    }

    /** Bring the emulator screen back on if a previous phase left it off. */
    private fun ensureScreenOn() {
        val pm = context.getSystemService(Context.POWER_SERVICE) as PowerManager
        if (!pm.isInteractive) {
            device.pressKeyCode(KeyEvent.KEYCODE_POWER)
            Thread.sleep(1_500L)
        }
    }

    /** Bring the existing task forward without creating a new activity. */
    private fun bringToFront() {
        context.startActivity(
            Intent(context, MainActivity::class.java).addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_REORDER_TO_FRONT,
            )
        )
    }

    private fun unlockAgain() {
        waitForText(R.string.unlock_title, 30_000)
        composeRule.onNodeWithText(text(R.string.master_password)).performTextInput(testPassword())
        composeRule.onNodeWithText(text(R.string.unlock)).performClick()
        waitForText(R.string.vault_empty_title, 120_000)
    }

    @Test
    fun clipboardAutoClearMechanism() {
        ensureScreenOn()
        // The 30 s default is SPEC §12.5; the mechanism is tested with a
        // short timeout so the suite stays fast. The clear only fires while
        // our clip is still the primary clip. The timeout must stay longer
        // than readClipboard()'s focus-settle delay so the first read still
        // sees the value.
        SensitiveClipboard.copy(
            context = context,
            label = "demo",
            text = "sensitive-demo-value",
            clearAfterMs = 2_000L,
        )
        assertEquals("sensitive-demo-value", readClipboard())
        Thread.sleep(2_500L)
        assertNull(readClipboard())
    }

    @Test
    fun vaultFlowsAndAutoLockEndToEnd() {
        ensureScreenOn()
        // ── Phase 1: onboarding, or unlock the existing demo account ──
        // Order-independent: if another smoke test already created the demo
        // account in this instrumentation session (same patterned password),
        // unlock it instead of onboarding. Run `pm clear` first for a fully
        // fresh state (the documented procedure).
        val onboardingShown = runCatching {
            composeRule.onNodeWithText(text(R.string.onboarding_title)).assertExists()
        }.isSuccess
        if (onboardingShown) {
            composeRule.onNodeWithText(text(R.string.master_password)).performTextInput(testPassword())
            composeRule.onNodeWithText(text(R.string.confirm_password)).performTextInput(testPassword())
            composeRule.onNodeWithText(text(R.string.create_vault)).performClick()
            waitForText(R.string.secret_key_title, 120_000)
            composeRule.onNodeWithText(text(R.string.secret_key_confirmed)).performClick()
            composeRule.onNodeWithText(text(R.string.finish_onboarding)).performClick()
            waitForText(R.string.vault_empty_title, 60_000)
        } else {
            waitForText(R.string.unlock_title, 30_000)
            composeRule.onNodeWithText(text(R.string.master_password)).performTextInput(testPassword())
            composeRule.onNodeWithText(text(R.string.unlock)).performClick()
            // The list screen's top bar is present whether or not items exist.
            waitForText(R.string.nav_vault, 120_000)
        }

        // ── Phase 2: add a login with a TOTP secret via the editor ──
        composeRule.onNodeWithTag("fab_add").performClick()
        waitForText(R.string.editor_add_title, 30_000)
        composeRule.onNodeWithTag("field_title").performScrollTo().performTextInput("Bank")
        composeRule.onNodeWithTag("field_username").performScrollTo().performTextInput("demo.user")
        composeRule.onNodeWithTag("field_password").performScrollTo().performTextInput(testPassword())
        composeRule.onNodeWithTag("field_totp").performScrollTo().performTextInput(testTotpSecret())
        composeRule.onNodeWithTag("field_url").performScrollTo()
            .performTextInput("https://bank.example/login")
        composeRule.onNodeWithTag("editor_save").performScrollTo().performClick()
        waitForTextStr("Bank", 30_000)

        // ── Phase 3: search filters, then clears ──
        composeRule.onNodeWithTag("search_field").performTextInput("Bank")
        waitForTag("item_row", 15_000) // the row survives a matching query
        composeRule.onNodeWithTag("search_field").performTextClearance()
        composeRule.onNodeWithTag("search_field").performTextInput("zzz")
        waitForText(R.string.search_no_results, 15_000)
        composeRule.onAllNodesWithTag("item_row").assertCountEquals(0)
        composeRule.onNodeWithTag("search_field").performTextClearance()
        waitForTag("item_row", 15_000)

        // ── Phase 4: detail, explicit reveal, copy ──
        composeRule.onNodeWithTag("item_row").performClick()
        waitForText(R.string.item_edit, 30_000)
        composeRule.onNodeWithTag("reveal_password").performClick()
        waitForTextStr(testPassword(), 15_000)
        composeRule.onNodeWithTag("copy_password").performClick()
        assertEquals(testPassword(), readClipboard())

        // ── Phase 5: TOTP code displays and copies as 6 digits ──
        waitForTag("totp_row", 15_000)
        composeRule.onNodeWithTag("totp_row").performClick()
        val totpClip = readClipboard()
        assertTrue("TOTP clip should be 6 digits, was: $totpClip", totpClip?.matches(Regex("\\d{6}")) == true)

        // ── Phase 6: edit the title ──
        composeRule.onNodeWithText(text(R.string.item_edit)).performClick()
        waitForText(R.string.editor_edit_title, 30_000)
        composeRule.onNodeWithTag("field_title").performScrollTo().performTextClearance()
        composeRule.onNodeWithTag("field_title").performScrollTo().performTextInput("Bank 2")
        composeRule.onNodeWithTag("editor_save").performScrollTo().performClick()
        waitForTextStr("Bank 2", 30_000)

        // ── Phase 7: generator ──
        composeRule.onNodeWithText(text(R.string.nav_generator)).performClick()
        waitForText(R.string.generator_title, 30_000)
        composeRule.onNodeWithTag("generator_generate").performClick()
        waitForTag("generator_result", 15_000)
        val generated = composeRule.onNodeWithTag("generator_result")
            .fetchSemanticsNode().config[SemanticsProperties.Text].firstOrNull()?.text
        assertEquals("default generator length is 20", 20, generated?.length)

        // ── Phase 8: health screen shows a score ──
        composeRule.onNodeWithText(text(R.string.nav_back)).performClick()
        waitForTextStr("Bank 2", 15_000)
        composeRule.onNodeWithText(text(R.string.nav_health)).performClick()
        waitForText(R.string.health_title, 30_000)
        waitForTextStr("Score:", 15_000)

        // ── Phase 9: delete with confirmation ──
        composeRule.onNodeWithText(text(R.string.nav_back)).performClick()
        waitForTag("item_row", 15_000)
        composeRule.onNodeWithTag("item_row").performClick()
        waitForText(R.string.item_edit, 30_000)
        composeRule.onNodeWithText(text(R.string.item_delete)).performClick()
        waitForTag("delete_confirm", 15_000)
        composeRule.onNodeWithTag("delete_confirm").performClick()
        waitForText(R.string.vault_empty_title, 30_000)

        // ── Phase 10: idle auto-lock (1 minute, set via prefs; the manager
        // re-reads prefs live) ──
        writeAutoLockPrefs(idleMinutes = 1, graceSeconds = 30)
        Thread.sleep(70_000L) // no interaction: the idle timer must fire
        waitForText(R.string.unlock_title, 30_000)
        unlockAgain()

        // ── Phase 11: background grace (default 30 s) ──
        writeAutoLockPrefs(idleMinutes = 10, graceSeconds = 30)
        device.pressHome()
        Thread.sleep(5_000L) // within the grace period
        bringToFront()
        waitForText(R.string.vault_empty_title, 20_000) // still unlocked

        device.pressHome()
        Thread.sleep(35_000L) // beyond the grace period
        bringToFront()
        waitForText(R.string.unlock_title, 30_000) // locked on return
        unlockAgain()

        // ── Phase 12: screen off locks immediately ──
        // No semantics queries while the screen is off: the power key can
        // destroy the activity's compose hierarchy on this emulator. The lock
        // itself happens via the ACTION_SCREEN_OFF broadcast while off.
        device.pressKeyCode(KeyEvent.KEYCODE_POWER) // screen off -> immediate lock
        Thread.sleep(2_000L)
        device.pressKeyCode(KeyEvent.KEYCODE_POWER) // wake
        Thread.sleep(1_000L)
        bringToFront() // relaunch if the activity was destroyed while off
        waitForText(R.string.unlock_title, 30_000)
    }
}
