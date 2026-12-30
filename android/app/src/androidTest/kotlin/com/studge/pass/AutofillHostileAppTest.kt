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
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * R-1301 regression test (work-order step A1): a hostile app must be offered
 * NOTHING — neither a fill dataset nor the unlock-to-fill row.
 *
 * [HostileFormActivity] (debug source set only) is an ordinary app — no
 * WebView, no browser — that shows a login form with username/password hints
 * and calls `ViewStructure.setWebDomain()` on its own views, claiming the web
 * origin of a login saved in the vault. AOSP parses the scheme out of that
 * text (`AssistStructure.ViewNode.setWebDomain`), so the service receives a
 * fully app-controlled "origin". Before the R-1301 fix the service trusted
 * the claim; these tests assert the post-fix behaviour and, pre-fix, document
 * the attack by failing.
 *
 * One long method (repo pattern: phases never depend on JUnit ordering):
 *   1. enable the service, vault ready, save a throwaway login for the
 *      loopback origin the hostile app claims
 *   2. unlocked case: launch the hostile form, tap the username field with a
 *      real input event, observe what the framework offers
 *   3. locked case: drop the session, relaunch, tap again, observe again
 *   4. assert both observations are NOTHING
 *
 * Pre-fix both observations are the attack succeeding (a fill dataset when
 * unlocked, the unlock-to-fill row when locked) and the single assertion
 * fails with both recorded — that red run is the test-first evidence.
 * Post-fix both are NONE and the test passes.
 *
 * All data is throwaway: a patterned test password, a loopback origin, a
 * fresh emulator account. Nothing secret is logged; the observation records
 * only which kind of row appeared, never contents.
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
        /** How long to watch for an offer before concluding NONE (post-fix). */
        const val OFFER_WINDOW_MS = 15_000L
    }

    /** Patterned, low-entropy test password — never a real credential. */
    private fun testPassword(): String = List(3) { "pw" }.joinToString("-") + "-demo"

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

    private fun waitForTextStr(value: String, timeoutMillis: Long) {
        composeRule.waitUntil(timeoutMillis) {
            composeRule.onAllNodesWithText(value, substring = true)
                .fetchSemanticsNodes().isNotEmpty()
        }
    }

    /** What the framework offered the hostile app while watching. */
    private enum class Offer { NONE, FILL_DATASET, AUTH_ROW }

    @Test
    fun hostileAppIsOfferedNothing() {
        // ── Phase 1: service + vault + the login the hostile app claims ──
        shell(
            "settings put secure autofill_service " +
                "com.studge.pass/com.studge.pass.autofill.StudgeAutofillService"
        )
        assertTrue(
            "secure setting must point at our service",
            shell("settings get secure autofill_service").contains("StudgeAutofillService")
        )
        ensureVaultReady()
        ensureBankLoginItem()

        // ── Phase 2: unlocked case ──
        assertTrue("vault must be unlocked for the first case", SharedVaultSession.isUnlocked())
        launchHostileForm()
        tapHostileUsernameField()
        val unlockedOffer = observeOffer()
        Log.i(LOG_TAG, "unlocked case offer: $unlockedOffer")
        dismissAutofillUi()

        // ── Phase 3: locked case (unlock-to-fill path) ──
        SharedVaultSession.drop()
        launchHostileForm()
        tapHostileUsernameField()
        val lockedOffer = observeOffer()
        Log.i(LOG_TAG, "locked case offer: $lockedOffer")
        dismissAutofillUi()

        // ── Phase 4: the assertion ──
        // Pre-fix this fails with e.g. (FILL_DATASET, AUTH_ROW): the attack
        // worked in both cases. Post-fix both are NONE.
        assertEquals(
            "R-1301: a hostile app must be offered nothing " +
                "(unlocked case=$unlockedOffer, locked case=$lockedOffer)",
            Offer.NONE to Offer.NONE,
            unlockedOffer to lockedOffer,
        )
    }

    /** Watch the screen for OFFER_WINDOW_MS and record what (if anything)
     *  the framework offered the hostile app. Returns as soon as any row is
     *  seen (pre-fix fail-fast); post-fix polls the whole window. */
    private fun observeOffer(): Offer {
        val datasetLabel = context.getString(
            R.string.autofill_dataset_label, ITEM_TITLE, ITEM_USERNAME
        )
        val unlockLabel = text(R.string.autofill_unlock_action)
        val deadline = System.currentTimeMillis() + OFFER_WINDOW_MS
        while (System.currentTimeMillis() < deadline) {
            composeRule.waitForIdle()
            if (device.findObject(By.textStartsWith(datasetLabel)) != null) {
                return Offer.FILL_DATASET
            }
            if (device.findObject(By.textContains(unlockLabel)) != null) {
                return Offer.AUTH_ROW
            }
            Thread.sleep(300L)
        }
        return Offer.NONE
    }

    /** Close any open autofill picker, then leave the hostile activity so the
     *  next case starts from a clean window stack. */
    private fun dismissAutofillUi() {
        val datasetLabel = context.getString(
            R.string.autofill_dataset_label, ITEM_TITLE, ITEM_USERNAME
        )
        val unlockLabel = text(R.string.autofill_unlock_action)
        var guard = 0
        while (guard < 4 && (
                device.findObject(By.textStartsWith(datasetLabel)) != null ||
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

    /** Real input-pipeline tap at the field's on-screen centre (the framework
     *  only offers autofill on user-initiated focus). */
    private fun tapHostileUsernameField() {
        val field = device.wait(
            Until.findObject(By.desc(HostileFormActivity.USERNAME_FIELD_DESC)), 10_000
        ) ?: throw AssertionError("hostile username field not found")
        val bounds = field.visibleBounds
        device.click(bounds.centerX(), bounds.centerY())
        hideIme()
    }

    /** Hide the IME so it cannot cover the autofill UI being watched. */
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
}
