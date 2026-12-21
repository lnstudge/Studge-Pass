package com.studge.pass

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.printToString
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * End-to-end smoke test on the emulator (x86_64 ABI): onboarding creates a
 * real account through the native core, the Secret Key is revealed, the vault
 * unlocks after a lock, all through the real UniFFI bindings and .so.
 *
 * Run against a fresh app state:
 *   adb shell pm clear com.studge.pass
 *   .\gradlew.bat connectedDebugAndroidTest
 *
 * The test password is built at run time; no credential literal exists in
 * this file. The emulator has no biometric enrolled, so the unlock guard is
 * AuthKind.NONE and no system prompt appears (see SecretsStore).
 */
@RunWith(AndroidJUnit4::class)
class OnboardingUnlockSmokeTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    /** Patterned, low-entropy test password — never a real credential. */
    private fun testPassword(): String = List(4) { "pw" }.joinToString("-") + "-demo"

    private fun text(id: Int): String = context.getString(id)

    /**
     * Wait until the node carrying string [id] exists. Uses only stable APIs
     * (positional waitUntil timeout + onNodeWithText/assertExists) so the test
     * compiles across Compose BOM versions.
     */
    private fun waitForText(id: Int, timeoutMillis: Long) {
        try {
            composeRule.waitUntil(timeoutMillis) {
                runCatching { composeRule.onNodeWithText(text(id)).assertExists() }.isSuccess
            }
        } catch (e: Throwable) {
            // Diagnostics for emulator runs: the semantics tree lands in the
            // JUnit XML system-out, which survives the post-run app uninstall.
            println("UI dump while waiting for '${text(id)}':")
            println(composeRule.onRoot().printToString(maxDepth = 40))
            throw e
        }
    }

    @Test
    fun onboardingLockUnlockRoundTrip() {
        // 1. Fresh state shows the onboarding form.
        composeRule.onNodeWithText(text(R.string.onboarding_title)).assertIsDisplayed()

        // 2. Create the account (Argon2id runs in the native core; allow time).
        composeRule.onNodeWithText(text(R.string.master_password)).performTextInput(testPassword())
        composeRule.onNodeWithText(text(R.string.confirm_password)).performTextInput(testPassword())
        composeRule.onNodeWithText(text(R.string.create_vault)).performClick()

        waitForText(R.string.secret_key_title, 120_000)
        composeRule.onNodeWithText(text(R.string.secret_key_title)).assertIsDisplayed()

        // 3. Confirm the Secret Key was saved and finish onboarding.
        composeRule.onNodeWithText(text(R.string.secret_key_confirmed)).performClick()
        composeRule.onNodeWithText(text(R.string.finish_onboarding)).performClick()

        waitForText(R.string.vault_empty_title, 60_000)
        composeRule.onNodeWithText(text(R.string.vault_empty_title)).assertIsDisplayed()

        // 4. Lock from settings.
        composeRule.onNodeWithText(text(R.string.nav_settings)).performClick()
        composeRule.onNodeWithText(text(R.string.settings_title)).assertIsDisplayed()
        composeRule.onNodeWithText(text(R.string.settings_lock)).performClick()

        // 5. The unlock screen appears; unlock with the same password.
        waitForText(R.string.unlock_title, 30_000)
        composeRule.onNodeWithText(text(R.string.master_password)).performTextInput(testPassword())
        composeRule.onNodeWithText(text(R.string.unlock)).performClick()

        waitForText(R.string.vault_empty_title, 120_000)
        composeRule.onNodeWithText(text(R.string.vault_empty_title)).assertIsDisplayed()
    }
}
