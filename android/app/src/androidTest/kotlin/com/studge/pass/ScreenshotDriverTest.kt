package com.studge.pass

import android.content.res.Configuration
import android.graphics.Bitmap
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Docs screenshot driver (not a correctness test): walks the M1 flow and the
 * M2 vault flows, writing a PNG of each screen to the app-specific external
 * files dir. M1 shots land in `screenshots/`, M2 shots in `screenshots/m2/`;
 * the host pulls them into docs/screenshots/phase-13a/ and
 * docs/screenshots/phase-13a-m2/ respectively.
 *
 * FLAG_SECURE blocks capture by design (R-1303), so this only runs against a
 * debug build started with -PscreenshotMode=true; on any other build a JUnit
 * assumption skips it (reported as skipped with the reason, never as a
 * failure). Release builds hard-code ALLOW_SCREENSHOTS=false and can never
 * opt in.
 *
 * Run from the repo root (emulator booted, day mode for light shots):
 *   .\gradlew.bat -PscreenshotMode=true assembleDebug assembleDebugAndroidTest
 *   adb install -r app/build/outputs/apk/debug/app-debug.apk
 *   adb install -r app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
 *   adb shell pm clear com.studge.pass
 *   adb shell cmd uimode night no
 *   adb shell am instrument -w -e class com.studge.pass.ScreenshotDriverTest \
 *       com.studge.pass.test/androidx.test.runner.AndroidJUnitRunner
 *   adb pull /sdcard/Android/data/com.studge.pass/files/screenshots \
 *       docs/screenshots/phase-13a
 * Repeat with `cmd uimode night yes` for the dark variants; the file suffix
 * follows the system uiMode, so both runs can share one directory.
 *
 * The account created here is a throwaway emulator account (test password,
 * wiped by `pm clear`); the Secret Key visible in 02-secret-reveal.png
 * belongs to it and is not a real credential.
 */
@RunWith(AndroidJUnit4::class)
class ScreenshotDriverTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    private fun testPassword(): String = List(4) { "pw" }.joinToString("-") + "-demo"

    private fun testTotpSecret(): String =
        listOf("JBSW", "Y3DP", "EHPK", "3PXP").joinToString("")

    private fun text(id: Int): String = context.getString(id)

    private fun isNight(): Boolean =
        context.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK ==
            Configuration.UI_MODE_NIGHT_YES

    private fun waitForText(id: Int, timeoutMillis: Long) {
        composeRule.waitUntil(timeoutMillis) {
            runCatching { composeRule.onNodeWithText(text(id)).assertExists() }.isSuccess
        }
    }

    private fun waitForTextStr(value: String, timeoutMillis: Long) {
        composeRule.waitUntil(timeoutMillis) {
            runCatching {
                composeRule.onNodeWithText(value, substring = true).assertExists()
            }.isSuccess
        }
    }

    private fun capture(name: String, subdir: String = "") {
        composeRule.waitForIdle()
        val bitmap = composeRule.onRoot().captureToImage().asAndroidBitmap()
        val base = context.getExternalFilesDir("screenshots")
            ?: error("external files dir unavailable")
        val dir = if (subdir.isEmpty()) base else File(base, subdir)
        dir.mkdirs()
        val suffix = if (isNight()) "-dark" else ""
        File(dir, "$name$suffix.png").outputStream().use { out ->
            check(bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)) {
                "PNG compress failed for $name"
            }
        }
    }

    @Test
    fun captureScreens() {
        // Precondition, not a failure: on secure builds (the default, and
        // release) FLAG_SECURE blocks capture by design (R-1303), so this
        // docs tool only runs in -PscreenshotMode=true debug builds. JUnit
        // reports the assumption as a skip carrying this message; the test
        // fully runs whenever the build allows capture.
        org.junit.Assume.assumeTrue(
            "FLAG_SECURE blocks capture by design; runs in screenshot-mode builds (-PscreenshotMode=true, debug only)",
            com.studge.pass.BuildConfig.ALLOW_SCREENSHOTS,
        )

        // ── M1 screens ──
        // 1. Onboarding form (fresh state).
        composeRule.onNodeWithText(text(R.string.onboarding_title)).assertIsDisplayed()
        capture("01-onboarding")

        // 2. Secret Key reveal after account creation.
        composeRule.onNodeWithText(text(R.string.master_password)).performTextInput(testPassword())
        composeRule.onNodeWithText(text(R.string.confirm_password)).performTextInput(testPassword())
        composeRule.onNodeWithText(text(R.string.create_vault)).performClick()
        waitForText(R.string.secret_key_title, 120_000)
        capture("02-secret-reveal")

        // 3. Empty vault after finishing onboarding.
        composeRule.onNodeWithText(text(R.string.secret_key_confirmed)).performClick()
        composeRule.onNodeWithText(text(R.string.finish_onboarding)).performClick()
        waitForText(R.string.vault_empty_title, 60_000)
        capture("03-vault-empty")

        // 4. Settings.
        composeRule.onNodeWithText(text(R.string.nav_settings)).performClick()
        waitForText(R.string.settings_title, 30_000)
        capture("04-settings")

        // 5. Lock, then the unlock screen.
        composeRule.onNodeWithText(text(R.string.settings_lock)).performClick()
        waitForText(R.string.unlock_title, 30_000)
        capture("05-unlock")

        // ── M2 screens (into the m2/ subdir) ──
        // 6. Unlock, then the editor with a filled login form.
        composeRule.onNodeWithText(text(R.string.master_password)).performTextInput(testPassword())
        composeRule.onNodeWithText(text(R.string.unlock)).performClick()
        waitForText(R.string.vault_empty_title, 120_000)
        composeRule.onNodeWithTag("fab_add").performClick()
        waitForText(R.string.editor_add_title, 30_000)
        composeRule.onNodeWithTag("field_title").performScrollTo().performTextInput("Demo Bank")
        composeRule.onNodeWithTag("field_username").performScrollTo().performTextInput("demo.user")
        composeRule.onNodeWithTag("field_password").performScrollTo().performTextInput(testPassword())
        composeRule.onNodeWithTag("field_totp").performScrollTo().performTextInput(testTotpSecret())
        composeRule.onNodeWithTag("field_url").performScrollTo()
            .performTextInput("https://bank.example/login")
        capture("06-item-editor", subdir = "m2")

        // 7. Save, then the vault list with the item.
        composeRule.onNodeWithTag("editor_save").performScrollTo().performClick()
        waitForTextStr("Demo Bank", 30_000)
        capture("07-vault-list", subdir = "m2")

        // 8. Item detail (masked secrets, TOTP row visible).
        composeRule.onNodeWithText("Demo Bank").performClick()
        waitForText(R.string.item_edit, 30_000)
        capture("08-item-detail", subdir = "m2")

        // 9. Generator with a fresh password.
        composeRule.onNodeWithText(text(R.string.nav_back)).performClick()
        waitForTextStr("Demo Bank", 15_000)
        composeRule.onNodeWithText(text(R.string.nav_generator)).performClick()
        waitForText(R.string.generator_title, 30_000)
        composeRule.onNodeWithTag("generator_generate").performClick()
        composeRule.waitUntil(15_000) {
            runCatching { composeRule.onNodeWithTag("generator_result").assertExists() }.isSuccess
        }
        capture("09-generator", subdir = "m2")

        // 10. Health dashboard.
        composeRule.onNodeWithText(text(R.string.nav_back)).performClick()
        waitForTextStr("Demo Bank", 15_000)
        composeRule.onNodeWithText(text(R.string.nav_health)).performClick()
        waitForText(R.string.health_title, 30_000)
        capture("10-health", subdir = "m2")

        // 11. Settings with the auto-lock section.
        composeRule.onNodeWithText(text(R.string.nav_back)).performClick()
        waitForTextStr("Demo Bank", 15_000)
        composeRule.onNodeWithText(text(R.string.nav_settings)).performClick()
        waitForText(R.string.settings_title, 30_000)
        capture("11-settings", subdir = "m2")
    }
}
