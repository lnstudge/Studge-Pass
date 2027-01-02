package com.studge.pass

import android.content.Intent
import android.os.ParcelFileDescriptor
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
import androidx.test.uiautomator.BySelector
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.UiObject2
import com.studge.pass.autofill.SaveConfirmActivity
import com.studge.pass.autofill.SaveDraft
import com.studge.pass.autofill.SaveRequestRegistry
import com.studge.pass.ui.AutoLockConfig
import com.studge.pass.ui.AutoLockPrefs
import com.studge.pass.vault.SharedVaultSession
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * A3 (work order 2027-01-02): the save confirmation must not add duplicates.
 * One pre-existing login ("Dup One", added through the app UI) for one
 * origin, then three save drafts against it, in this order:
 *
 *  1. same username + same password    -> "Already saved", nothing added.
 *  2. same username + another password -> "Update password" adds nothing,
 *                                         the stored password really
 *                                         changes and the other fields
 *                                         are preserved (normal edit,
 *                                         verified by revealField).
 *  3. same username + another password -> "Save as new" adds exactly one.
 *
 * ORDER MATTERS: [decideSaveDuplicate] answers
 * SameUsernameOtherPassword with `sameUser.first()` when several saved
 * logins share the username, and item order is not promised — so every
 * case must see exactly ONE candidate for the origin. Running the update
 * before the save-as-new keeps that true (after case 3 two items share
 * the origin, which is why it comes last).
 *
 * The drafts are handed to [SaveConfirmActivity] through the same
 * in-process [SaveRequestRegistry] the autofill service uses, and the
 * activity is launched with the same intent extra the service's
 * PendingIntent carries — so the test exercises the real activity, real
 * registry, real bridge (core matchesForUrl + revealField) and real
 * repository. The browser-driven save flow itself (system dialog ->
 * activity launch) is covered by SaveConfirmDirectOpenTest; driving it
 * here too would only add autofill-picker flakiness, because the picker
 * appears precisely when the origin has a matching item.
 *
 * HARNESS NOTES (13b lessons, see AutofillFlowsSmokeTest):
 *  - the Compose rule replaces the recomposer with a virtual test clock
 *    that only advances when the rule is called — every wait that targets
 *    OUR Compose UI pumps the clock with composeRule.waitForIdle()
 *    inside the poll (bare UiDevice polls read a frozen a11y tree);
 *  - composeRule.onAllNodesWithText only sees MainActivity's semantics
 *    tree, and that tree stays queryable while another activity covers
 *    it — so "the confirmation activity finished" is read from
 *    `dumpsys activity activities` (the ResumedActivity lines; the
 *    label differs by Android version), not from Compose;
 *  - executeShellCommand runs binaries only (dumpsys works, the
 *    uiautomator script does not); FLAG_SECURE blocks screencap of
 *    SaveConfirmActivity, so timeouts dump the a11y hierarchy in-process.
 *
 * Run against a fresh app state:
 *   adb shell pm clear com.studge.pass
 *   .\\gradlew.bat connectedDebugAndroidTest \
 *     -Pandroid.testInstrumentationRunnerArguments.class=com.studge.pass.SaveDuplicateFlowTest
 */
@RunWith(AndroidJUnit4::class)
class SaveDuplicateFlowTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val device = UiDevice.getInstance(instrumentation)

    private fun testPassword(): String = List(3) { "pw" }.joinToString("-") + "-demo"
    private fun otherPassword(): String = List(3) { "qw" }.joinToString("-") + "-demo"
    private fun thirdPassword(): String = List(3) { "zx" }.joinToString("-") + "-demo"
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

    /**
     * Wait until MainActivity is the resumed activity again — i.e. the
     * confirmation activity really finished (its finish() happens only
     * after the save/update coroutine completed, so this is also the
     * signal that the vault mutation is done).
     *
     * The dumpsys label differs by Android version ("mResumedActivity:"
     * on older releases, "ResumedActivity:" / "topResumedActivity=" on
     * Android 12+), so match the common substring; a line that names
     * SaveConfirmActivity never counts.
     */
    private fun waitForMainResumed(timeoutMillis: Long) {
        val deadline = System.currentTimeMillis() + timeoutMillis
        var last = ""
        while (System.currentTimeMillis() < deadline) {
            val resumed = shell("dumpsys activity activities")
            last = resumed.lineSequence()
                .filter { it.contains("ResumedActivity") }
                .joinToString(" | ")
            if (resumed.lineSequence().any {
                    it.contains("ResumedActivity") &&
                        it.contains("MainActivity") &&
                        !it.contains("SaveConfirmActivity")
                }
            ) {
                return
            }
            Thread.sleep(400L)
        }
        throw AssertionError("MainActivity did not resume within ${timeoutMillis}ms; resumed lines: $last")
    }

    private fun itemCount(): Int =
        SharedVaultSession.current()?.status()?.itemCount?.toInt() ?: -1

    /** Add one login through the app UI (the way a real user would). */
    private fun addItemViaUi(title: String, username: String, password: String, url: String) {
        composeRule.onNodeWithTag("fab_add").performClick()
        waitForTextStr(text(R.string.editor_add_title), 30_000)
        composeRule.onNodeWithTag("field_title").performScrollTo().performTextInput(title)
        composeRule.onNodeWithTag("field_username").performScrollTo().performTextInput(username)
        composeRule.onNodeWithTag("field_password").performScrollTo().performTextInput(password)
        composeRule.onNodeWithTag("field_url").performScrollTo().performTextInput(url)
        composeRule.onNodeWithTag("editor_save").performScrollTo().performClick()
        waitForTextStr(title, 30_000)
    }

    /**
     * Hand a draft to the confirmation activity exactly like the service
     * does: registry put + launch intent with the save-id extra.
     */
    private fun launchSaveConfirm(draft: SaveDraft) {
        val id = SaveRequestRegistry.put(draft)
        context.startActivity(
            Intent(context, SaveConfirmActivity::class.java)
                .putExtra(SaveConfirmActivity.EXTRA_SAVE_ID, id)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
    }

    private fun draft(password: String, origin: String) = SaveDraft(
        title = "dup.example",
        username = "dup@example.com",
        password = password,
        originUrl = origin,
    )

    @Test
    fun saveConfirmationNeverAddsDuplicates() {
        // Test environment: generous auto-lock grace so a slow emulator
        // cannot lock the vault mid-flow (policy covered by its own tests).
        AutoLockPrefs.write(context, AutoLockConfig(idleTimeoutMinutes = 30, backgroundGraceSeconds = 300))
        val origin = "https://dup.example/"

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

        // ── The pre-existing login for this origin ──
        addItemViaUi("Dup One", "dup@example.com", testPassword(), origin)

        // ── Case 1: same username + same password -> Already saved ──
        val before1 = itemCount()
        launchSaveConfirm(draft(testPassword(), origin))
        waitForCompose(By.textContains(text(R.string.save_already_title)), 25_000, "already-saved screen")
        waitForCompose(By.text(text(R.string.save_already_done)), 10_000, "done button").click()
        waitForMainResumed(30_000)
        assertEquals("already-saved must add nothing", before1, itemCount())

        // ── Case 2: same username + other password -> Update password ──
        val before2 = itemCount()
        launchSaveConfirm(draft(thirdPassword(), origin))
        waitForCompose(By.textContains(text(R.string.save_update_title)), 25_000, "update-or-new screen")
        waitForCompose(By.text(text(R.string.save_update_action)), 10_000, "update button").click()
        waitForMainResumed(30_000)
        assertEquals("update must not add an item", before2, itemCount())
        // The existing item's password really changed and the other
        // fields were preserved (a normal edit, not a replace).
        val client = SharedVaultSession.current()
            ?: throw AssertionError("session gone after update")
        val updated = client.`listItems`().firstOrNull { it.title == "Dup One" }
            ?: throw AssertionError("updated item not found")
        assertEquals(
            "update must replace the stored password",
            thirdPassword(),
            client.`revealField`(updated.id, "password"),
        )
        assertEquals(
            "update must preserve the username",
            "dup@example.com",
            client.`revealField`(updated.id, "username"),
        )

        // ── Case 3: same username + other password -> Save as new ──
        val before3 = itemCount()
        launchSaveConfirm(draft(otherPassword(), origin))
        waitForCompose(By.textContains(text(R.string.save_update_title)), 25_000, "update-or-new screen (case 3)")
        waitForCompose(By.text(text(R.string.save_as_new_action)), 10_000, "save-as-new button").click()
        waitForMainResumed(30_000)
        assertEquals("save-as-new must add exactly one item", before3 + 1, itemCount())
    }
}
