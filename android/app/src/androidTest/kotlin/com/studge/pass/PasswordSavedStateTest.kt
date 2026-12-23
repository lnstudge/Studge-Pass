package com.studge.pass

import android.content.Context
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.text.AnnotatedString
import androidx.fragment.app.FragmentActivity
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.studge.pass.autofill.AutofillAuthActivity
import com.studge.pass.ui.BiometricGate
import com.studge.pass.vault.AndroidVaultRepository
import com.studge.pass.vault.AuthKind
import com.studge.pass.vault.SecretsStore
import com.studge.pass.vault.SharedVaultSession
import com.studge.pass.vault.StoreFile
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assume
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Proves the master password is never kept in Android's saved screen state
 * (13b, founder review 2026-12-24). After typing a password, recreating the
 * activity must leave the field EMPTY and the Unlock button disabled. With
 * the old rememberSaveable the value survived recreation; plain remember
 * plus the on-stop clear must not. Covers the onboarding form, the app
 * unlock screen and the autofill unlock form.
 */
@RunWith(AndroidJUnit4::class)
class PasswordSavedStateTest {

    @get:Rule
    val composeRule = createComposeRule()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context = instrumentation.targetContext

    /** 13 chars — deliberately different from the 15-char field label. */
    private fun testPassword(): String = List(3) { "pw" }.joinToString("-") + "-demo"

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

    private fun createAccountAndLock() {
        val gate = BiometricGate(gateActivity!!)
        val repo = AndroidVaultRepository(context, gate)
        runBlocking {
            val secrets = repo.createAccount(testPassword())
            repo.persistAccount(secrets)
            repo.lock()
        }
    }

    /** The editable text of the field matched by [label] — the field node
     *  itself, never the separate label TextView. Password fields report
     *  the VISUALLY TRANSFORMED text (bullets) through semantics, so
     *  callers compare LENGTHS, never content. */
    private fun editableText(label: String): String {
        val node = composeRule.onNodeWithText(label).fetchSemanticsNode()
        return node.config
            .getOrElse(SemanticsProperties.EditableText) { AnnotatedString("") }
            .text
    }

    /** Sanity check that typing landed: the field shows exactly as many
     *  characters as were typed (13, deliberately not the 15-char label). */
    private fun assertTypedLength(label: String) {
        assertEquals(
            "typed input did not land in the field (length check; content is masked)",
            testPassword().length,
            editableText(label).length,
        )
    }

    private fun waitForEditableText(label: String, expected: String, timeoutMillis: Long = 10_000) {
        composeRule.waitUntil(timeoutMillis) {
            runCatching { editableText(label) == expected }.getOrDefault(false)
        }
    }

    @Test
    fun onboardingFieldsAreEmptyAfterRecreate() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val passwordLabel = context.getString(R.string.master_password)
            val confirmLabel = context.getString(R.string.confirm_password)
            composeRule.onNodeWithText(passwordLabel).performTextInput(testPassword())
            composeRule.onNodeWithText(confirmLabel).performTextInput(testPassword())
            composeRule.waitForIdle()
            assertTypedLength(passwordLabel)
            scenario.recreate()
            waitForEditableText(passwordLabel, "")
            waitForEditableText(confirmLabel, "")
        }
    }

    @Test
    fun unlockScreenFieldIsEmptyAfterRecreate() {
        createAccountAndLock()
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val label = context.getString(R.string.master_password)
            composeRule.onNodeWithText(label).performTextInput(testPassword())
            composeRule.waitForIdle()
            assertTypedLength(label)
            scenario.recreate()
            waitForEditableText(label, "")
            composeRule.onNodeWithText(context.getString(R.string.unlock)).assertIsNotEnabled()
        }
    }

    @Test
    fun autofillAuthFormFieldIsEmptyAfterRecreate() {
        ActivityScenario.launch(AutofillAuthActivity::class.java).use { scenario ->
            val label = context.getString(R.string.master_password)
            composeRule.onNodeWithText(label).performTextInput(testPassword())
            composeRule.waitForIdle()
            assertTypedLength(label)
            scenario.recreate()
            waitForEditableText(label, "")
            composeRule.onNodeWithText(context.getString(R.string.unlock)).assertIsNotEnabled()
        }
    }
}
