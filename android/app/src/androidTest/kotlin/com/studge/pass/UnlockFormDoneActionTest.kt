package com.studge.pass

import android.content.Context
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performImeAction
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.text.input.ImeAction
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.studge.pass.autofill.UnlockForm
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * IME Done-action contract of the shared unlock form (13b, founder review
 * 2026-12-24): Done submits only when the password is not empty and no
 * unlock is already running, and it never inserts a line break — the
 * submitted value must equal the typed password exactly, once.
 */
@RunWith(AndroidJUnit4::class)
class UnlockFormDoneActionTest {

    @get:Rule
    val composeRule = createComposeRule()

    private val context: Context = InstrumentationRegistry.getInstrumentation().targetContext

    /** 13 chars — deliberately different from the 15-char field label. */
    private fun testPassword(): String = List(3) { "pw" }.joinToString("-") + "-demo"

    private fun label(): String = context.getString(R.string.master_password)

    private fun showForm(busy: Boolean, calls: MutableList<String>) {
        composeRule.setContent {
            UnlockForm(
                title = "Test auth title",
                body = "Enter the master password",
                busy = busy,
                error = null,
                onUnlock = { calls += it },
                onCancel = {},
            )
        }
    }

    @Test
    fun doneWithEmptyPasswordDoesNotSubmit() {
        val calls = mutableListOf<String>()
        showForm(busy = false, calls)
        composeRule.onNodeWithText(label()).performImeAction()
        composeRule.waitForIdle()
        assertTrue("Done with an empty password must not submit", calls.isEmpty())
    }

    @Test
    fun doneSubmitsExactPasswordOnceWithoutLineBreak() {
        val calls = mutableListOf<String>()
        showForm(busy = false, calls)
        val password = testPassword()
        // The field must declare ImeAction.Done — performImeAction() fires
        // whatever action the node declares, so pin it here.
        val imeAction = composeRule.onNodeWithText(label()).fetchSemanticsNode()
            .config.getOrElse(androidx.compose.ui.semantics.SemanticsProperties.ImeAction) { ImeAction.None }
        assertEquals(ImeAction.Done, imeAction)
        composeRule.onNodeWithText(label()).performTextInput(password)
        composeRule.onNodeWithText(label()).performImeAction()
        composeRule.waitForIdle()
        // Exact list equality: a line break would change the submitted
        // value, a double submit would add a second entry.
        assertEquals(listOf(password), calls)
    }

    @Test
    fun doneWhileUnlockRunningDoesNotSubmit() {
        val calls = mutableListOf<String>()
        showForm(busy = true, calls)
        composeRule.onNodeWithText(label()).performTextInput(testPassword())
        composeRule.onNodeWithText(label()).performImeAction()
        composeRule.waitForIdle()
        assertTrue("Done must not submit while an unlock is running", calls.isEmpty())
        composeRule.onNodeWithText(context.getString(R.string.unlock)).assertIsNotEnabled()
    }
}
