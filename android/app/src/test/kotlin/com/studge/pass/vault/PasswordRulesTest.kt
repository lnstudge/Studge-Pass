package com.studge.pass.vault

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** Pure validation rules for the onboarding master password. */
class PasswordRulesTest {

    /** Patterned, low-entropy test password — never a real credential. */
    private fun testPassword(): String = List(4) { "pw" }.joinToString("-") + "-demo"

    @Test
    fun acceptsLongMatchingPassword() {
        assertNull(PasswordRules.validateNew(testPassword(), testPassword()))
    }

    @Test
    fun rejectsTooShort() {
        assertEquals(
            PasswordRules.Problem.TOO_SHORT,
            PasswordRules.validateNew("短い", "短い"),
        )
    }

    @Test
    fun rejectsMismatch() {
        assertEquals(
            PasswordRules.Problem.MISMATCH,
            PasswordRules.validateNew(testPassword(), testPassword() + "x"),
        )
    }

    @Test
    fun lengthIsCountedInCharacters() {
        // 10 CJK characters pass the length rule (characters, not bytes).
        val tenChars = "あ".repeat(PasswordRules.MIN_LENGTH)
        assertNull(PasswordRules.validateNew(tenChars, tenChars))
    }
}
