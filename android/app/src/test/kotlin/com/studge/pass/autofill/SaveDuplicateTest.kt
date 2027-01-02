package com.studge.pass.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * A3 (work order 2027-01-02): unit tests for the pure duplicate decision
 * [decideSaveDuplicate]. Written before the implementation (test-first):
 * the first run failed to compile — [decideSaveDuplicate],
 * [SavedLoginCandidate] and [SaveDuplicateCheck] did not exist yet.
 */
class SaveDuplicateTest {

    private fun candidate(
        id: String,
        username: String,
        password: String?,
        title: String = "Example",
    ) = SavedLoginCandidate(itemId = id, title = title, username = username, password = password)

    @Test
    fun noCandidatesMeansNoLoginForOrigin() {
        assertEquals(
            SaveDuplicateCheck.NoLoginForOrigin,
            decideSaveDuplicate("user@example.com", "pw", emptyList()),
        )
    }

    @Test
    fun otherUsernamesOnlyEvenWithSamePassword() {
        // A password match alone is NOT a duplicate: the username differs.
        assertEquals(
            SaveDuplicateCheck.OtherUsernamesOnly,
            decideSaveDuplicate(
                "user@example.com", "pw",
                listOf(candidate("aa", "other@example.com", "pw")),
            ),
        )
    }

    @Test
    fun sameUsernameSamePasswordIsAlreadySaved() {
        val result = decideSaveDuplicate(
            "user@example.com", "pw",
            listOf(candidate("aa", "user@example.com", "pw")),
        )
        assertEquals(SaveDuplicateCheck.AlreadySaved("aa"), result)
    }

    @Test
    fun sameUsernameDifferentPasswordOffersChoice() {
        val result = decideSaveDuplicate(
            "user@example.com", "new-pw",
            listOf(candidate("aa", "user@example.com", "old-pw", title = "Bank")),
        )
        assertEquals(SaveDuplicateCheck.SameUsernameOtherPassword("aa", "Bank"), result)
    }

    @Test
    fun unreadablePasswordIsNotAFalseAlreadySaved() {
        // Reveal failed: we cannot prove the duplicate, so the user gets the
        // choice — never a false "Already saved" and never a silent add.
        val result = decideSaveDuplicate(
            "user@example.com", "pw",
            listOf(candidate("aa", "user@example.com", null)),
        )
        assertTrue(result is SaveDuplicateCheck.SameUsernameOtherPassword)
    }

    @Test
    fun secondSameUsernameCandidateCanBeTheMatch() {
        val result = decideSaveDuplicate(
            "user@example.com", "pw",
            listOf(
                candidate("aa", "user@example.com", "other-pw"),
                candidate("bb", "user@example.com", "pw"),
            ),
        )
        assertEquals(SaveDuplicateCheck.AlreadySaved("bb"), result)
    }

    @Test
    fun pureDecisionNeverReturnsCheckFailed() {
        // CheckFailed is produced only by the bridge (lock/FFI error); the
        // pure decision must never invent it — the UI fails closed only on
        // a real check failure.
        val result = decideSaveDuplicate(
            "user@example.com", "pw",
            listOf(candidate("aa", "user@example.com", "pw")),
        )
        assertTrue(result !is SaveDuplicateCheck.CheckFailed)
    }
}
