package com.studge.pass.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for the A1 save-reminder hand-off (work order 2027-01-02):
 * the confirmation screen marks its draft as opened, and the ~3 s watchdog
 * reminds only when the draft is still valid and was never opened.
 *
 * Written before the implementation (test-first): every test below failed
 * to compile against the pre-A1 registry (no markOpened / isOpened /
 * firstPendingUnopened / needsReminder).
 */
class SaveRequestRegistryTest {

    /** The registry is a process-wide singleton: isolate every test. */
    @Before
    fun resetRegistry() {
        SaveRequestRegistry.resetForTest()
    }

    private fun draft(user: String = "user@example.com") = SaveDraft(
        title = "Example",
        username = user,
        password = "pw-pw-pw-demo",
        originUrl = "https://example.com/",
    )

    @Test
    fun freshDraftIsNotOpened() {
        val id = SaveRequestRegistry.put(draft())
        assertFalse(SaveRequestRegistry.isOpened(id))
    }

    @Test
    fun markOpenedIsVisibleAndIdempotent() {
        val id = SaveRequestRegistry.put(draft())
        SaveRequestRegistry.markOpened(id)
        assertTrue(SaveRequestRegistry.isOpened(id))
        SaveRequestRegistry.markOpened(id)
        assertTrue(SaveRequestRegistry.isOpened(id))
        // Marking does not consume the draft: the confirmation UI still reads it.
        assertEquals(draft().username, SaveRequestRegistry.peek(id)?.username)
    }

    @Test
    fun markOpenedOnUnknownIdIsHarmless() {
        SaveRequestRegistry.markOpened(999_999L)
        assertFalse(SaveRequestRegistry.isOpened(999_999L))
    }

    @Test
    fun takenDraftIsNoLongerOpenedOrPending() {
        val id = SaveRequestRegistry.put(draft())
        SaveRequestRegistry.markOpened(id)
        SaveRequestRegistry.take(id)
        assertFalse(SaveRequestRegistry.isOpened(id))
        assertNull(SaveRequestRegistry.firstPendingUnopened())
    }

    @Test
    fun pendingUnopenedSkipsOpenedDrafts() {
        val openedId = SaveRequestRegistry.put(draft("a@example.com"))
        val freshId = SaveRequestRegistry.put(draft("b@example.com"))
        SaveRequestRegistry.markOpened(openedId)
        assertEquals(freshId, SaveRequestRegistry.firstPendingUnopened())
    }

    @Test
    fun pendingUnopenedReturnsNullWhenAllOpened() {
        val id = SaveRequestRegistry.put(draft())
        SaveRequestRegistry.markOpened(id)
        assertNull(SaveRequestRegistry.firstPendingUnopened())
    }

    @Test
    fun pendingUnopenedSkipsExpiredDrafts() {
        val now = 1_000_000L
        val id = SaveRequestRegistry.put(draft(), nowMs = now)
        // 5-minute TTL: still valid just before, gone just after.
        assertEquals(id, SaveRequestRegistry.firstPendingUnopened(nowMs = now + 299_000L))
        assertNull(SaveRequestRegistry.firstPendingUnopened(nowMs = now + 301_000L))
        assertNull(SaveRequestRegistry.peek(id, nowMs = now + 301_000L))
    }

    @Test
    fun needsReminderOnlyWhenUnopenedAndStillValid() {
        assertTrue(needsReminder(draftOpened = false, draftStillValid = true))
        assertFalse(needsReminder(draftOpened = true, draftStillValid = true))
        assertFalse(needsReminder(draftOpened = false, draftStillValid = false))
        assertFalse(needsReminder(draftOpened = true, draftStillValid = false))
    }
}
