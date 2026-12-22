package com.studge.pass.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Unit tests for the pure autofill decision logic (13b). Every branch of
 * [decideFill] and [decideSave] is covered here on the JVM; the framework
 * wiring is covered by the instrumented smoke test.
 */
class FillDecisionTest {

    private val loginMatch = FillMatch(
        itemId = "aa".repeat(16),
        kind = LOGIN_KIND,
        title = "Example",
        username = "user@example.com",
    )

    private val noteMatch = FillMatch(
        itemId = "bb".repeat(16),
        kind = "secure_note",
        title = "Note",
        username = "",
    )

    @Test
    fun noOriginFailsClosedEvenWhenUnlockedWithMatches() {
        val decision = decideFill(
            hasWebOrigin = false,
            scheme = null,
            domain = null,
            isUnlocked = true,
            matches = listOf(loginMatch),
        )
        assertEquals(FillDecision.NoOrigin, decision)
    }

    @Test
    fun emptySchemeOrDomainFailsClosed() {
        assertEquals(
            FillDecision.NoOrigin,
            decideFill(true, "", "example.com", true, listOf(loginMatch)),
        )
        assertEquals(
            FillDecision.NoOrigin,
            decideFill(true, "https", "", true, listOf(loginMatch)),
        )
        assertEquals(
            FillDecision.NoOrigin,
            decideFill(true, null, "example.com", true, listOf(loginMatch)),
        )
    }

    @Test
    fun lockedVaultRequiresAuthEvenWithMatches() {
        val decision = decideFill(
            hasWebOrigin = true,
            scheme = "https",
            domain = "example.com",
            isUnlocked = false,
            matches = listOf(loginMatch),
        )
        assertEquals(FillDecision.AuthRequired, decision)
    }

    @Test
    fun unlockedWithoutMatchesOffersNothing() {
        val decision = decideFill(true, "https", "example.com", true, emptyList())
        assertEquals(FillDecision.NoMatches, decision)
    }

    @Test
    fun nonLoginKindsAreNotFillable() {
        val decision = decideFill(true, "https", "example.com", true, listOf(noteMatch))
        assertEquals(FillDecision.NoMatches, decision)
    }

    @Test
    fun unlockedWithLoginMatchesFillsWithLowercasedOrigin() {
        val decision = decideFill(
            hasWebOrigin = true,
            scheme = "HTTPS",
            domain = "Example.COM",
            isUnlocked = true,
            matches = listOf(loginMatch, noteMatch),
        )
        val fill = decision as FillDecision.Fill
        assertEquals("https://example.com/", fill.origin.toUrl())
        assertEquals(listOf(loginMatch), fill.matches)
    }

    @Test
    fun matchesAreCappedAtMaxFillMatches() {
        val many = (1..MAX_FILL_MATCHES + 3).map {
            loginMatch.copy(itemId = "%032x".format(it), title = "Item $it")
        }
        val decision = decideFill(true, "https", "example.com", true, many)
        val fill = decision as FillDecision.Fill
        assertEquals(MAX_FILL_MATCHES, fill.matches.size)
    }

    @Test
    fun saveRequiresBothCredentialFields() {
        assertEquals(SaveDecision.NothingToSave, decideSave(null))
        assertEquals(
            SaveDecision.NothingToSave,
            decideSave(SaveDraft("t", "", "pw", null)),
        )
        assertEquals(
            SaveDecision.NothingToSave,
            decideSave(SaveDraft("t", "user", "", null)),
        )
        val draft = SaveDraft("example.com", "user", "pw", "https://example.com/")
        assertEquals(SaveDecision.Confirm(draft), decideSave(draft))
    }

    @Test
    fun pageOriginReconstructsSchemeBoundUrl() {
        assertEquals("http://10.0.2.2:8000/", PageOrigin("http", "10.0.2.2:8000").toUrl())
        assertEquals("https://example.com/", PageOrigin("https", "example.com").toUrl())
    }

    @Test
    fun registryHandsOffDraftsSingleUseAndBounded() {
        val draft = SaveDraft("example.com", "user", "pw", "https://example.com/")
        val id = SaveRequestRegistry.put(draft)
        assertEquals(draft, SaveRequestRegistry.peek(id))
        assertEquals(draft, SaveRequestRegistry.take(id))
        // Single-use: a second take finds nothing.
        assertNull(SaveRequestRegistry.take(id))
        assertNull(SaveRequestRegistry.peek(id))
    }

    @Test
    fun registryEvictsOldestBeyondMaxEntries() {
        val ids = (1..5).map {
            SaveRequestRegistry.put(SaveDraft("site$it", "user$it", "pw$it", null))
        }
        // MAX_ENTRIES is 4: the first put must have been evicted.
        assertNull(SaveRequestRegistry.peek(ids.first()))
        assertTrue(SaveRequestRegistry.peek(ids.last()) != null)
        // Clean up so other tests see an empty registry.
        ids.forEach { SaveRequestRegistry.take(it) }
    }

    @Test
    fun fillableMatchesFiltersKindAndCaps() {
        assertEquals(emptyList<FillMatch>(), fillableMatches(listOf(noteMatch)))
        assertEquals(listOf(loginMatch), fillableMatches(listOf(loginMatch, noteMatch)))
        val many = (1..MAX_FILL_MATCHES + 3).map {
            loginMatch.copy(itemId = "%032x".format(it), title = "Item $it")
        }
        assertEquals(MAX_FILL_MATCHES, fillableMatches(many).size)
    }

    @Test
    fun originUrlValidationFailsClosed() {
        assertTrue(isAllowedOriginUrl("https://example.com/"))
        assertTrue(isAllowedOriginUrl("http://10.0.2.2:8000/"))
        assertTrue(isAllowedOriginUrl("HTTPS://example.com/"))
        assertNullOrigin("ftp://example.com/")
        assertNullOrigin("javascript://example.com/")
        assertNullOrigin("example.com")
        assertNullOrigin("https://")
        assertNullOrigin(null)
        assertNullOrigin("")
    }

    private fun assertNullOrigin(url: String?) {
        org.junit.Assert.assertFalse("expected rejected origin: $url", isAllowedOriginUrl(url))
    }
}
