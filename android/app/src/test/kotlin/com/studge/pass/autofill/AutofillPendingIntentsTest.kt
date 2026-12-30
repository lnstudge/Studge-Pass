package com.studge.pass.autofill

import android.app.PendingIntent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * JVM tests for the A4 PendingIntent factory contract (fixed behavior):
 * one-shot + immutable flags, no FLAG_UPDATE_CURRENT, and a unique request
 * code per request so two open requests can never overwrite each other.
 */
class AutofillPendingIntentsTest {

    @Test
    fun flagsAreOneShotAndImmutableAndNotUpdateCurrent() {
        // A4: every request's PendingIntent must be one-shot and immutable,
        // and must NOT use FLAG_UPDATE_CURRENT (the overwrite primitive).
        assertTrue(
            "FLAG_ONE_SHOT required (A4)",
            AutofillPendingIntents.FLAGS and PendingIntent.FLAG_ONE_SHOT != 0,
        )
        assertTrue(
            "FLAG_IMMUTABLE required (A4)",
            AutofillPendingIntents.FLAGS and PendingIntent.FLAG_IMMUTABLE != 0,
        )
        assertEquals(
            "FLAG_UPDATE_CURRENT must be gone (A4)",
            0,
            AutofillPendingIntents.FLAGS and PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }

    @Test
    fun requestCodesAreUniqueAndMonotonicPerRequest() {
        // A4: two open requests must never share a request code, otherwise
        // the later PendingIntent would overwrite the earlier one's extras.
        val first = AutofillPendingIntents.allocateRequestCode()
        val second = AutofillPendingIntents.allocateRequestCode()
        assertTrue("each request needs its own request code (A4)", first != second)
        assertTrue("request codes increase monotonically", second > first)
    }
}
