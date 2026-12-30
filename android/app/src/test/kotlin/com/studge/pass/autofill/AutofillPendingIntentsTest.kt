package com.studge.pass.autofill

import android.app.PendingIntent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * JVM tests for the A4 PendingIntent factory contract. The flags test is RED
 * against the pre-fix behavior (fixed request codes + FLAG_UPDATE_CURRENT,
 * no FLAG_ONE_SHOT) — that red run is part of the A4 test-first evidence;
 * the fix commit makes it green and adds the request-code uniqueness test.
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
}
