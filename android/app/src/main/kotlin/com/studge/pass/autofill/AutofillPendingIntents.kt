package com.studge.pass.autofill

import android.app.PendingIntent
import android.content.Context
import android.content.Intent

/**
 * PendingIntent factory for the autofill service (work-order step A4).
 *
 * The A4 bug: the service created its auth and save PendingIntents with one
 * FIXED request code per purpose plus FLAG_UPDATE_CURRENT, so a second open
 * request overwrote the first request's extras (origin, field ids, save id)
 * — two open requests could not coexist, and the first request could deliver
 * the second request's data.
 *
 * This commit is a behavior-preserving extraction: the constants below match
 * the previous inline code exactly, so the new tests
 * ([AutofillPendingIntentTest] instrumented, [AutofillPendingIntentsTest]
 * JVM) are RED against this behavior — that red run is the test-first
 * evidence for A4. The fix commit gives every request its own request code
 * and makes the PendingIntents one-shot + immutable.
 */
internal object AutofillPendingIntents {

    const val REQUEST_AUTH = 1001
    const val REQUEST_SAVE = 1002

    /** Matches the previous inline flags exactly (behavior-preserving). */
    const val FLAGS: Int = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT

    fun createAuth(context: Context, intent: Intent): PendingIntent =
        PendingIntent.getActivity(context, REQUEST_AUTH, intent, FLAGS)

    fun createSave(context: Context, intent: Intent): PendingIntent =
        PendingIntent.getActivity(context, REQUEST_SAVE, intent, FLAGS)
}
