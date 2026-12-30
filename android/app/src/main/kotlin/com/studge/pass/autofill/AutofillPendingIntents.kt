package com.studge.pass.autofill

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import java.util.concurrent.atomic.AtomicInteger

/**
 * PendingIntent factory for the autofill service (work-order step A4, fixed).
 *
 * The A4 bug (fixed here): the service created its auth and save
 * PendingIntents with one FIXED request code per purpose plus
 * FLAG_UPDATE_CURRENT, so a second open request overwrote the first
 * request's extras (origin, field ids, save id) — two open requests could
 * not coexist, and the first request could deliver the second request's
 * data.
 *
 * The fix: every request allocates its OWN request code from a monotonic
 * allocator (starting at 2000; 1001-1003 stay reserved for the fixed-code
 * intents elsewhere in the app) and every PendingIntent is one-shot +
 * immutable with no FLAG_UPDATE_CURRENT, so no later request can overwrite
 * an earlier one's extras and a sent PendingIntent cannot be replayed.
 */
internal object AutofillPendingIntents {

    /** 1001-1003 are used by fixed-code intents elsewhere; start above them. */
    private const val FIRST_REQUEST_CODE = 2000

    private val nextRequestCode = AtomicInteger(FIRST_REQUEST_CODE)

    /** One-shot + immutable; deliberately no FLAG_UPDATE_CURRENT (A4). */
    const val FLAGS: Int = PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_IMMUTABLE

    /** Fresh request code per call; pure JVM (no Android dependency) for unit tests. */
    internal fun allocateRequestCode(): Int = nextRequestCode.getAndIncrement()

    fun createAuth(context: Context, intent: Intent): PendingIntent =
        PendingIntent.getActivity(context, allocateRequestCode(), intent, FLAGS)

    fun createSave(context: Context, intent: Intent): PendingIntent =
        PendingIntent.getActivity(context, allocateRequestCode(), intent, FLAGS)
}
