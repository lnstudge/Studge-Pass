package com.studge.pass

import android.app.Activity
import android.os.Bundle

/**
 * DEBUG-ONLY probe activity for [AutofillPendingIntentTest] (work-order A4).
 * Debug source set only, not exported; release builds never contain it.
 *
 * Records the marker extra of the intent that actually launched it, so the
 * instrumented test can prove which request's data a sent PendingIntent
 * delivers — the exact A4 question (a second open request must not overwrite
 * the first request's extras). Test only; no production code references this.
 */
class PendingIntentProbeActivity : Activity() {

    companion object {
        const val EXTRA_MARKER = "com.studge.pass.debug.extra.PROBE_MARKER"

        @Volatile
        var lastMarker: String? = null
            private set

        @Volatile
        var launchCount: Int = 0
            private set

        fun reset() {
            lastMarker = null
            launchCount = 0
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        lastMarker = intent.getStringExtra(EXTRA_MARKER)
        launchCount += 1
    }
}
