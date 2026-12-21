package com.studge.pass.util

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle

/**
 * Clipboard copies marked sensitive and cleared after a timeout
 * (SPEC §12.5, R-1305). The clear only fires if our clip is still the
 * primary clip — the user may have copied something else in the meantime,
 * and we must not wipe their newer clipboard content.
 *
 * "Still ours" is checked by comparing the primary clip's text with what we
 * copied, not by object reference (`primaryClip === clip` is never true:
 * Android parcels the clip through system_server) and not by description
 * extras (found unreliable across the parcel round-trip during M2 testing).
 * Comparing text is safe: if the user copied the identical text elsewhere,
 * clearing it loses nothing.
 *
 * Platform note (Android 14+): clipboard reads are denied to apps without
 * window focus, so the timed clear is skipped while the app is backgrounded
 * — e.g. after the user switched away to paste. Recorded in THREAT_MODEL
 * (R-1305) and PROGRESS; the clear works while Studge holds focus.
 */
object SensitiveClipboard {

    /** Default clear timeout, milliseconds (SPEC §12.5: 30 s). */
    const val DEFAULT_CLEAR_AFTER_MS = 30_000L

    fun copy(
        context: Context,
        label: String,
        text: String,
        clearAfterMs: Long = DEFAULT_CLEAR_AFTER_MS,
        handler: Handler = Handler(Looper.getMainLooper()),
    ) {
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText(label, text)
        clip.description.extras = PersistableBundle().apply {
            putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
        }
        clipboard.setPrimaryClip(clip)
        handler.postDelayed({
            val current = clipboard.primaryClip
            val stillOurs = current != null &&
                current.itemCount > 0 &&
                current.getItemAt(0).text?.toString() == text
            if (stillOurs) {
                clipboard.clearPrimaryClip()
            }
        }, clearAfterMs)
    }
}
