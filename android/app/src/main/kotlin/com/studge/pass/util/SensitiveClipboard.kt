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
            if (clipboard.primaryClip === clip) {
                clipboard.clearPrimaryClip()
            }
        }, clearAfterMs)
    }
}
