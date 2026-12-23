package com.studge.pass.autofill

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * In-process hand-off of save drafts between [StudgeAutofillService] and
 * [SaveConfirmActivity] (13b). The draft (user-typed credentials) travels
 * in memory only — never in Intent extras, never persisted, never logged —
 * keyed by an opaque id in the launch intent.
 *
 * Bounded and expiring: at most [MAX_ENTRIES] drafts, each valid for
 * [TTL_MS] and single-use (`take` removes it). Process death between the
 * save prompt and the confirmation loses the draft; the user can re-submit
 * the form, which is the safe failure mode.
 */
object SaveRequestRegistry {

    private const val MAX_ENTRIES = 4
    private const val TTL_MS = 5 * 60 * 1000L

    private val nextId = AtomicLong(1)
    private val drafts = ConcurrentHashMap<Long, Entry>()

    private data class Entry(val draft: SaveDraft, val createdAtMs: Long)

    fun put(draft: SaveDraft): Long {
        evictExpired()
        while (drafts.size >= MAX_ENTRIES) {
            val oldest = drafts.entries.minByOrNull { it.value.createdAtMs }?.key
                ?: break
            drafts.remove(oldest)
        }
        val id = nextId.getAndIncrement()
        drafts[id] = Entry(draft, System.currentTimeMillis())
        return id
    }

    /** Peek without consuming (the confirmation UI re-reads on recomposition). */
    fun peek(id: Long): SaveDraft? = drafts[id]
        ?.takeIf { System.currentTimeMillis() - it.createdAtMs < TTL_MS }
        ?.draft

    /** Consume the draft (on save or discard); null when absent/expired. */
    fun take(id: Long): SaveDraft? {
        val entry = drafts.remove(id) ?: return null
        return if (System.currentTimeMillis() - entry.createdAtMs < TTL_MS) {
            entry.draft
        } else {
            null
        }
    }

    private fun evictExpired() {
        val now = System.currentTimeMillis()
        drafts.entries.removeIf { now - it.value.createdAtMs >= TTL_MS }
    }
}
