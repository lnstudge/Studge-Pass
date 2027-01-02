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
 * the form, which is the safe failure mode (documented in
 * docs/DECISIONS.md, D-0629).
 *
 * A1 (work order 2027-01-02): every entry also carries an `opened` flag.
 * [SaveConfirmActivity] marks its draft opened the moment it really shows
 * it; the [SaveReminder] watchdog uses the flag to tell "the system never
 * launched the confirmation screen" (early Android 14 can block the
 * background activity start from the browser context) apart from "the user
 * saw it and decided". The flag is memory-only like the draft itself.
 */
object SaveRequestRegistry {

    private const val MAX_ENTRIES = 4
    private const val TTL_MS = 5 * 60 * 1000L

    private val nextId = AtomicLong(1)
    private val drafts = ConcurrentHashMap<Long, Entry>()

    private data class Entry(
        val draft: SaveDraft,
        val createdAtMs: Long,
        val opened: Boolean = false,
    )

    fun put(draft: SaveDraft, nowMs: Long = System.currentTimeMillis()): Long {
        evictExpired(nowMs)
        while (drafts.size >= MAX_ENTRIES) {
            val oldest = drafts.entries.minByOrNull { it.value.createdAtMs }?.key
                ?: break
            drafts.remove(oldest)
        }
        val id = nextId.getAndIncrement()
        drafts[id] = Entry(draft, nowMs)
        return id
    }

    /** Peek without consuming (the confirmation UI re-reads on recomposition). */
    fun peek(id: Long, nowMs: Long = System.currentTimeMillis()): SaveDraft? = drafts[id]
        ?.takeIf { nowMs - it.createdAtMs < TTL_MS }
        ?.draft

    /** Consume the draft (on save or discard); null when absent/expired. */
    fun take(id: Long, nowMs: Long = System.currentTimeMillis()): SaveDraft? {
        val entry = drafts.remove(id) ?: return null
        return if (nowMs - entry.createdAtMs < TTL_MS) {
            entry.draft
        } else {
            null
        }
    }

    /** Mark the draft as opened: the confirmation screen really showed it. */
    fun markOpened(id: Long) {
        drafts.computeIfPresent(id) { _, entry -> entry.copy(opened = true) }
    }

    /** True when the confirmation screen marked this draft as opened. */
    fun isOpened(id: Long): Boolean = drafts[id]?.opened == true

    /**
     * Id of the oldest still-valid draft the confirmation screen never
     * opened, or null. Used by the in-app "login waiting" banner (A1): when
     * the notification permission is missing, the waiting login is shown the
     * next time the app is opened instead.
     */
    fun firstPendingUnopened(nowMs: Long = System.currentTimeMillis()): Long? {
        evictExpired(nowMs)
        return drafts.entries
            .filter { !it.value.opened && nowMs - it.value.createdAtMs < TTL_MS }
            .minByOrNull { it.value.createdAtMs }
            ?.key
    }

    private fun evictExpired(nowMs: Long = System.currentTimeMillis()) {
        drafts.entries.removeIf { nowMs - it.value.createdAtMs >= TTL_MS }
    }

    /** Test-only: JVM unit tests share this process-wide singleton. */
    internal fun resetForTest() {
        drafts.clear()
    }
}
