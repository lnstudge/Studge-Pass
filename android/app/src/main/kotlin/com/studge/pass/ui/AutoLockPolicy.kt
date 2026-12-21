package com.studge.pass.ui

/**
 * Auto-lock configuration (founder rules for 13a M2).
 *
 * - Idle timeout: 10 min default, configurable (1, 5, 10, 15, 30 min);
 *   the timer resets on user interaction. Same default as desktop.
 * - Background grace: lock when the app has been backgrounded longer than
 *   the grace period — 30 s default, configurable (immediately / 30 s /
 *   1 min / 5 min). The grace period lets copy-paste into another app work.
 * - Screen off / device lock: always locks immediately (no grace).
 */
data class AutoLockConfig(
    val idleTimeoutMinutes: Int = DEFAULT_IDLE_MINUTES,
    val backgroundGraceSeconds: Int = DEFAULT_GRACE_SECONDS,
) {
    companion object {
        const val DEFAULT_IDLE_MINUTES = 10
        const val DEFAULT_GRACE_SECONDS = 30

        /** Idle options shown in Settings (minutes). */
        val IDLE_OPTIONS = listOf(1, 5, 10, 15, 30)

        /** Background-grace options shown in Settings (seconds; 0 = immediately). */
        val GRACE_OPTIONS = listOf(0, 30, 60, 300)

        fun graceLabel(seconds: Int): String = when (seconds) {
            0 -> "Immediately"
            60 -> "1 min"
            300 -> "5 min"
            else -> "$seconds s"
        }
    }
}

/**
 * Pure auto-lock decision logic — no Android dependencies, injectable
 * clock, so every branch is unit-testable without an emulator.
 *
 * All times are epoch milliseconds. The manager re-reads the config from
 * prefs on every evaluation so Settings changes take effect live.
 */
object AutoLockPolicy {

    /** Idle lock: unlocked app, no interaction for longer than the timeout. */
    fun idleExpired(
        unlocked: Boolean,
        lastInteractionMs: Long,
        nowMs: Long,
        config: AutoLockConfig,
    ): Boolean {
        if (!unlocked) return false
        val timeoutMs = config.idleTimeoutMinutes * 60_000L
        return nowMs - lastInteractionMs >= timeoutMs
    }

    /**
     * Background lock: the app went to background at [backgroundedAtMs]
     * (null = currently foreground) and has been away longer than the grace
     * period. Grace 0 means lock immediately on backgrounding.
     */
    fun backgroundExpired(
        unlocked: Boolean,
        backgroundedAtMs: Long?,
        nowMs: Long,
        config: AutoLockConfig,
    ): Boolean {
        if (!unlocked) return false
        val since = backgroundedAtMs ?: return false
        val graceMs = config.backgroundGraceSeconds * 1000L
        return nowMs - since >= graceMs
    }

    /** Screen off / device lock always locks immediately, grace or not. */
    fun screenOffLocks(unlocked: Boolean): Boolean = unlocked
}
