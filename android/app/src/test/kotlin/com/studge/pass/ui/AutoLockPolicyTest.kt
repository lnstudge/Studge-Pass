package com.studge.pass.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pure auto-lock decision tests (founder rules for 13a M2): idle timeout,
 * background grace, screen-off. No Android framework — the policy object is
 * Android-free by design so every branch is testable here.
 */
class AutoLockPolicyTest {

    private val config = AutoLockConfig(idleTimeoutMinutes = 10, backgroundGraceSeconds = 30)

    @Test
    fun defaultsMatchFounderRules() {
        assertEquals(10, AutoLockConfig.DEFAULT_IDLE_MINUTES)
        assertEquals(30, AutoLockConfig.DEFAULT_GRACE_SECONDS)
        assertEquals(listOf(1, 5, 10, 15, 30), AutoLockConfig.IDLE_OPTIONS)
        assertEquals(listOf(0, 30, 60, 300), AutoLockConfig.GRACE_OPTIONS)
    }

    @Test
    fun idleDoesNotExpireWhenLocked() {
        assertFalse(
            AutoLockPolicy.idleExpired(
                unlocked = false,
                lastInteractionMs = 0L,
                nowMs = 60_000L,
                config = config,
            )
        )
    }

    @Test
    fun idleDoesNotExpireWithinTimeout() {
        val now = 1_000_000L
        val lastInteraction = now - 9 * 60_000L // 9 minutes ago, timeout is 10
        assertFalse(
            AutoLockPolicy.idleExpired(
                unlocked = true,
                lastInteractionMs = lastInteraction,
                nowMs = now,
                config = config,
            )
        )
    }

    @Test
    fun idleExpiresAtTimeout() {
        val now = 1_000_000L
        val lastInteraction = now - 10 * 60_000L // exactly 10 minutes
        assertTrue(
            AutoLockPolicy.idleExpired(
                unlocked = true,
                lastInteractionMs = lastInteraction,
                nowMs = now,
                config = config,
            )
        )
    }

    @Test
    fun idleTimeoutIsConfigurable() {
        val oneMinute = config.copy(idleTimeoutMinutes = 1)
        val now = 1_000_000L
        assertTrue(
            AutoLockPolicy.idleExpired(
                unlocked = true,
                lastInteractionMs = now - 61_000L,
                nowMs = now,
                config = oneMinute,
            )
        )
        assertFalse(
            AutoLockPolicy.idleExpired(
                unlocked = true,
                lastInteractionMs = now - 61_000L,
                nowMs = now,
                config = config.copy(idleTimeoutMinutes = 5),
            )
        )
    }

    @Test
    fun backgroundDoesNotExpireInForeground() {
        assertFalse(
            AutoLockPolicy.backgroundExpired(
                unlocked = true,
                backgroundedAtMs = null,
                nowMs = 1_000_000L,
                config = config,
            )
        )
    }

    @Test
    fun backgroundWithinGraceDoesNotLock() {
        val now = 1_000_000L
        assertFalse(
            AutoLockPolicy.backgroundExpired(
                unlocked = true,
                backgroundedAtMs = now - 29_000L, // 29 s ago, grace is 30 s
                nowMs = now,
                config = config,
            )
        )
    }

    @Test
    fun backgroundBeyondGraceLocks() {
        val now = 1_000_000L
        assertTrue(
            AutoLockPolicy.backgroundExpired(
                unlocked = true,
                backgroundedAtMs = now - 30_000L, // exactly at the grace bound
                nowMs = now,
                config = config,
            )
        )
    }

    @Test
    fun backgroundGraceZeroLocksImmediately() {
        val now = 1_000_000L
        assertTrue(
            AutoLockPolicy.backgroundExpired(
                unlocked = true,
                backgroundedAtMs = now,
                nowMs = now,
                config = config.copy(backgroundGraceSeconds = 0),
            )
        )
    }

    @Test
    fun backgroundDoesNotLockWhenLocked() {
        assertFalse(
            AutoLockPolicy.backgroundExpired(
                unlocked = false,
                backgroundedAtMs = 0L,
                nowMs = 1_000_000L,
                config = config,
            )
        )
    }

    @Test
    fun screenOffAlwaysLocksWhenUnlocked() {
        assertTrue(AutoLockPolicy.screenOffLocks(unlocked = true))
        assertFalse(AutoLockPolicy.screenOffLocks(unlocked = false))
    }
}
