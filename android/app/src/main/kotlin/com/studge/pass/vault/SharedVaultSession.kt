package com.studge.pass.vault

import com.studge.pass.core.VaultClient

/**
 * The single unlocked vault session, shared by every component in the
 * process (Phase 13b, D-1314): the app UI and the autofill service must
 * agree on whether the vault is unlocked, and there must be exactly one
 * decrypted session — never one per component.
 *
 * [AndroidVaultRepository] delegates its client lifecycle here, so unlock
 * in the UI is visible to [com.studge.pass.autofill.StudgeAutofillService]
 * and lock (including every auto-lock path) drops it for both. The service
 * never unlocks on its own: when this is empty it answers fill requests
 * with an authentication intent (R-1301, SPEC §12.3).
 *
 * The UniFFI `VaultClient` is an Arc-backed object and safe to call from
 * any thread; callers still run FFI work on the IO dispatcher.
 */
object SharedVaultSession {

    @Volatile
    private var client: VaultClient? = null

    /** Install the unlocked session (called only from repository unlock/init). */
    fun install(newClient: VaultClient) {
        client = newClient
    }

    /** The current session, or null when locked / no account. */
    fun current(): VaultClient? = client

    fun isUnlocked(): Boolean = client != null

    /**
     * Drop the session: core wipes its key material on `lock()`, and the
     * reference is cleared so no component can keep using it afterwards.
     */
    fun drop() {
        val current = client
        client = null
        current?.`lock`()
    }
}
