package com.studge.pass.autofill

import com.studge.pass.core.FfiException
import com.studge.pass.vault.SharedVaultSession
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * The autofill service's vault boundary (13b, D-1314). Reads the single
 * shared session ([SharedVaultSession]) — the service never unlocks on its
 * own; when the session is absent every method fails closed (empty/null).
 *
 * All crypto and matching stay in Rust core through core-ffi: this bridge
 * only calls `matchesForUrl` (PSL-aware, scheme-bound) and `revealField`.
 * FFI work runs on the IO dispatcher. Errors map to fail-closed
 * results; no secret material is logged anywhere. Saving goes through
 * [com.studge.pass.vault.AndroidVaultRepository] instead — it persists the
 * store file after every mutation, which this bridge must not bypass.
 */
class AutofillVaultBridge {

    fun isUnlocked(): Boolean = SharedVaultSession.isUnlocked()

    /** Items matching the origin URL per Rust core; empty on any error. */
    suspend fun matchesForUrl(url: String): List<FillMatch> =
        withContext(Dispatchers.IO) {
            val client = SharedVaultSession.current() ?: return@withContext emptyList()
            try {
                client.`matchesForUrl`(url).items.map {
                    FillMatch(
                        itemId = it.id,
                        kind = it.kind,
                        title = it.title,
                        username = it.username,
                    )
                }
            } catch (_: FfiException) {
                emptyList()
            }
        }

    /** The password for one item; null when locked or on any error. */
    suspend fun revealPassword(itemId: String): String? =
        withContext(Dispatchers.IO) {
            val client = SharedVaultSession.current() ?: return@withContext null
            try {
                client.`revealField`(itemId, FIELD_PASSWORD)
            } catch (_: FfiException) {
                null
            }
        }

    /**
     * A3 (work order 2027-01-02): compare a save draft with the saved
     * logins for its origin. Matching and password reveals go through
     * core-ffi; the decision itself is the pure [decideSaveDuplicate].
     * Nothing is logged anywhere in this path. Returns
     * [SaveDuplicateCheck.CheckFailed] when the session is absent or the
     * FFI call fails — the UI fails closed and saves nothing.
     */
    suspend fun checkSaveDuplicate(draft: SaveDraft): SaveDuplicateCheck =
        withContext(Dispatchers.IO) {
            val client = SharedVaultSession.current()
                ?: return@withContext SaveDuplicateCheck.CheckFailed
            val url = draft.originUrl
                ?: return@withContext SaveDuplicateCheck.NoLoginForOrigin
            val matches = try {
                client.`matchesForUrl`(url).items
            } catch (_: FfiException) {
                return@withContext SaveDuplicateCheck.CheckFailed
            }
            val candidates = matches
                .filter { it.kind == LOGIN_KIND }
                .take(MAX_FILL_MATCHES)
                .map { m ->
                    val password = try {
                        client.`revealField`(m.id, FIELD_PASSWORD)
                    } catch (_: FfiException) {
                        null
                    }
                    SavedLoginCandidate(
                        itemId = m.id,
                        title = m.title,
                        username = m.username,
                        password = password,
                    )
                }
            decideSaveDuplicate(draft.username, draft.password, candidates)
        }
}
