package com.studge.pass.autofill

import com.studge.pass.core.FieldEntry
import com.studge.pass.core.FfiException
import com.studge.pass.core.ItemInput
import com.studge.pass.vault.SharedVaultSession
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * The autofill service's vault boundary (13b, D-1314). Reads the single
 * shared session ([SharedVaultSession]) — the service never unlocks on its
 * own; when the session is absent every method fails closed (empty/null).
 *
 * All crypto and matching stay in Rust core through core-ffi: this bridge
 * only calls `matchesForUrl` (PSL-aware, scheme-bound), `revealField` and
 * `addItem`. FFI work runs on the IO dispatcher. Errors map to fail-closed
 * results; no secret material is logged anywhere.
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

    /** Save a new login item; false when locked or on any error. */
    suspend fun addLogin(draft: SaveDraft): Boolean =
        withContext(Dispatchers.IO) {
            val client = SharedVaultSession.current() ?: return@withContext false
            val fields = buildList {
                add(FieldEntry("title", draft.title))
                add(FieldEntry(FIELD_USERNAME, draft.username))
                add(FieldEntry(FIELD_PASSWORD, draft.password))
            }
            val input = ItemInput(
                kind = LOGIN_KIND,
                fields = fields,
                urls = listOfNotNull(draft.originUrl),
                tags = emptyList(),
                favourite = false,
            )
            try {
                client.`addItem`(input)
                true
            } catch (_: FfiException) {
                false
            }
        }
}
