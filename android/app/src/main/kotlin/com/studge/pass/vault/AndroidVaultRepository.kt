package com.studge.pass.vault

import android.content.Context
import com.studge.pass.core.FieldEntry
import com.studge.pass.core.FfiException
import com.studge.pass.core.ItemFieldView
import com.studge.pass.core.ItemInput
import com.studge.pass.core.ItemSummary
import com.studge.pass.core.KindTemplateView
import com.studge.pass.core.VaultClient
import com.studge.pass.core.`templates` as coreTemplatesFn
import com.studge.pass.core.`version` as coreVersionFn
import com.studge.pass.ui.BiometricGate
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * The Android implementation of [VaultRepository]: UniFFI `VaultClient`
 * (generated bindings, com.studge.pass.core) + [SecretsStore] (Keystore) +
 * [StoreFile] (app-private store JSON). All core calls run on the IO
 * dispatcher — Argon2id is far too slow for the main thread.
 *
 * Secrets policy mirrors core-ffi: the master password is never persisted;
 * the Secret Key and device seed cross into Kotlin only at init/unlock and
 * are stored exclusively through the Keystore-wrapped [SecretsStore].
 */
class AndroidVaultRepository(
    context: Context,
    private val gate: BiometricGate,
) : VaultRepository {

    private val storeFile = StoreFile(context)
    private val secretStore = SecretsStore(context)

    // The unlocked session lives in [SharedVaultSession] (13b, D-1314): one
    // decrypted session per process, shared with the autofill service, so
    // lock state is consistent across every component.

    override fun hasAccount(): Boolean = storeFile.exists()

    override fun authKind(): AuthKind = secretStore.authKind()

    override fun coreVersion(): String = coreVersionFn()

    override suspend fun createAccount(password: String): AccountSecrets =
        withContext(Dispatchers.IO) {
            val created = VaultClient()
            val init = try {
                created.`init`(password)
            } catch (e: FfiException) {
                throw FfiErrors.map(e)
            }
            // core-ffi contract (init_unlock_crud_lock_roundtrip): init()
            // creates the account but does NOT establish the session —
            // unlock() does, and set_device_seed must follow before any op
            // is committed. Without this the UI shows "unlocked" after
            // onboarding while every vault operation throws Locked.
            try {
                created.`unlock`(password, init.secretKey)
                created.`setDeviceSeed`(init.deviceSeed)
            } catch (e: FfiException) {
                throw FfiErrors.map(e)
            }
            SharedVaultSession.install(created)
            AccountSecrets(
                accountId = init.accountId,
                secretKey = init.secretKey,
                deviceSeed = init.deviceSeed,
            )
        }

    override suspend fun persistAccount(secrets: AccountSecrets): VaultStatus {
        val created = SharedVaultSession.current() ?: throw VaultError.Internal()
        // Writing the Secret Key into the Keystore blob is a key use: it goes
        // through the same user-auth gate as reading it back (R-1307).
        gate.authorize(secretStore.authKind()) {
            secretStore.seal(secrets.secretKey, secrets.deviceSeed)
        }
        return withContext(Dispatchers.IO) {
            storeFile.write(created.`exportStore`())
            statusOf(created)
        }
    }

    override suspend fun unlock(password: String): VaultStatus {
        val json = withContext(Dispatchers.IO) { storeFile.read() }
        return gate.authorize(secretStore.authKind()) {
            val material = secretStore.open() ?: throw VaultError.NoAccount()
            val opened = VaultClient()
            try {
                opened.`importStore`(json)
                val status = opened.`unlock`(password, material.secretKey)
                opened.`setDeviceSeed`(material.deviceSeed)
                SharedVaultSession.install(opened)
                VaultStatus(status.itemCount.toInt(), status.accountId)
            } catch (e: FfiException) {
                throw FfiErrors.map(e)
            }
        }
    }

    override fun lock() {
        SharedVaultSession.drop()
    }

    override fun currentStatus(): VaultStatus? {
        val current = SharedVaultSession.current() ?: return null
        return try {
            statusOf(current)
        } catch (_: FfiException) {
            null
        }
    }

    private fun statusOf(c: VaultClient): VaultStatus {
        val status = c.`status`()
        return VaultStatus(status.itemCount.toInt(), status.accountId)
    }

    /** Generated errors carry static, secret-free messages; map by type. */
    private fun mapError(e: FfiException): VaultError = FfiErrors.map(e)

    // ── M2 vault features (all through core-ffi; no crypto in Kotlin) ──

    override suspend fun listItems(): List<ItemSummaryData> =
        withContext(Dispatchers.IO) { ffi { requireClient().`listItems`() }.map(::summaryData) }

    override suspend fun searchItems(query: String): List<ItemSummaryData> =
        withContext(Dispatchers.IO) { ffi { requireClient().`searchItems`(query) }.map(::summaryData) }

    override suspend fun itemView(id: String): ItemViewData =
        withContext(Dispatchers.IO) {
            val view = ffi { requireClient().`itemView`(id) }
            ItemViewData(
                id = view.id,
                kind = view.kind,
                title = view.title,
                favourite = view.favourite,
                tags = view.tags,
                urls = view.urls,
                fields = view.fields.map(::fieldData),
                custom = view.custom.map(::fieldData),
                hasTotp = view.hasTotp,
            )
        }

    override suspend fun revealField(id: String, field: String): String =
        withContext(Dispatchers.IO) { ffi { requireClient().`revealField`(id, field) } }

    override suspend fun addItem(input: ItemInputData): ItemSummaryData =
        withContext(Dispatchers.IO) {
            val client = requireClient()
            val added = summaryData(ffi { client.`addItem`(input.toFfi()) })
            persistStore(client)
            added
        }

    override suspend fun updateItem(id: String, input: ItemInputData): ItemSummaryData =
        withContext(Dispatchers.IO) {
            val client = requireClient()
            val updated = summaryData(ffi { client.`updateItem`(id, input.toFfi()) })
            persistStore(client)
            updated
        }

    override suspend fun deleteItem(id: String) =
        withContext(Dispatchers.IO) {
            val client = requireClient()
            ffi { client.`deleteItem`(id) }
            persistStore(client)
        }

    /**
     * Persist the store file after every mutation. The op log lives in the
     * store; without this, adds/edits/deletes exist only in the in-memory
     * session and are lost when the process dies (found by the 13b e2e
     * test: the store's op log stayed empty after adding an item). If the
     * write fails the in-memory op stays and a later successful mutation
     * persists it — the user sees the Storage error either way.
     */
    private fun persistStore(client: VaultClient) {
        storeFile.write(ffi { client.`exportStore`() })
    }

    override suspend fun generatePassword(length: Int, symbols: Boolean): String =
        withContext(Dispatchers.IO) { ffi { requireClient().`generatePassword`(length.toUInt(), symbols) } }

    override suspend fun totpCode(id: String): TotpData =
        withContext(Dispatchers.IO) {
            val totp = ffi { requireClient().`totpCode`(id) }
            TotpData(totp.code, totp.remainingSeconds.toLong())
        }

    override suspend fun healthReport(): HealthData =
        withContext(Dispatchers.IO) {
            val report = ffi { requireClient().`healthReport`() }
            HealthData(
                score = report.score.toInt(),
                empty = report.empty,
                counts = report.counts.map { HealthCountData(it.finding, it.count.toInt()) },
                items = report.items.map {
                    HealthItemData(it.itemId, it.weight.toInt(), it.protection, it.findings)
                },
                actions = report.actions.map { HealthActionData(it.itemId, it.finding, it.action) },
            )
        }

    override suspend fun templates(): List<KindTemplateData> =
        withContext(Dispatchers.IO) {
            ffi { coreTemplatesFn() }.map(::kindTemplateData)
        }

    private fun kindTemplateData(k: KindTemplateView): KindTemplateData = KindTemplateData(
        kind = k.kind,
        fields = k.fields.map {
            TemplateFieldData(it.name, it.label, it.secret, it.required)
        },
        urls = k.urls,
        custom = k.custom,
    )

    private fun requireClient(): VaultClient =
        SharedVaultSession.current() ?: throw VaultError.Locked()
    /** Run one FFI call, mapping generated errors to secret-free VaultErrors. */
    private fun <T> ffi(block: () -> T): T = try {
        block()
    } catch (e: FfiException) {
        throw mapError(e)
    }

    private fun summaryData(s: ItemSummary): ItemSummaryData = ItemSummaryData(
        id = s.id,
        kind = s.kind,
        title = s.title,
        username = s.username,
        favourite = s.favourite,
        hasTotp = s.hasTotp,
        urls = s.urls,
    )

    private fun fieldData(f: ItemFieldView): ItemFieldData = ItemFieldData(
        name = f.name,
        label = f.label,
        secret = f.secret,
        value = f.value,
    )

    private fun ItemInputData.toFfi(): ItemInput = ItemInput(
        kind = kind,
        fields = fields.map { FieldEntry(it.name, it.value) },
        urls = urls,
        tags = tags,
        favourite = favourite,
    )
}
