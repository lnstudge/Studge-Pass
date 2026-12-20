package com.studge.pass.vault

import android.content.Context
import com.studge.pass.core.FfiException
import com.studge.pass.core.VaultClient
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

    @Volatile
    private var client: VaultClient? = null

    override fun hasAccount(): Boolean = storeFile.exists()

    override fun authKind(): AuthKind = secretStore.authKind()

    override fun coreVersion(): String = coreVersionFn()

    override suspend fun createAccount(password: String): AccountSecrets =
        withContext(Dispatchers.IO) {
            val created = VaultClient()
            val init = try {
                created.`init`(password)
            } catch (e: FfiException) {
                throw mapError(e)
            }
            client = created
            AccountSecrets(
                accountId = init.accountId,
                secretKey = init.secretKey,
                deviceSeed = init.deviceSeed,
            )
        }

    override suspend fun persistAccount(secrets: AccountSecrets): VaultStatus {
        val created = client ?: throw VaultError.Internal()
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
                client = opened
                VaultStatus(status.itemCount.toInt(), status.accountId)
            } catch (e: FfiException) {
                throw mapError(e)
            }
        }
    }

    override fun lock() {
        val current = client
        client = null
        current?.`lock`()
    }

    override fun currentStatus(): VaultStatus? {
        val current = client ?: return null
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
    private fun mapError(e: FfiException): VaultError = when (e) {
        is FfiException.WrongCredentials -> VaultError.WrongCredentials()
        is FfiException.NoAccount -> VaultError.NoAccount()
        is FfiException.Locked -> VaultError.Locked()
        else -> VaultError.Internal()
    }
}
