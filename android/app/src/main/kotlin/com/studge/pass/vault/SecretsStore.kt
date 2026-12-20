package com.studge.pass.vault

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import org.json.JSONObject
import java.security.KeyFactory
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Wraps the Secret Key and device seed with an Android Keystore AES-GCM key
 * (SPEC §12.1, R-1307). The Keystore key is non-exportable; StrongBox is used
 * when the device provides it. When a strong biometric (or a device
 * credential) is enrolled, key use requires user authentication, invalidated
 * when the biometric enrollment changes.
 *
 * Authentication window: 30 s (D-1307). Every unlock/onboarding-save in the
 * app is preceded by a fresh BiometricPrompt; the window only lets the
 * immediately-following key use succeed on all supported API levels (per-use
 * timeout-0 binding needs CryptoObject orchestration and is a follow-up).
 *
 * The plaintext never touches disk: only the GCM blob is persisted, in
 * app-private SharedPreferences that are excluded from backup and device
 * transfer (manifest + res/xml rules, R-1304). No secret is ever logged.
 */
class SecretsStore(context: Context) {

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS = "studge_unlock_key"
        private const val PREFS_NAME = "studge_secrets"
        private const val PREF_BLOB = "blob"
        private const val BLOB_VERSION: Byte = 1
        private const val IV_SIZE_BYTES = 12
        private const val TAG_SIZE_BITS = 128
        private const val KEY_SIZE_BITS = 256

        /** Keystore user-authentication window, seconds (D-1307). */
        const val AUTH_WINDOW_SECONDS = 30

        /** AAD binding this blob to its purpose (repo security rule 2). */
        private val BLOB_AAD = "studge/v1/android-secret-store".toByteArray(Charsets.UTF_8)

        const val MIN_PASSWORD_LENGTH = 10
    }

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val random = SecureRandom()

    /** What guards the Secret Key on this device right now. */
    fun authKind(): AuthKind {
        val existing = existingKey()
        if (existing != null) {
            val info = keyFactory().getKeyInfo(existing, KeyInfo::class.java)
            if (!info.isUserAuthenticationRequired) return AuthKind.NONE
            if (Build.VERSION.SDK_INT >= 30) {
                val type = info.userAuthenticationType
                return if (type and KeyProperties.AUTH_BIOMETRIC_STRONG != 0) {
                    AuthKind.BIOMETRIC
                } else {
                    AuthKind.DEVICE_CREDENTIAL
                }
            }
            // API 28-29 cannot report the auth type; approximate from the device.
            return detectDeviceAuthKind()
        }
        return detectDeviceAuthKind()
    }

    private fun detectDeviceAuthKind(): AuthKind {
        val manager = BiometricManager.from(applicationContext)
        if (manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
        ) {
            return AuthKind.BIOMETRIC
        }
        if (manager.canAuthenticate(BiometricManager.Authenticators.DEVICE_CREDENTIAL) ==
            BiometricManager.BIOMETRIC_SUCCESS
        ) {
            return AuthKind.DEVICE_CREDENTIAL
        }
        return AuthKind.NONE
    }

    private val applicationContext: Context =
        context.applicationContext ?: context

    fun hasSecrets(): Boolean = prefs.contains(PREF_BLOB)

    /**
     * Encrypt and persist the Secret Key + device seed. Call inside the
     * BiometricGate authorization window when [authKind] is not [AuthKind.NONE].
     */
    fun seal(secretKey: String, deviceSeed: String) {
        val plaintext = JSONObject()
            .put("k", secretKey)
            .put("s", deviceSeed)
            .toString()
            .toByteArray(Charsets.UTF_8)
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
            cipher.updateAAD(BLOB_AAD)
            val iv = cipher.iv
            val ciphertext = cipher.doFinal(plaintext)
            val blob = ByteArray(1 + IV_SIZE_BYTES + ciphertext.size)
            blob[0] = BLOB_VERSION
            System.arraycopy(iv, 0, blob, 1, IV_SIZE_BYTES)
            System.arraycopy(ciphertext, 0, blob, 1 + IV_SIZE_BYTES, ciphertext.size)
            // Synchronous commit: the blob must be durable before the store
            // file is written, or a process death could strand the vault.
            val committed = prefs.edit()
                .putString(PREF_BLOB, Base64.encodeToString(blob, Base64.NO_WRAP))
                .commit()
            if (!committed) throw VaultError.Storage("cannot persist the secret blob")
        } finally {
            plaintext.fill(0)
        }
    }

    /**
     * Decrypt the persisted Secret Key + device seed. Call inside the
     * BiometricGate authorization window when [authKind] is not [AuthKind.NONE].
     * Returns null when no secrets are stored.
     */
    fun open(): SecretMaterial? {
        val encoded = prefs.getString(PREF_BLOB, null) ?: return null
        val blob = Base64.decode(encoded, Base64.NO_WRAP)
        if (blob.size < 1 + IV_SIZE_BYTES + TAG_SIZE_BITS / 8 || blob[0] != BLOB_VERSION) {
            throw VaultError.Storage("secret blob is corrupt")
        }
        val iv = blob.copyOfRange(1, 1 + IV_SIZE_BYTES)
        val ciphertext = blob.copyOfRange(1 + IV_SIZE_BYTES, blob.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(TAG_SIZE_BITS, iv))
        cipher.updateAAD(BLOB_AAD)
        val plaintext = cipher.doFinal(ciphertext)
        try {
            val json = JSONObject(String(plaintext, Charsets.UTF_8))
            return SecretMaterial(
                secretKey = json.getString("k"),
                deviceSeed = json.getString("s"),
            )
        } finally {
            plaintext.fill(0)
        }
    }

    /** Remove the persisted blob and delete the Keystore key. */
    fun clear() {
        prefs.edit().remove(PREF_BLOB).apply()
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER)
        keyStore.load(null)
        if (keyStore.containsAlias(KEY_ALIAS)) keyStore.deleteEntry(KEY_ALIAS)
    }

    private fun existingKey(): SecretKey? {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER)
        keyStore.load(null)
        if (!keyStore.containsAlias(KEY_ALIAS)) return null
        val entry = keyStore.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry ?: return null
        return entry.secretKey
    }

    private fun keyFactory(): KeyFactory =
        KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)

    private fun getOrCreateKey(): SecretKey {
        existingKey()?.let { return it }
        val authKind = detectDeviceAuthKind()
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        try {
            generator.init(buildSpec(authKind, strongBox = true))
            generator.generateKey()
        } catch (_: Exception) {
            // StrongBox unavailable or rejected by the vendor: fall back to the
            // TEE-backed Keystore key. No key material was created by the failed
            // attempt, so regenerating is safe.
            generator.init(buildSpec(authKind, strongBox = false))
            generator.generateKey()
        }
        return existingKey() ?: throw VaultError.Storage("keystore key creation failed")
    }

    private fun buildSpec(authKind: AuthKind, strongBox: Boolean): KeyGenParameterSpec {
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(KEY_SIZE_BITS)
            .setRandomizedEncryptionRequired(true)
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        when (authKind) {
            AuthKind.BIOMETRIC -> {
                builder.setUserAuthenticationRequired(true)
                builder.setInvalidatedByBiometricEnrollment(true)
                if (Build.VERSION.SDK_INT >= 30) {
                    builder.setUserAuthenticationParameters(
                        AUTH_WINDOW_SECONDS,
                        KeyProperties.AUTH_BIOMETRIC_STRONG,
                    )
                } else {
                    @Suppress("DEPRECATION")
                    builder.setUserAuthenticationValidityDurationSeconds(AUTH_WINDOW_SECONDS)
                }
            }

            AuthKind.DEVICE_CREDENTIAL -> {
                builder.setUserAuthenticationRequired(true)
                if (Build.VERSION.SDK_INT >= 30) {
                    builder.setUserAuthenticationParameters(
                        AUTH_WINDOW_SECONDS,
                        KeyProperties.AUTH_DEVICE_CREDENTIAL or KeyProperties.AUTH_BIOMETRIC_STRONG,
                    )
                } else {
                    @Suppress("DEPRECATION")
                    builder.setUserAuthenticationValidityDurationSeconds(AUTH_WINDOW_SECONDS)
                }
            }

            AuthKind.NONE -> builder.setUserAuthenticationRequired(false)
        }
        return builder.build()
    }
}
