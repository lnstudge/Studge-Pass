package com.studge.pass.vault

/** How the Secret Key is guarded at rest (SPEC §12.1, R-1307). */
enum class AuthKind {
    /** Strong biometric via BiometricPrompt + Keystore. */
    BIOMETRIC,

    /** Device credential (PIN/pattern/password) via Keystore. */
    DEVICE_CREDENTIAL,

    /**
     * No biometric hardware/enrollment and no device credential on this
     * device: the Keystore still wraps the Secret Key (non-exportable key)
     * but no user authentication is required. Shown as a warning in
     * settings; recorded in THREAT_MODEL as a degraded path.
     */
    NONE,
}

/** The Secret Key and device seed, revealed exactly once at onboarding. */
data class AccountSecrets(
    val accountId: String,
    val secretKey: String,
    val deviceSeed: String,
)

/** The decrypted Secret Key + device seed read back from the Keystore blob. */
data class SecretMaterial(
    val secretKey: String,
    val deviceSeed: String,
)

/** Non-secret status of the vault session. */
data class VaultStatus(
    val itemCount: Int,
    val accountId: String?,
)

/** Error keys the screens map to string resources (no raw messages). */
enum class UiError {
    WRONG_CREDENTIALS,
    AUTH_CANCELLED,
    STORAGE,
    GENERIC,
}

/** App-level errors; messages are static and secret-free (mirrors FfiError). */
sealed class VaultError(message: String) : Exception(message) {
    class WrongCredentials : VaultError("wrong master password or secret key")
    class NoAccount : VaultError("no account; run onboarding first")
    class Locked : VaultError("locked")
    class Storage(message: String) : VaultError(message)
    class Internal : VaultError("internal error")

    /** Biometric prompt cancelled or failed; no secret was released. */
    class AuthFailed : VaultError("authentication failed or cancelled")

    fun toUiError(): UiError = when (this) {
        is WrongCredentials -> UiError.WRONG_CREDENTIALS
        is AuthFailed -> UiError.AUTH_CANCELLED
        is Storage -> UiError.STORAGE
        else -> UiError.GENERIC
    }
}

/** Master password rules for onboarding (shared by UI and tests). */
object PasswordRules {
    const val MIN_LENGTH = 10

    enum class Problem {
        TOO_SHORT,
        MISMATCH,
    }

    fun validateNew(password: String, confirm: String): Problem? = when {
        password.length < MIN_LENGTH -> Problem.TOO_SHORT
        password != confirm -> Problem.MISMATCH
        else -> null
    }
}

/**
 * The vault boundary the ViewModel talks to. The Android implementation
 * ([AndroidVaultRepository]) wraps the UniFFI `VaultClient`, the Keystore
 * secret store and the app-private store file; unit tests use a fake.
 */
interface VaultRepository {
    fun hasAccount(): Boolean
    fun authKind(): AuthKind

    /** The studge-core version string, for the settings screen. */
    fun coreVersion(): String

    /** Create a new account; returns the secrets to reveal exactly once. */
    suspend fun createAccount(password: String): AccountSecrets

    /** Persist the revealed secrets + store file; returns the new status. */
    suspend fun persistAccount(secrets: AccountSecrets): VaultStatus

    /** Unlock an existing account with the master password. */
    suspend fun unlock(password: String): VaultStatus

    /** Drop the session; all secret material is wiped in core. */
    fun lock()

    fun currentStatus(): VaultStatus?
}
