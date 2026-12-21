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

// ── M2 vault-feature models (mirror the core-ffi views; no secrets) ──

/** List row: redacted summary, secrets never included (mirrors ItemSummary). */
data class ItemSummaryData(
    val id: String,
    val kind: String,
    val title: String,
    val username: String,
    val favourite: Boolean,
    val hasTotp: Boolean,
    val urls: List<String>,
)

/** One field in a detail view; secret fields carry no value (mirrors ItemFieldView). */
data class ItemFieldData(
    val name: String,
    val label: String,
    val secret: Boolean,
    val value: String?,
)

/** Full detail view; secret values cross only via revealField (mirrors ItemView). */
data class ItemViewData(
    val id: String,
    val kind: String,
    val title: String,
    val favourite: Boolean,
    val tags: List<String>,
    val urls: List<String>,
    val fields: List<ItemFieldData>,
    val custom: List<ItemFieldData>,
    val hasTotp: Boolean,
)

data class FieldEntryData(val name: String, val value: String)

/** Editor input (mirrors ItemInput). */
data class ItemInputData(
    val kind: String,
    val fields: List<FieldEntryData>,
    val urls: List<String>,
    val tags: List<String>,
    val favourite: Boolean,
)

/** Current TOTP code + seconds left in the period (mirrors TotpView). */
data class TotpData(val code: String, val remainingSeconds: Long)

/** One item's health flags — ids and machine names only, never secrets. */
data class HealthItemData(
    val itemId: String,
    val weight: Int,
    val protection: Double,
    val findings: List<String>,
)

data class HealthActionData(val itemId: String, val finding: String, val action: String)
data class HealthCountData(val finding: String, val count: Int)

/** Health score + flags (mirrors HealthView; scores/flags only, no secrets). */
data class HealthData(
    val score: Int,
    val empty: Boolean,
    val counts: List<HealthCountData>,
    val items: List<HealthItemData>,
    val actions: List<HealthActionData>,
)

/** One template field (mirrors TemplateFieldView; core is the source of truth). */
data class TemplateFieldData(
    val name: String,
    val label: String,
    val secret: Boolean,
    val required: Boolean,
)

/** An item kind with its field template (mirrors KindTemplateView). */
data class KindTemplateData(
    val kind: String,
    val fields: List<TemplateFieldData>,
    val urls: Boolean,
    val custom: Boolean,
)

/** The unlocked vault's screens (M2 navigation). */
enum class VaultDestination {
    LIST,
    DETAIL,
    EDITOR,
    GENERATOR,
    HEALTH,
    SETTINGS,
}

/**
 * The editor's working copy. Secret values live here only while the editor
 * is open and are dropped on save, cancel and lock. `extraUrls`/`tags` are
 * preserved untouched (not editable in M2) so an edit never drops them.
 */
data class EditorDraft(
    val itemId: String?,
    val kind: String,
    val values: Map<String, String>,
    val url: String,
    val extraUrls: List<String>,
    val tags: List<String>,
    val favourite: Boolean,
)

/**
 * Everything the unlocked screens render. Secret material appears only in
 * `revealed` (explicit reveal), `totp` (current code) and `draft` (editor);
 * all three are cleared on navigation away and on lock.
 */
data class VaultUiState(
    val destination: VaultDestination = VaultDestination.LIST,
    val items: List<ItemSummaryData> = emptyList(),
    val query: String = "",
    val listLoading: Boolean = false,
    val detail: ItemViewData? = null,
    val revealed: Map<String, String> = emptyMap(),
    val totp: TotpData? = null,
    val draft: EditorDraft? = null,
    val templates: List<KindTemplateData> = emptyList(),
    val generated: String? = null,
    val health: HealthData? = null,
    val healthLoading: Boolean = false,
    val error: UiError? = null,
)

/** Error keys the screens map to string resources (no raw messages). */
enum class UiError {
    WRONG_CREDENTIALS,
    AUTH_CANCELLED,
    STORAGE,
    MISSING_REQUIRED,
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

    // ── M2 vault features (all through core-ffi; no crypto in Kotlin) ──

    suspend fun listItems(): List<ItemSummaryData>

    suspend fun searchItems(query: String): List<ItemSummaryData>

    suspend fun itemView(id: String): ItemViewData

    /** Explicit reveal of one secret field; the only way secrets cross. */
    suspend fun revealField(id: String, field: String): String

    suspend fun addItem(input: ItemInputData): ItemSummaryData

    suspend fun updateItem(id: String, input: ItemInputData): ItemSummaryData

    suspend fun deleteItem(id: String)

    suspend fun generatePassword(length: Int, symbols: Boolean): String

    suspend fun totpCode(id: String): TotpData

    /** Health score + flags only; never plaintext across the FFI. */
    suspend fun healthReport(): HealthData

    /** All item kinds with their core-defined field templates (editor UI). */
    suspend fun templates(): List<KindTemplateData>
}
