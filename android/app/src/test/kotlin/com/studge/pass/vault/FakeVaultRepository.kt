package com.studge.pass.vault

/**
 * In-memory fake of [VaultRepository] for local unit tests: no Android
 * framework, no native library, no real secrets. Secret field values live in
 * [secrets] and cross only through [revealField], mirroring the real
 * repository's data flow.
 */
class FakeVaultRepository(
    private var accountExists: Boolean,
) : VaultRepository {

    var createdPassword: String? = null
    var persistedSecrets: AccountSecrets? = null
    var unlockError: VaultError? = null
    var lockCalled = false

    /** Items keyed by id; tests seed this directly or via [addItem]. */
    val items = linkedMapOf<String, ItemViewData>()

    /** Secret values keyed by (item id, field name); the only reveal source. */
    val secrets = mutableMapOf<Pair<String, String>, String>()

    var revealCalls = 0
    var lastSearchQuery: String? = null
    var lastAddedInput: ItemInputData? = null
    var lastUpdatedId: String? = null
    var lastUpdatedInput: ItemInputData? = null
    var lastDeletedId: String? = null
    var nextId = 1

    var health: HealthData = HealthData(
        score = 100,
        empty = true,
        counts = emptyList(),
        items = emptyList(),
        actions = emptyList(),
    )

    var generatedPassword: String = "generated-demo-value"

    var totp: TotpData = TotpData(code = "123456", remainingSeconds = 30L)

    /** The login template, mirroring core's LOGIN_FIELDS. */
    var templateData: List<KindTemplateData> = listOf(
        KindTemplateData(
            kind = "login",
            fields = listOf(
                TemplateFieldData("title", "Title", secret = false, required = true),
                TemplateFieldData("username", "Username", secret = false, required = false),
                TemplateFieldData("password", "Password", secret = true, required = false),
                TemplateFieldData("totp", "One-time code secret", secret = true, required = false),
                TemplateFieldData("notes", "Notes", secret = false, required = false),
            ),
            urls = true,
            custom = true,
        ),
    )

    override fun hasAccount(): Boolean = accountExists

    override fun authKind(): AuthKind = AuthKind.NONE

    override fun coreVersion(): String = "test"

    override suspend fun createAccount(password: String): AccountSecrets {
        createdPassword = password
        accountExists = true
        return AccountSecrets(
            accountId = "account-1",
            secretKey = "SP1-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-A",
            deviceSeed = "00".repeat(32),
        )
    }

    override suspend fun persistAccount(secrets: AccountSecrets): VaultStatus {
        persistedSecrets = secrets
        return VaultStatus(itemCount = items.size, accountId = secrets.accountId)
    }

    override suspend fun unlock(password: String): VaultStatus {
        unlockError?.let { throw it }
        return VaultStatus(itemCount = items.size, accountId = "account-1")
    }

    override fun lock() {
        lockCalled = true
    }

    override fun currentStatus(): VaultStatus = VaultStatus(items.size, "account-1")

    override suspend fun listItems(): List<ItemSummaryData> = items.values.map { it.toSummary() }

    override suspend fun searchItems(query: String): List<ItemSummaryData> {
        lastSearchQuery = query
        return items.values
            .filter {
                it.title.contains(query, ignoreCase = true) ||
                    it.fields.any { f -> f.value?.contains(query, ignoreCase = true) == true }
            }
            .map { it.toSummary() }
    }

    override suspend fun itemView(id: String): ItemViewData =
        items[id] ?: throw VaultError.Internal()

    override suspend fun revealField(id: String, field: String): String {
        revealCalls += 1
        return secrets[id to field] ?: throw VaultError.Internal()
    }

    override suspend fun addItem(input: ItemInputData): ItemSummaryData {
        lastAddedInput = input
        val id = "item-${nextId++}"
        val view = input.toView(id)
        items[id] = view
        input.fields.forEach { f ->
            if (isSecret(input.kind, f.name)) secrets[id to f.name] = f.value
        }
        return view.toSummary()
    }

    override suspend fun updateItem(id: String, input: ItemInputData): ItemSummaryData {
        lastUpdatedId = id
        lastUpdatedInput = input
        if (!items.containsKey(id)) throw VaultError.Internal()
        val view = input.toView(id)
        items[id] = view
        input.fields.forEach { f ->
            if (isSecret(input.kind, f.name)) secrets[id to f.name] = f.value
        }
        return view.toSummary()
    }

    override suspend fun deleteItem(id: String) {
        lastDeletedId = id
        items.remove(id)
    }

    override suspend fun generatePassword(length: Int, symbols: Boolean): String = generatedPassword

    override suspend fun totpCode(id: String): TotpData {
        if (items[id]?.hasTotp != true) throw VaultError.Internal()
        return totp
    }

    override suspend fun healthReport(): HealthData = health

    override suspend fun templates(): List<KindTemplateData> = templateData

    /** Seed an item directly (tests that need pre-existing data). */
    fun seedItem(
        id: String,
        title: String,
        kind: String = "login",
        fields: List<ItemFieldData>,
        secretValues: Map<String, String> = emptyMap(),
        urls: List<String> = emptyList(),
        hasTotp: Boolean = false,
    ) {
        items[id] = ItemViewData(
            id = id,
            kind = kind,
            title = title,
            favourite = false,
            tags = emptyList(),
            urls = urls,
            fields = fields,
            custom = emptyList(),
            hasTotp = hasTotp,
        )
        secretValues.forEach { (name, value) -> secrets[id to name] = value }
    }

    private fun isSecret(kind: String, name: String): Boolean =
        templateData.firstOrNull { it.kind == kind }
            ?.fields?.firstOrNull { it.name == name }
            ?.secret == true

    private fun ItemInputData.toView(id: String): ItemViewData {
        val template = templateData.firstOrNull { it.kind == kind }
        return ItemViewData(
            id = id,
            kind = kind,
            title = fields.firstOrNull { it.name == "title" }?.value ?: "",
            favourite = favourite,
            tags = tags,
            urls = urls,
            fields = fields.map { f ->
                val secret = isSecret(kind, f.name)
                ItemFieldData(
                    name = f.name,
                    label = template?.fields?.firstOrNull { it.name == f.name }?.label ?: f.name,
                    secret = secret,
                    value = if (secret) null else f.value,
                )
            },
            custom = emptyList(),
            hasTotp = fields.any { it.name == "totp" && it.value.isNotBlank() },
        )
    }

    private fun ItemViewData.toSummary(): ItemSummaryData = ItemSummaryData(
        id = id,
        kind = kind,
        title = title,
        username = fields.firstOrNull { it.name == "username" }?.value ?: "",
        favourite = favourite,
        hasTotp = hasTotp,
        urls = urls,
    )
}
