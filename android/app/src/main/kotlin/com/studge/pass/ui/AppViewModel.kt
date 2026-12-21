package com.studge.pass.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.studge.pass.vault.AccountSecrets
import com.studge.pass.vault.EditorDraft
import com.studge.pass.vault.FieldEntryData
import com.studge.pass.vault.ItemInputData
import com.studge.pass.vault.PasswordRules
import com.studge.pass.vault.UiError
import com.studge.pass.vault.VaultDestination
import com.studge.pass.vault.VaultError
import com.studge.pass.vault.VaultRepository
import com.studge.pass.vault.VaultStatus
import com.studge.pass.vault.VaultUiState
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** The app state machine (13a app shell: M1 auth + M2 vault features). */
sealed interface AppState {
    data object Loading : AppState

    /** No account yet: the onboarding form. */
    data class Onboarding(val error: UiError? = null, val passwordProblem: PasswordRules.Problem? = null) : AppState

    /** Account created; the Secret Key is shown once before persisting. */
    data class SecretReveal(val secrets: AccountSecrets) : AppState

    /** Account exists but the vault is locked. */
    data class Locked(val error: UiError? = null) : AppState

    /** Unlocked; the vault screens render from [AppViewModel.vaultUi]. */
    data class Unlocked(val status: VaultStatus) : AppState
}

class AppViewModel(private val repository: VaultRepository) : ViewModel() {

    private val _state = MutableStateFlow<AppState>(AppState.Loading)
    val state: StateFlow<AppState> = _state.asStateFlow()

    private val _busy = MutableStateFlow(false)
    val busy: StateFlow<Boolean> = _busy.asStateFlow()

    private val _vaultUi = MutableStateFlow(VaultUiState())
    val vaultUi: StateFlow<VaultUiState> = _vaultUi.asStateFlow()

    init {
        _state.value = if (repository.hasAccount()) AppState.Locked() else AppState.Onboarding()
    }

    // ── M1: onboarding, unlock, lock ────────────────────────────────────

    fun createAccount(password: String, confirm: String) {
        val problem = PasswordRules.validateNew(password, confirm)
        if (problem != null) {
            _state.value = AppState.Onboarding(passwordProblem = problem)
            return
        }
        runSuspend(
            {
                val secrets = repository.createAccount(password)
                AppState.SecretReveal(secrets)
            },
            { error -> AppState.Onboarding(error = error) },
        )
    }

    fun confirmSecretSaved() {
        val secrets = (_state.value as? AppState.SecretReveal)?.secrets ?: return
        runSuspend(
            {
                val status = repository.persistAccount(secrets)
                onUnlocked(status)
                AppState.Unlocked(status)
            },
            { error -> AppState.Locked(error = error) },
        )
    }

    fun unlock(password: String) {
        if (password.isEmpty()) return
        runSuspend(
            {
                val status = repository.unlock(password)
                onUnlocked(status)
                AppState.Unlocked(status)
            },
            { error -> AppState.Locked(error = error) },
        )
    }

    /** Drop the session; core zeroizes keys and all decrypted UI state goes. */
    fun lock() {
        repository.lock()
        _vaultUi.value = VaultUiState()
        _state.value = AppState.Locked()
    }

    fun dismissError() {
        _state.value = when (val s = _state.value) {
            is AppState.Onboarding -> s.copy(error = null, passwordProblem = null)
            is AppState.Locked -> s.copy(error = null)
            else -> s
        }
    }

    /** First load after unlock: templates (static) + the item list. */
    private fun onUnlocked(@Suppress("UNUSED_PARAMETER") status: VaultStatus) {
        viewModelScope.launch {
            runCatching { repository.templates() }
                .onSuccess { templates -> _vaultUi.update { it.copy(templates = templates) } }
            refreshItems()
        }
    }

    // ── M2: list + search ───────────────────────────────────────────────

    fun refreshItems() {
        val queryAtStart = _vaultUi.value.query
        viewModelScope.launch {
            _vaultUi.update { it.copy(listLoading = true) }
            try {
                val items = if (queryAtStart.isBlank()) {
                    repository.listItems()
                } else {
                    repository.searchItems(queryAtStart)
                }
                // Apply only if the query did not change while loading.
                _vaultUi.update { s ->
                    if (s.query == queryAtStart) {
                        s.copy(items = items, listLoading = false, error = null)
                    } else {
                        s
                    }
                }
            } catch (e: VaultError) {
                _vaultUi.update { it.copy(listLoading = false, error = e.toUiError()) }
            } catch (_: Exception) {
                _vaultUi.update { it.copy(listLoading = false, error = UiError.GENERIC) }
            }
        }
    }

    fun setQuery(query: String) {
        _vaultUi.update { it.copy(query = query) }
        refreshItems()
    }

    // ── M2: detail, reveal, TOTP ────────────────────────────────────────

    fun openItem(id: String) {
        viewModelScope.launch {
            try {
                val detail = repository.itemView(id)
                _vaultUi.update {
                    it.copy(
                        destination = VaultDestination.DETAIL,
                        detail = detail,
                        revealed = emptyMap(),
                        totp = null,
                        error = null,
                    )
                }
                if (detail.hasTotp) refreshTotp()
            } catch (e: VaultError) {
                _vaultUi.update { it.copy(error = e.toUiError()) }
            } catch (_: Exception) {
                _vaultUi.update { it.copy(error = UiError.GENERIC) }
            }
        }
    }

    fun backToList() {
        _vaultUi.update {
            it.copy(
                destination = VaultDestination.LIST,
                detail = null,
                revealed = emptyMap(),
                totp = null,
                draft = null,
                generated = null,
                error = null,
            )
        }
        refreshItems()
    }

    /** Explicit reveal of one secret field; the only way secrets cross. */
    fun revealField(field: String) {
        val detail = _vaultUi.value.detail ?: return
        if (_vaultUi.value.revealed.containsKey(field)) return
        viewModelScope.launch {
            try {
                val value = repository.revealField(detail.id, field)
                _vaultUi.update { it.copy(revealed = it.revealed + (field to value)) }
            } catch (e: VaultError) {
                _vaultUi.update { it.copy(error = e.toUiError()) }
            } catch (_: Exception) {
                _vaultUi.update { it.copy(error = UiError.GENERIC) }
            }
        }
    }

    /** Current TOTP code for the open item; the screen re-calls at expiry. */
    fun refreshTotp() {
        val detail = _vaultUi.value.detail ?: return
        if (!detail.hasTotp) return
        viewModelScope.launch {
            try {
                val totp = repository.totpCode(detail.id)
                _vaultUi.update { s ->
                    if (s.detail?.id == detail.id) s.copy(totp = totp) else s
                }
            } catch (e: VaultError) {
                _vaultUi.update { it.copy(error = e.toUiError()) }
            } catch (_: Exception) {
                _vaultUi.update { it.copy(error = UiError.GENERIC) }
            }
        }
    }

    // ── M2: editor (add / edit / delete) ─────────────────────────────────

    /** Start a new item of [kind]; the kind picker calls this on change. */
    fun startAdd(kind: String) {
        val template = _vaultUi.value.templates.firstOrNull { it.kind == kind } ?: return
        _vaultUi.update {
            it.copy(
                destination = VaultDestination.EDITOR,
                draft = EditorDraft(
                    itemId = null,
                    kind = kind,
                    values = template.fields.associate { f -> f.name to "" },
                    url = "",
                    extraUrls = emptyList(),
                    tags = emptyList(),
                    favourite = false,
                ),
                revealed = emptyMap(),
                error = null,
            )
        }
    }

    /** Edit the open item: secret fields are revealed into the draft. */
    fun startEdit() {
        val detail = _vaultUi.value.detail ?: return
        val template = _vaultUi.value.templates.firstOrNull { it.kind == detail.kind }
        viewModelScope.launch {
            try {
                val values = mutableMapOf<String, String>()
                for (f in detail.fields) {
                    values[f.name] = if (f.secret) {
                        runCatching { repository.revealField(detail.id, f.name) }.getOrDefault("")
                    } else {
                        f.value ?: ""
                    }
                }
                // Template fields the item does not carry yet start empty.
                template?.fields?.forEach { spec ->
                    if (!values.containsKey(spec.name)) values[spec.name] = ""
                }
                _vaultUi.update {
                    it.copy(
                        destination = VaultDestination.EDITOR,
                        draft = EditorDraft(
                            itemId = detail.id,
                            kind = detail.kind,
                            values = values,
                            url = detail.urls.firstOrNull() ?: "",
                            extraUrls = detail.urls.drop(1),
                            tags = detail.tags,
                            favourite = detail.favourite,
                        ),
                        error = null,
                    )
                }
            } catch (e: VaultError) {
                _vaultUi.update { it.copy(error = e.toUiError()) }
            } catch (_: Exception) {
                _vaultUi.update { it.copy(error = UiError.GENERIC) }
            }
        }
    }

    fun updateDraft(draft: EditorDraft) {
        _vaultUi.update { it.copy(draft = draft) }
    }

    fun cancelEditor() {
        val wasEditing = _vaultUi.value.draft?.itemId != null
        _vaultUi.update {
            it.copy(
                destination = if (wasEditing) VaultDestination.DETAIL else VaultDestination.LIST,
                draft = null,
                revealed = emptyMap(),
                error = null,
            )
        }
    }

    fun saveDraft() {
        val draft = _vaultUi.value.draft ?: return
        if (_busy.value) return
        val template = _vaultUi.value.templates.firstOrNull { it.kind == draft.kind }
        val missingRequired = template?.fields?.any { spec ->
            spec.required && (draft.values[spec.name] ?: "").isBlank()
        } == true
        if (missingRequired) {
            _vaultUi.update { it.copy(error = UiError.MISSING_REQUIRED) }
            return
        }
        // Only non-blank fields are sent: on add, core stores what is given;
        // on update, an absent optional field means "remove it" (core-ffi
        // apply_update semantics) — identical outcomes, no empty fields stored.
        val fields = template?.fields
            ?.mapNotNull { spec ->
                val value = draft.values[spec.name] ?: ""
                if (value.isBlank()) null else FieldEntryData(spec.name, value)
            }
            ?: emptyList()
        val input = ItemInputData(
            kind = draft.kind,
            fields = fields,
            urls = listOfNotNull(draft.url.trim().takeIf { it.isNotBlank() }) + draft.extraUrls,
            tags = draft.tags,
            favourite = draft.favourite,
        )
        viewModelScope.launch {
            _busy.value = true
            try {
                if (draft.itemId == null) {
                    repository.addItem(input)
                } else {
                    repository.updateItem(draft.itemId, input)
                }
                _vaultUi.update {
                    it.copy(
                        destination = VaultDestination.LIST,
                        draft = null,
                        detail = null,
                        revealed = emptyMap(),
                        totp = null,
                        error = null,
                    )
                }
                refreshItems()
            } catch (e: VaultError) {
                _vaultUi.update { it.copy(error = e.toUiError()) }
            } catch (_: Exception) {
                _vaultUi.update { it.copy(error = UiError.GENERIC) }
            } finally {
                _busy.value = false
            }
        }
    }

    fun deleteItem() {
        val detail = _vaultUi.value.detail ?: return
        if (_busy.value) return
        viewModelScope.launch {
            _busy.value = true
            try {
                repository.deleteItem(detail.id)
                _vaultUi.update {
                    it.copy(
                        destination = VaultDestination.LIST,
                        detail = null,
                        revealed = emptyMap(),
                        totp = null,
                        error = null,
                    )
                }
                refreshItems()
            } catch (e: VaultError) {
                _vaultUi.update { it.copy(error = e.toUiError()) }
            } catch (_: Exception) {
                _vaultUi.update { it.copy(error = UiError.GENERIC) }
            } finally {
                _busy.value = false
            }
        }
    }

    // ── M2: generator ───────────────────────────────────────────────────

    fun openGenerator() {
        _vaultUi.update {
            it.copy(destination = VaultDestination.GENERATOR, generated = null, error = null)
        }
    }

    fun generate(length: Int, symbols: Boolean) {
        viewModelScope.launch {
            try {
                val password = repository.generatePassword(length, symbols)
                _vaultUi.update { it.copy(generated = password) }
            } catch (e: VaultError) {
                _vaultUi.update { it.copy(error = e.toUiError()) }
            } catch (_: Exception) {
                _vaultUi.update { it.copy(error = UiError.GENERIC) }
            }
        }
    }

    // ── M2: health ──────────────────────────────────────────────────────

    fun openHealth() {
        _vaultUi.update {
            it.copy(destination = VaultDestination.HEALTH, health = null, healthLoading = true, error = null)
        }
        viewModelScope.launch {
            try {
                val health = repository.healthReport()
                _vaultUi.update { it.copy(health = health, healthLoading = false) }
            } catch (e: VaultError) {
                _vaultUi.update { it.copy(healthLoading = false, error = e.toUiError()) }
            } catch (_: Exception) {
                _vaultUi.update { it.copy(healthLoading = false, error = UiError.GENERIC) }
            }
        }
    }

    // ── M2: settings navigation ─────────────────────────────────────────

    fun openSettings() {
        _vaultUi.update { it.copy(destination = VaultDestination.SETTINGS, error = null) }
    }

    fun dismissVaultError() {
        _vaultUi.update { it.copy(error = null) }
    }

    // ── shared helpers ──────────────────────────────────────────────────

    private fun runSuspend(
        action: suspend () -> AppState,
        onError: (UiError) -> AppState,
    ) {
        if (_busy.value) return
        viewModelScope.launch {
            _busy.value = true
            try {
                _state.value = action()
            } catch (e: VaultError) {
                _state.value = onError(e.toUiError())
            } catch (_: Exception) {
                // Never surface raw exception text: it could contain paths or
                // library messages. Static message only (repo secrets rule 4).
                _state.value = onError(UiError.GENERIC)
            } finally {
                _busy.value = false
            }
        }
    }
}
