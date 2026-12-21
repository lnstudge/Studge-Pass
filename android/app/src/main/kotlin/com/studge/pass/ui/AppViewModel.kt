package com.studge.pass.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.studge.pass.vault.AccountSecrets
import com.studge.pass.vault.PasswordRules
import com.studge.pass.vault.UiError
import com.studge.pass.vault.VaultError
import com.studge.pass.vault.VaultRepository
import com.studge.pass.vault.VaultStatus
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/** The M1 screen state machine (13a app shell milestone 1). */
sealed interface AppState {
    data object Loading : AppState

    /** No account yet: the onboarding form. */
    data class Onboarding(val error: UiError? = null, val passwordProblem: PasswordRules.Problem? = null) : AppState

    /** Account created; the Secret Key is shown once before persisting. */
    data class SecretReveal(val secrets: AccountSecrets) : AppState

    /** Account exists but the vault is locked. */
    data class Locked(val error: UiError? = null) : AppState

    /** Unlocked; M1 shows the empty vault state, M2 adds the item list. */
    data class Unlocked(val status: VaultStatus) : AppState
}

class AppViewModel(private val repository: VaultRepository) : ViewModel() {

    private val _state = MutableStateFlow<AppState>(AppState.Loading)
    val state: StateFlow<AppState> = _state.asStateFlow()

    private val _busy = MutableStateFlow(false)
    val busy: StateFlow<Boolean> = _busy.asStateFlow()

    init {
        _state.value = if (repository.hasAccount()) AppState.Locked() else AppState.Onboarding()
    }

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
                AppState.Unlocked(status)
            },
            { error -> AppState.Locked(error = error) },
        )
    }

    fun lock() {
        repository.lock()
        _state.value = AppState.Locked()
    }

    fun dismissError() {
        _state.value = when (val s = _state.value) {
            is AppState.Onboarding -> s.copy(error = null, passwordProblem = null)
            is AppState.Locked -> s.copy(error = null)
            else -> s
        }
    }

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
