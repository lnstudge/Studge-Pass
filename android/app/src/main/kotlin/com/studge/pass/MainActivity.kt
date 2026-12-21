package com.studge.pass

import android.os.Bundle
import android.view.WindowManager
import androidx.fragment.app.FragmentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.PointerEventType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.compose.viewModel
import com.studge.pass.ui.AppState
import com.studge.pass.ui.AppViewModel
import com.studge.pass.ui.AutoLockManager
import com.studge.pass.ui.BiometricGate
import com.studge.pass.ui.GeneratorScreen
import com.studge.pass.ui.HealthScreen
import com.studge.pass.ui.ItemDetailScreen
import com.studge.pass.ui.ItemEditorScreen
import com.studge.pass.ui.OnboardingScreen
import com.studge.pass.ui.SecretRevealScreen
import com.studge.pass.ui.SettingsScreen
import com.studge.pass.ui.UnlockScreen
import com.studge.pass.ui.VaultListScreen
import com.studge.pass.ui.theme.StudgeTheme
import com.studge.pass.vault.AndroidVaultRepository
import com.studge.pass.vault.VaultDestination
import com.studge.pass.vault.VaultRepository
import com.studge.pass.vault.VaultStatus
import com.studge.pass.vault.VaultUiState

class MainActivity : FragmentActivity() {

    companion object {
        /**
         * Set by the autofill service's authentication intent (13b,
         * SPEC §12.3): when the vault unlocks in this mode the activity
         * returns RESULT_OK so the system re-issues the fill request.
         */
        const val EXTRA_AUTOFILL_AUTH = "com.studge.pass.extra.AUTOFILL_AUTH"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val autofillAuthMode = intent.getBooleanExtra(EXTRA_AUTOFILL_AUTH, false)
        // R-1303 (SPEC §12.1): every screen of this app can show secrets, so
        // the whole window is excluded from recents, screenshots and screen
        // shares — not only the screens that currently display a secret.
        // ALLOW_SCREENSHOTS exists only in debug builds started with
        // -PscreenshotMode=true (docs screenshots); release is hard-coded
        // false in app/build.gradle.kts.
        if (!BuildConfig.ALLOW_SCREENSHOTS) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }

        setContent {
            StudgeTheme {
                val repository = remember {
                    AndroidVaultRepository(
                        context = applicationContext,
                        gate = BiometricGate(this@MainActivity),
                    )
                }
                val factory = remember { AppViewModelFactory(repository) }
                val viewModel: AppViewModel = viewModel(factory = factory)
                val state by viewModel.state.collectAsState()
                val busy by viewModel.busy.collectAsState()
                val vaultUi by viewModel.vaultUi.collectAsState()

                // Autofill auth mode (13b): once the vault is unlocked,
                // report success and close so the system re-issues the
                // fill request; with no account there is nothing to
                // unlock into, so cancel. Normal launcher use is
                // unaffected (autofillAuthMode is false).
                LaunchedEffect(state, autofillAuthMode) {
                    if (autofillAuthMode) {
                        when (state) {
                            is AppState.Unlocked -> {
                                setResult(RESULT_OK)
                                finish()
                            }
                            is AppState.Onboarding -> {
                                setResult(RESULT_CANCELED)
                                finish()
                            }
                            else -> Unit
                        }
                    }
                }

                // Auto-lock (founder rules for 13a M2): app-level background
                // grace via ProcessLifecycleOwner, idle timeout reset by any
                // touch, immediate lock on screen off. Locking drops the
                // session through core-ffi lock() and clears decrypted state.
                val autoLock = remember {
                    AutoLockManager(
                        context = applicationContext,
                        isUnlocked = { viewModel.state.value is AppState.Unlocked },
                        onLock = { viewModel.lock() },
                    )
                }
                DisposableEffect(Unit) {
                    autoLock.start()
                    onDispose { autoLock.stop() }
                }

                // Any touch resets the idle timer (observed, never consumed).
                Box(
                    modifier = Modifier.pointerInput(Unit) {
                        awaitPointerEventScope {
                            while (true) {
                                val event = awaitPointerEvent()
                                if (event.type == PointerEventType.Press) {
                                    autoLock.noteInteraction()
                                }
                            }
                        }
                    },
                ) {
                    AppRoot(
                        state = state,
                        busy = busy,
                        vaultUi = vaultUi,
                        viewModel = viewModel,
                        repository = repository,
                    )
                }
            }
        }
    }
}

class AppViewModelFactory(private val repository: VaultRepository) : ViewModelProvider.Factory {
    override fun <T : ViewModel> create(modelClass: Class<T>): T {
        require(modelClass.isAssignableFrom(AppViewModel::class.java)) { "unknown ViewModel class" }
        @Suppress("UNCHECKED_CAST")
        return AppViewModel(repository) as T
    }
}

@Composable
private fun AppRoot(
    state: AppState,
    busy: Boolean,
    vaultUi: VaultUiState,
    viewModel: AppViewModel,
    repository: VaultRepository,
) {
    when (val s = state) {
        is AppState.Loading -> {
            Text(
                text = stringResource(R.string.app_name),
                style = MaterialTheme.typography.titleLarge,
                modifier = Modifier.padding(com.studge.pass.design.StudgeColors.space6),
            )
        }

        is AppState.Onboarding -> OnboardingScreen(
            state = s,
            busy = busy,
            onCreate = { password, confirm -> viewModel.createAccount(password, confirm) },
        )

        is AppState.SecretReveal -> SecretRevealScreen(
            secrets = s.secrets,
            busy = busy,
            onConfirmSaved = { viewModel.confirmSecretSaved() },
        )

        is AppState.Locked -> UnlockScreen(
            state = s,
            busy = busy,
            onUnlock = { password -> viewModel.unlock(password) },
        )

        is AppState.Unlocked -> VaultRoot(
            status = s.status,
            busy = busy,
            ui = vaultUi,
            viewModel = viewModel,
            repository = repository,
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun VaultRoot(
    status: VaultStatus,
    busy: Boolean,
    ui: VaultUiState,
    viewModel: AppViewModel,
    repository: VaultRepository,
) {
    when (ui.destination) {
        VaultDestination.LIST -> Scaffold(
            topBar = {
                TopAppBar(
                    title = { Text(stringResource(R.string.nav_vault)) },
                    actions = {
                        TextButton(onClick = { viewModel.openHealth() }) {
                            Text(stringResource(R.string.nav_health))
                        }
                        TextButton(onClick = { viewModel.openGenerator() }) {
                            Text(stringResource(R.string.nav_generator))
                        }
                        TextButton(onClick = { viewModel.openSettings() }) {
                            Text(stringResource(R.string.nav_settings))
                        }
                    },
                )
            },
            floatingActionButton = {
                FloatingActionButton(
                    onClick = { viewModel.startAdd("login") },
                    modifier = Modifier.testTag("fab_add"),
                ) {
                    Text(stringResource(R.string.add_item))
                }
            },
        ) { padding ->
            VaultListScreen(
                ui = ui,
                itemCount = status.itemCount,
                onQueryChange = { viewModel.setQuery(it) },
                onOpenItem = { viewModel.openItem(it) },
                modifier = Modifier.padding(padding),
            )
        }

        VaultDestination.DETAIL -> ItemDetailScreen(
            ui = ui,
            onBack = { viewModel.backToList() },
            onReveal = { viewModel.revealField(it) },
            onRefreshTotp = { viewModel.refreshTotp() },
            onEdit = { viewModel.startEdit() },
            onDelete = { viewModel.deleteItem() },
        )

        VaultDestination.EDITOR -> ItemEditorScreen(
            ui = ui,
            busy = busy,
            onDraftChange = { viewModel.updateDraft(it) },
            onKindChange = { viewModel.startAdd(it) },
            onSave = { viewModel.saveDraft() },
            onCancel = { viewModel.cancelEditor() },
        )

        VaultDestination.GENERATOR -> GeneratorScreen(
            ui = ui,
            onGenerate = { length, symbols -> viewModel.generate(length, symbols) },
            onBack = { viewModel.backToList() },
        )

        VaultDestination.HEALTH -> HealthScreen(
            ui = ui,
            onBack = { viewModel.backToList() },
        )

        VaultDestination.SETTINGS -> SettingsScreen(
            versionName = BuildConfig.VERSION_NAME,
            coreVersion = repository.coreVersion(),
            authKind = repository.authKind(),
            unlocked = true,
            onLock = { viewModel.lock() },
            onBack = { viewModel.backToList() },
        )
    }
}
