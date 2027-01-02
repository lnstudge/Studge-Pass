package com.studge.pass

import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.fragment.app.FragmentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.background
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.PointerEventType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.viewmodel.compose.viewModel
import com.studge.pass.autofill.SaveConfirmActivity
import com.studge.pass.autofill.SaveRequestRegistry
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

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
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

                // A1 (work order 2027-01-02): without the notification
                // permission no reminder can be posted, so a save draft the
                // confirmation screen never opened is shown here instead —
                // the next time the app is opened, while the draft is still
                // valid (memory-only, 5-minute limit).
                var pendingSaveId by remember { mutableStateOf<Long?>(null) }
                LifecycleEventEffect(Lifecycle.Event.ON_RESUME) {
                    pendingSaveId = SaveRequestRegistry.firstPendingUnopened()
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
                    Column(Modifier.fillMaxSize()) {
                        val pending = pendingSaveId
                        if (pending != null) {
                            PendingSaveBanner(
                                onReview = {
                                    pendingSaveId = null
                                    startActivity(
                                        Intent(this@MainActivity, SaveConfirmActivity::class.java)
                                            .putExtra(SaveConfirmActivity.EXTRA_SAVE_ID, pending),
                                    )
                                },
                            )
                        }
                        Box(Modifier.weight(1f)) {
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
    }
}

class AppViewModelFactory(private val repository: VaultRepository) : ViewModelProvider.Factory {
    override fun <T : ViewModel> create(modelClass: Class<T>): T {
        require(modelClass.isAssignableFrom(AppViewModel::class.java)) { "unknown ViewModel class" }
        @Suppress("UNCHECKED_CAST")
        return AppViewModel(repository) as T
    }
}

/**
 * A1 (work order 2027-01-02): shown when a save draft is still waiting and
 * the confirmation screen never opened (notification permission missing or
 * notification dismissed). The banner itself shows no website, username or
 * password — "Review" opens the same confirmation screen, which does.
 */
@Composable
private fun PendingSaveBanner(onReview: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surfaceVariant)
            .padding(
                horizontal = com.studge.pass.design.StudgeColors.space4,
                vertical = com.studge.pass.design.StudgeColors.space2,
            ),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = stringResource(R.string.pending_save_banner),
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.weight(1f),
        )
        TextButton(onClick = onReview) {
            Text(stringResource(R.string.pending_save_review))
        }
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
