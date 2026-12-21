package com.studge.pass

import android.os.Bundle
import android.view.WindowManager
import androidx.fragment.app.FragmentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.compose.viewModel
import com.studge.pass.ui.AppState
import com.studge.pass.ui.AppViewModel
import com.studge.pass.ui.BiometricGate
import com.studge.pass.ui.OnboardingScreen
import com.studge.pass.ui.SecretRevealScreen
import com.studge.pass.ui.SettingsScreen
import com.studge.pass.ui.UnlockScreen
import com.studge.pass.ui.VaultScreen
import com.studge.pass.ui.theme.StudgeTheme
import com.studge.pass.vault.AndroidVaultRepository
import com.studge.pass.vault.VaultRepository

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
                AppRoot(
                    state = state,
                    busy = busy,
                    viewModel = viewModel,
                    repository = repository,
                )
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

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AppRoot(
    state: AppState,
    busy: Boolean,
    viewModel: AppViewModel,
    repository: VaultRepository,
) {
    var showSettings by rememberSaveable { mutableStateOf(false) }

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

        is AppState.Unlocked -> {
            if (showSettings) {
                SettingsScreen(
                    versionName = BuildConfig.VERSION_NAME,
                    coreVersion = repository.coreVersion(),
                    authKind = repository.authKind(),
                    unlocked = true,
                    onLock = {
                        viewModel.lock()
                        showSettings = false
                    },
                    onBack = { showSettings = false },
                )
            } else {
                Scaffold(
                    topBar = {
                        TopAppBar(
                            title = { Text(stringResource(R.string.nav_vault)) },
                            actions = {
                                TextButton(onClick = { showSettings = true }) {
                                    Text(stringResource(R.string.nav_settings))
                                }
                            },
                        )
                    },
                ) { padding ->
                    androidx.compose.foundation.layout.Box(Modifier.padding(padding)) {
                        VaultScreen(status = s.status)
                    }
                }
            }
        }
    }
}
