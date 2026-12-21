package com.studge.pass.autofill

import android.app.Activity
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.fragment.app.FragmentActivity
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import com.studge.pass.BuildConfig
import com.studge.pass.R
import com.studge.pass.design.StudgeColors
import com.studge.pass.ui.BiometricGate
import com.studge.pass.ui.theme.StudgeTheme
import com.studge.pass.vault.AndroidVaultRepository
import com.studge.pass.vault.SharedVaultSession
import com.studge.pass.vault.VaultError
import kotlinx.coroutines.launch

/**
 * The save-confirmation UI for autofill save requests (13b, SPEC §12.3).
 * Launched by the system from the autofilled app's context via
 * [android.service.autofill.SaveCallback.onSuccess(IntentSender)]; the
 * activity performs the save itself and returns [Activity.RESULT_OK] —
 * nothing is saved without the user's explicit tap.
 *
 * Security baseline: FLAG_SECURE on the window (R-1303, same guard as
 * MainActivity); the draft travels in-process through
 * [SaveRequestRegistry], never in Intent extras; when the vault is locked
 * the activity unlocks first (same repository + Keystore gate as the app)
 * and only then shows the confirmation.
 */
class SaveConfirmActivity : FragmentActivity() {

    companion object {
        const val EXTRA_SAVE_ID = "com.studge.pass.extra.SAVE_ID"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (!BuildConfig.ALLOW_SCREENSHOTS) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        val saveId = intent.getLongExtra(EXTRA_SAVE_ID, -1L)
        setContent {
            StudgeTheme {
                SaveConfirmRoot(saveId = saveId)
            }
        }
    }

    @Composable
    private fun SaveConfirmRoot(saveId: Long) {
        val scope = rememberCoroutineScope()
        val bridge = remember { AutofillVaultBridge() }
        val repository = remember {
            AndroidVaultRepository(
                context = applicationContext,
                gate = BiometricGate(this@SaveConfirmActivity),
            )
        }
        var draft by remember { mutableStateOf(SaveRequestRegistry.peek(saveId)) }
        var unlocked by remember { mutableStateOf(SharedVaultSession.isUnlocked()) }
        var busy by remember { mutableStateOf(false) }
        var error by remember { mutableStateOf<String?>(null) }

        // Missing/expired draft: nothing to confirm, leave quietly.
        LaunchedEffect(draft) {
            if (draft == null) {
                setResult(Activity.RESULT_CANCELED)
                finish()
            }
        }

        fun discard() {
            SaveRequestRegistry.take(saveId)
            setResult(Activity.RESULT_CANCELED)
            finish()
        }

        BackHandler { discard() }

        val current = draft
        if (current == null) return

        if (!unlocked) {
            UnlockToSaveForm(
                busy = busy,
                error = error,
                onUnlock = { password ->
                    scope.launch {
                        busy = true
                        error = null
                        try {
                            repository.unlock(password)
                            unlocked = SharedVaultSession.isUnlocked()
                        } catch (e: VaultError) {
                            error = getString(R.string.unlock_failed)
                        } finally {
                            busy = false
                        }
                    }
                },
                onCancel = { discard() },
            )
        } else {
            ConfirmSaveForm(
                draft = current,
                busy = busy,
                error = error,
                onSave = {
                    scope.launch {
                        busy = true
                        error = null
                        val ok = bridge.addLogin(current)
                        busy = false
                        if (ok) {
                            SaveRequestRegistry.take(saveId)
                            setResult(Activity.RESULT_OK)
                            finish()
                        } else {
                            error = getString(R.string.save_failed)
                        }
                    }
                },
                onCancel = { discard() },
            )
        }
    }
}

@Composable
private fun UnlockToSaveForm(
    busy: Boolean,
    error: String?,
    onUnlock: (String) -> Unit,
    onCancel: () -> Unit,
) {
    var password by rememberSaveable { mutableStateOf("") }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(StudgeColors.space6),
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            text = stringResource(R.string.unlock_to_save_title),
            style = MaterialTheme.typography.headlineSmall,
        )
        Spacer(Modifier.height(StudgeColors.space3))
        Text(
            text = stringResource(R.string.unlock_to_save_body),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(StudgeColors.space6))
        OutlinedTextField(
            value = password,
            onValueChange = { password = it },
            label = { Text(stringResource(R.string.master_password)) },
            visualTransformation = PasswordVisualTransformation(),
            modifier = Modifier.fillMaxWidth(),
        )
        if (error != null) {
            Spacer(Modifier.height(StudgeColors.space3))
            Text(
                text = error,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error,
            )
        }
        Spacer(Modifier.height(StudgeColors.space6))
        Button(
            onClick = { onUnlock(password) },
            enabled = !busy && password.isNotEmpty(),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(stringResource(R.string.unlock))
        }
        Spacer(Modifier.height(StudgeColors.space3))
        OutlinedButton(onClick = onCancel, modifier = Modifier.fillMaxWidth()) {
            Text(stringResource(R.string.cancel))
        }
    }
}

@Composable
private fun ConfirmSaveForm(
    draft: SaveDraft,
    busy: Boolean,
    error: String?,
    onSave: () -> Unit,
    onCancel: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(StudgeColors.space6),
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            text = stringResource(R.string.save_login_title),
            style = MaterialTheme.typography.headlineSmall,
        )
        Spacer(Modifier.height(StudgeColors.space3))
        Text(
            text = stringResource(R.string.save_login_site, draft.title),
            style = MaterialTheme.typography.bodyMedium,
        )
        Text(
            text = stringResource(R.string.save_login_username, draft.username),
            style = MaterialTheme.typography.bodyMedium,
        )
        Text(
            text = stringResource(R.string.save_login_password_masked),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (error != null) {
            Spacer(Modifier.height(StudgeColors.space3))
            Text(
                text = error,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error,
            )
        }
        Spacer(Modifier.height(StudgeColors.space6))
        Button(
            onClick = onSave,
            enabled = !busy,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(stringResource(R.string.action_save))
        }
        Spacer(Modifier.height(StudgeColors.space3))
        OutlinedButton(onClick = onCancel, enabled = !busy, modifier = Modifier.fillMaxWidth()) {
            Text(stringResource(R.string.action_dont_save))
        }
    }
}
