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
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.fragment.app.FragmentActivity
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import com.studge.pass.BuildConfig
import com.studge.pass.R
import com.studge.pass.design.StudgeColors
import com.studge.pass.ui.BiometricGate
import com.studge.pass.ui.theme.StudgeTheme
import com.studge.pass.vault.AndroidVaultRepository
import com.studge.pass.vault.FieldEntryData
import com.studge.pass.vault.ItemInputData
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
        // A1 (work order 2027-01-02): the screen really opened — mark the
        // draft so the ~3 s watchdog does not post a reminder, and cancel any
        // reminder notification for this draft (whether we were launched by
        // the system or by a notification tap).
        if (saveId != -1L) {
            if (SaveRequestRegistry.peek(saveId) != null) {
                SaveRequestRegistry.markOpened(saveId)
            }
            SaveReminder.cancel(this, saveId)
        }
        setContent {
            StudgeTheme {
                SaveConfirmRoot(saveId = saveId)
            }
        }
    }

    @Composable
    private fun SaveConfirmRoot(saveId: Long) {
        val scope = rememberCoroutineScope()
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
        // A3 (work order 2027-01-02): once unlocked, compare the draft with
        // the saved logins for its origin before offering any save.
        val bridge = remember { AutofillVaultBridge() }
        var dupCheck by remember { mutableStateOf<SaveDuplicateCheck?>(null) }

        LaunchedEffect(draft) {
            if (draft == null) {
                setResult(Activity.RESULT_CANCELED)
                finish()
            }
        }
        LaunchedEffect(draft, unlocked) {
            val current = draft
            if (unlocked && current != null && dupCheck == null) {
                dupCheck = bridge.checkSaveDuplicate(current)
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
            UnlockForm(
                title = stringResource(R.string.unlock_to_save_title),
                body = stringResource(R.string.unlock_to_save_body),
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
            when (val check = dupCheck) {
                null -> {
                    // A3: the duplicate check is running (brief).
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(StudgeColors.space6),
                        verticalArrangement = Arrangement.Center,
                    ) {
                        Text(
                            text = stringResource(R.string.save_checking),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                SaveDuplicateCheck.CheckFailed -> {
                    // A3 fail closed: the check could not run, save nothing.
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(StudgeColors.space6),
                        verticalArrangement = Arrangement.Center,
                    ) {
                        Text(
                            text = stringResource(R.string.save_failed),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.error,
                        )
                        Spacer(Modifier.height(StudgeColors.space6))
                        OutlinedButton(
                            onClick = { discard() },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(stringResource(R.string.action_dont_save))
                        }
                    }
                }
                SaveDuplicateCheck.NoLoginForOrigin,
                SaveDuplicateCheck.OtherUsernamesOnly -> {
                    ConfirmSaveForm(
                        draft = current,
                        busy = busy,
                        error = error,
                        onSave = {
                            scope.launch {
                                busy = true
                                error = null
                                // Save through the repository, not the bridge: the
                                // repository persists the store file after every
                                // mutation, so the saved login survives process
                                // death (the bridge writes only the in-memory
                                // session — found in the 13b self-review).
                                val ok = runCatching {
                                    repository.addItem(
                                        ItemInputData(
                                            kind = LOGIN_KIND,
                                            fields = listOf(
                                                FieldEntryData("title", current.title),
                                                FieldEntryData(FIELD_USERNAME, current.username),
                                                FieldEntryData(FIELD_PASSWORD, current.password),
                                            ),
                                            urls = listOfNotNull(current.originUrl),
                                            tags = emptyList(),
                                            favourite = false,
                                        ),
                                    )
                                }.isSuccess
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
                is SaveDuplicateCheck.AlreadySaved -> {
                    // A3: same username and same password — nothing is added.
                    AlreadySavedForm(
                        onDone = {
                            SaveRequestRegistry.take(saveId)
                            setResult(Activity.RESULT_CANCELED)
                            finish()
                        },
                    )
                }
                is SaveDuplicateCheck.SameUsernameOtherPassword -> {
                    // A3: same username, another password — the user chooses.
                    UpdateOrNewForm(
                        title = check.title,
                        busy = busy,
                        error = error,
                        onUpdate = {
                            scope.launch {
                                busy = true
                                error = null
                                val ok = runCatching {
                                    val input = buildUpdateInput(repository, check.itemId, current.password)
                                    if (input != null) {
                                        repository.updateItem(check.itemId, input)
                                    } else {
                                        error("no input")
                                    }
                                }.isSuccess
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
                        onSaveAsNew = {
                            scope.launch {
                                busy = true
                                error = null
                                val ok = runCatching {
                                    repository.addItem(
                                        ItemInputData(
                                            kind = LOGIN_KIND,
                                            fields = listOf(
                                                FieldEntryData("title", current.title),
                                                FieldEntryData(FIELD_USERNAME, current.username),
                                                FieldEntryData(FIELD_PASSWORD, current.password),
                                            ),
                                            urls = listOfNotNull(current.originUrl),
                                            tags = emptyList(),
                                            favourite = false,
                                        ),
                                    )
                                }.isSuccess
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
    }
}

/**
 * A3: build a full editor input for "Update password" — a NORMAL edit
 * through the same repository path the item editor uses
 * (AppViewModel.startEdit reveals every secret field into the draft and
 * saveDraft sends all non-blank template fields; core's apply_update
 * removes absent optional fields, so every template field must be
 * supplied). Only the password changes; title, username, totp, notes,
 * urls (with their match rules), tags and favourite are preserved.
 * Returns null when the item or its template cannot be read.
 */
private suspend fun buildUpdateInput(
    repository: AndroidVaultRepository,
    itemId: String,
    newPassword: String,
): ItemInputData? {
    val view = runCatching { repository.itemView(itemId) }.getOrNull() ?: return null
    val template = runCatching { repository.templates() }
        .getOrNull()
        ?.firstOrNull { it.kind == view.kind }
        ?: return null
    val fields = buildList {
        for (spec in template.fields) {
            if (spec.name == FIELD_PASSWORD) {
                add(FieldEntryData(FIELD_PASSWORD, newPassword))
                continue
            }
            val existing = view.fields.firstOrNull { it.name == spec.name }
            val value = if (existing?.secret == true) {
                runCatching { repository.revealField(itemId, spec.name) }.getOrDefault("")
            } else {
                existing?.value ?: ""
            }
            if (value.isNotBlank()) {
                add(FieldEntryData(spec.name, value))
            }
        }
    }
    return ItemInputData(
        kind = view.kind,
        fields = fields,
        urls = view.urls,
        tags = view.tags,
        favourite = view.favourite,
    )
}

/** A3: "Already saved" — same username and password; nothing is added. */
@Composable
private fun AlreadySavedForm(onDone: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(StudgeColors.space6),
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            text = stringResource(R.string.save_already_title),
            style = MaterialTheme.typography.headlineSmall,
        )
        Spacer(Modifier.height(StudgeColors.space3))
        Text(
            text = stringResource(R.string.save_already_body),
            style = MaterialTheme.typography.bodyMedium,
        )
        Spacer(Modifier.height(StudgeColors.space6))
        Button(onClick = onDone, modifier = Modifier.fillMaxWidth()) {
            Text(stringResource(R.string.save_already_done))
        }
    }
}

/** A3: same username, another password — the user chooses. */
@Composable
private fun UpdateOrNewForm(
    title: String,
    busy: Boolean,
    error: String?,
    onUpdate: () -> Unit,
    onSaveAsNew: () -> Unit,
    onCancel: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(StudgeColors.space6),
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            text = stringResource(R.string.save_update_title),
            style = MaterialTheme.typography.headlineSmall,
        )
        Spacer(Modifier.height(StudgeColors.space3))
        Text(
            text = stringResource(R.string.save_update_body, title),
            style = MaterialTheme.typography.bodyMedium,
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
        Button(onClick = onUpdate, enabled = !busy, modifier = Modifier.fillMaxWidth()) {
            Text(stringResource(R.string.save_update_action))
        }
        Spacer(Modifier.height(StudgeColors.space3))
        OutlinedButton(onClick = onSaveAsNew, enabled = !busy, modifier = Modifier.fillMaxWidth()) {
            Text(stringResource(R.string.save_as_new_action))
        }
        Spacer(Modifier.height(StudgeColors.space3))
        OutlinedButton(onClick = onCancel, enabled = !busy, modifier = Modifier.fillMaxWidth()) {
            Text(stringResource(R.string.action_dont_save))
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
