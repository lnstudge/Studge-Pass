package com.studge.pass.ui

import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import com.studge.pass.R
import com.studge.pass.design.StudgeColors
import com.studge.pass.ui.theme.PrimaryButton
import com.studge.pass.vault.UiError

/** Unlock form for an existing account (13a app shell M1). */
@Composable
fun UnlockScreen(
    state: AppState.Locked,
    busy: Boolean,
    onUnlock: (password: String) -> Unit,
) {
    // Plain remember, not rememberSaveable: the master password must never be
    // written into Android's saved screen state (saved-state Bundle). Kotlin
    // Strings also cannot be reliably wiped from memory once created (see
    // docs/THREAT_MODEL.md), so the field is additionally cleared on lock and
    // when the screen stops, to shorten the window the value exists at all.
    var password by remember { mutableStateOf("") }
    val activity = LocalActivity.current
    DisposableEffect(activity) {
        val owner = activity as? LifecycleOwner
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) {
                password = ""
            }
        }
        owner?.lifecycle?.addObserver(observer)
        onDispose { owner?.lifecycle?.removeObserver(observer) }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(StudgeColors.space6),
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            text = stringResource(R.string.unlock_title),
            style = MaterialTheme.typography.headlineMedium,
        )
        Spacer(Modifier.height(StudgeColors.space3))
        Text(
            text = stringResource(R.string.unlock_subtitle),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(StudgeColors.space6))
        OutlinedTextField(
            value = password,
            onValueChange = { password = it },
            label = { Text(stringResource(R.string.master_password)) },
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(
                keyboardType = KeyboardType.Password,
                imeAction = ImeAction.Done,
            ),
            keyboardActions = KeyboardActions(
                onDone = {
                    if (password.isNotEmpty() && !busy) {
                        onUnlock(password)
                    }
                },
            ),
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(StudgeColors.space4))
        PrimaryButton(
            onClick = { onUnlock(password) },
            enabled = !busy && password.isNotEmpty(),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                if (busy) stringResource(R.string.unlocking)
                else stringResource(R.string.unlock)
            )
        }
        val errorMessage = when (state.error) {
            UiError.WRONG_CREDENTIALS -> stringResource(R.string.unlock_failed)
            UiError.AUTH_CANCELLED -> stringResource(R.string.error_generic)
            UiError.STORAGE, UiError.MISSING_REQUIRED, UiError.GENERIC, null -> null
        }
        if (errorMessage != null) {
            Spacer(Modifier.height(StudgeColors.space4))
            Text(
                text = errorMessage,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }
    }
}
