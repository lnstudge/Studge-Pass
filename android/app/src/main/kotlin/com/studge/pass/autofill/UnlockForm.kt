package com.studge.pass.autofill

import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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

/**
 * The password-gate form shared by the autofill save confirmation and the
 * autofill auth (unlock-to-fill) activities (13b). One implementation so
 * the two flows cannot drift apart; the copy comes from the caller.
 */
@Composable
fun UnlockForm(
    title: String,
    body: String,
    busy: Boolean,
    error: String?,
    onUnlock: (String) -> Unit,
    onCancel: () -> Unit,
) {
    // Plain remember, NOT rememberSaveable: the master password must never
    // be written into Android's saved instance state (the Bundle lives in
    // the system task record). Honest limitation: a Kotlin String cannot be
    // reliably wiped from memory once created — this change keeps the
    // password out of saved state and clears the field on stop/dispose, but
    // it does not guarantee erasure from the heap. See THREAT_MODEL.
    var password by remember { mutableStateOf("") }
    // Clear the field when the screen stops (background, close, lock) so a
    // typed password never survives on screen longer than the flow needs.
    // LocalActivity comes from activity-compose (already a dependency); the
    // activity is a LifecycleOwner.
    val activity = LocalActivity.current
    DisposableEffect(activity) {
        val owner = activity as? LifecycleOwner
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) password = ""
        }
        owner?.lifecycle?.addObserver(observer)
        onDispose { owner?.lifecycle?.removeObserver(observer) }
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            // Keep the Unlock button reachable while the keyboard is open:
            // pad against the IME and let the form scroll on short screens
            // (guarded by unlockButtonReachableWithKeyboardOpen).
            .imePadding()
            .verticalScroll(rememberScrollState())
            .padding(StudgeColors.space6),
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.headlineSmall,
        )
        Spacer(Modifier.height(StudgeColors.space3))
        Text(
            text = body,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(StudgeColors.space6))
        OutlinedTextField(
            value = password,
            onValueChange = { password = it },
            label = { Text(stringResource(R.string.master_password)) },
            visualTransformation = PasswordVisualTransformation(),
            singleLine = true,
            keyboardOptions = KeyboardOptions(
                keyboardType = KeyboardType.Password,
                imeAction = ImeAction.Done,
                autoCorrectEnabled = false,
            ),
            keyboardActions = KeyboardActions(
                // Done submits only when the password is not empty and no
                // unlock is already running.
                onDone = { if (password.isNotEmpty() && !busy) onUnlock(password) },
            ),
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
