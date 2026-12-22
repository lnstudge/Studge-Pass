package com.studge.pass.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import com.studge.pass.R
import com.studge.pass.design.StudgeColors
import com.studge.pass.ui.theme.PrimaryButton
import com.studge.pass.vault.PasswordRules
import com.studge.pass.vault.UiError

/** Onboarding form: create the master password (13a app shell M1). */
@Composable
fun OnboardingScreen(
    state: AppState.Onboarding,
    busy: Boolean,
    onCreate: (password: String, confirm: String) -> Unit,
) {
    var password by rememberSaveable { mutableStateOf("") }
    var confirm by rememberSaveable { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(StudgeColors.space6),
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            text = stringResource(R.string.onboarding_title),
            style = MaterialTheme.typography.headlineMedium,
        )
        Spacer(Modifier.height(StudgeColors.space3))
        Text(
            text = stringResource(R.string.onboarding_subtitle),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(StudgeColors.space6))
        OutlinedTextField(
            value = password,
            onValueChange = { password = it },
            label = { Text(stringResource(R.string.master_password)) },
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(StudgeColors.space4))
        OutlinedTextField(
            value = confirm,
            onValueChange = { confirm = it },
            label = { Text(stringResource(R.string.confirm_password)) },
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(StudgeColors.space4))
        PrimaryButton(
            onClick = { onCreate(password, confirm) },
            enabled = !busy,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                if (busy) stringResource(R.string.creating_vault)
                else stringResource(R.string.create_vault)
            )
        }
        OnboardingError(state)
    }
}

@Composable
private fun OnboardingError(state: AppState.Onboarding) {
    val message = when {
        state.passwordProblem == PasswordRules.Problem.TOO_SHORT ->
            stringResource(R.string.password_too_short)
        state.passwordProblem == PasswordRules.Problem.MISMATCH ->
            stringResource(R.string.password_mismatch)
        state.error == UiError.GENERIC -> stringResource(R.string.error_generic)
        state.error == UiError.STORAGE -> stringResource(R.string.error_generic)
        else -> null
    }
    if (message != null) {
        Spacer(Modifier.height(StudgeColors.space4))
        Text(
            text = message,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.error,
        )
    }
}
