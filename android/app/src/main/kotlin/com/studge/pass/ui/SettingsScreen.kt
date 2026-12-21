package com.studge.pass.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import com.studge.pass.R
import com.studge.pass.design.StudgeColors
import com.studge.pass.vault.AuthKind

/** Settings stub for M1: storage facts, unlock-guard status, lock action. */
@Composable
fun SettingsScreen(
    versionName: String,
    coreVersion: String,
    authKind: AuthKind,
    unlocked: Boolean,
    onLock: () -> Unit,
    onBack: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(StudgeColors.space6),
    ) {
        Text(
            text = stringResource(R.string.settings_title),
            style = MaterialTheme.typography.headlineMedium,
        )
        Spacer(Modifier.height(StudgeColors.space6))

        SettingsRow(
            label = stringResource(R.string.settings_version),
            value = "$versionName (core $coreVersion)",
        )
        HorizontalDivider(Modifier.padding(vertical = StudgeColors.space3))
        SettingsRow(
            label = stringResource(R.string.settings_storage),
            value = stringResource(R.string.settings_storage_value),
        )
        HorizontalDivider(Modifier.padding(vertical = StudgeColors.space3))
        SettingsRow(
            label = stringResource(R.string.settings_unlock_guard),
            value = when (authKind) {
                AuthKind.BIOMETRIC -> stringResource(R.string.settings_guard_biometric)
                AuthKind.DEVICE_CREDENTIAL -> stringResource(R.string.settings_guard_credential)
                AuthKind.NONE -> stringResource(R.string.settings_guard_none)
            },
        )
        Spacer(Modifier.height(StudgeColors.space6))

        if (unlocked) {
            Button(onClick = onLock, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.settings_lock))
            }
            Spacer(Modifier.height(StudgeColors.space3))
        }
        OutlinedButton(onClick = onBack, modifier = Modifier.fillMaxWidth()) {
            Text(stringResource(R.string.settings_back))
        }
    }
}

@Composable
private fun SettingsRow(label: String, value: String) {
    Column {
        Text(
            text = label,
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(StudgeColors.space1))
        Text(text = value, style = MaterialTheme.typography.bodyMedium)
    }
}
