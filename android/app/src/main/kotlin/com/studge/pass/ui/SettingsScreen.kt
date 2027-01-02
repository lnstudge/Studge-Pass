package com.studge.pass.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import com.studge.pass.R
import com.studge.pass.design.StudgeColors
import com.studge.pass.design.StudgeType
import com.studge.pass.ui.theme.PrimaryButton
import com.studge.pass.vault.AuthKind

/**
 * Settings (M1 stub + M2 auto-lock). Auto-lock writes straight to
 * [AutoLockPrefs]; the [AutoLockManager] re-reads them on every evaluation,
 * so changes apply live. Sync is intentionally absent: the Android vault is
 * local-only until issue #100, and the note says so instead of showing a
 * dead button (founder rule, D-1311 amendment).
 */
@Composable
fun SettingsScreen(
    versionName: String,
    coreVersion: String,
    authKind: AuthKind,
    unlocked: Boolean,
    onLock: () -> Unit,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    var config by remember { mutableStateOf(AutoLockPrefs.read(context)) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(StudgeColors.space6),
    ) {
        Text(
            text = stringResource(R.string.settings_title),
            // E6: settings title is 18 px on Android (no 32 px token).
            style = MaterialTheme.typography.titleMedium.copy(fontSize = StudgeType.fontSizeInput),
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
        HorizontalDivider(Modifier.padding(vertical = StudgeColors.space3))

        // ── Auto-lock (founder rules for 13a M2) ──
        Text(
            text = stringResource(R.string.settings_autolock_title),
            style = MaterialTheme.typography.titleMedium,
        )
        Spacer(Modifier.height(StudgeColors.space2))
        Text(
            text = stringResource(R.string.settings_idle_timeout),
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Row {
            AutoLockConfig.IDLE_OPTIONS.forEach { minutes ->
                OptionChip(
                    label = stringResource(R.string.settings_minutes, minutes),
                    selected = config.idleTimeoutMinutes == minutes,
                    onClick = {
                        config = config.copy(idleTimeoutMinutes = minutes)
                        AutoLockPrefs.write(context, config)
                    },
                )
            }
        }
        Spacer(Modifier.height(StudgeColors.space2))
        Text(
            text = stringResource(R.string.settings_background_grace),
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Row {
            AutoLockConfig.GRACE_OPTIONS.forEach { seconds ->
                OptionChip(
                    label = graceLabelRes(seconds),
                    selected = config.backgroundGraceSeconds == seconds,
                    onClick = {
                        config = config.copy(backgroundGraceSeconds = seconds)
                        AutoLockPrefs.write(context, config)
                    },
                )
            }
        }
        Spacer(Modifier.height(StudgeColors.space2))
        Text(
            text = stringResource(R.string.settings_autolock_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        HorizontalDivider(Modifier.padding(vertical = StudgeColors.space3))

        SettingsRow(
            label = stringResource(R.string.settings_sync),
            value = stringResource(R.string.settings_sync_later),
        )
        Spacer(Modifier.height(StudgeColors.space6))

        if (unlocked) {
            PrimaryButton(onClick = onLock, modifier = Modifier.fillMaxWidth()) {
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
private fun OptionChip(label: String, selected: Boolean, onClick: () -> Unit) {
    OutlinedButton(
        onClick = onClick,
        modifier = Modifier.padding(end = StudgeColors.space1),
    ) {
        Text(
            text = label,
            color = if (selected) {
                MaterialTheme.colorScheme.primary
            } else {
                MaterialTheme.colorScheme.onSurface
            },
        )
    }
}

@Composable
private fun graceLabelRes(seconds: Int): String = when (seconds) {
    0 -> stringResource(R.string.settings_grace_immediately)
    60 -> stringResource(R.string.settings_grace_1min)
    300 -> stringResource(R.string.settings_grace_5min)
    else -> stringResource(R.string.settings_grace_seconds, seconds)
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
