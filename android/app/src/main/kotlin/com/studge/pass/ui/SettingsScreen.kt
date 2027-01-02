package com.studge.pass.ui

import android.Manifest
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import com.studge.pass.R
import com.studge.pass.autofill.StudgeAutofillService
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

    // ── Autofill + notification permission state (A1, work order
    // 2027-01-02) ── refreshed on every resume: the user may have changed
    // either in the system dialog this screen opened.
    var autofillEnabled by remember { mutableStateOf(isOurAutofillService(context)) }
    var notificationsGranted by remember { mutableStateOf(hasNotificationPermission(context)) }
    val notificationPermissionLauncher =
        rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            notificationsGranted = granted
        }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) {
        autofillEnabled = isOurAutofillService(context)
        notificationsGranted = hasNotificationPermission(context)
    }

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

        // ── Autofill (A1, work order 2027-01-02) ──
        Text(
            text = stringResource(R.string.settings_autofill_title),
            style = MaterialTheme.typography.titleMedium,
        )
        Spacer(Modifier.height(StudgeColors.space2))
        Text(
            text = stringResource(
                if (autofillEnabled) R.string.settings_autofill_status_on
                else R.string.settings_autofill_status_off,
            ),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (!autofillEnabled) {
            Spacer(Modifier.height(StudgeColors.space2))
            OutlinedButton(
                onClick = { turnOnAutofill(context) },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(stringResource(R.string.settings_autofill_turn_on))
            }
        }
        Spacer(Modifier.height(StudgeColors.space3))

        // Notification permission (Android 13+): asked here, where autofill
        // is turned on, with one sentence that says why (A1).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            Text(
                text = stringResource(R.string.settings_notifications_title),
                style = MaterialTheme.typography.titleMedium,
            )
            Spacer(Modifier.height(StudgeColors.space2))
            if (notificationsGranted) {
                Text(
                    text = stringResource(R.string.settings_notifications_granted),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                Text(
                    text = stringResource(R.string.settings_notifications_why),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(StudgeColors.space2))
                OutlinedButton(
                    onClick = {
                        notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(stringResource(R.string.settings_notifications_allow))
                }
            }
            Spacer(Modifier.height(StudgeColors.space3))
        }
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

/** True when Studge Pass is the device's enabled autofill service (A1). */
private fun isOurAutofillService(context: Context): Boolean {
    val current = Settings.Secure.getString(context.contentResolver, "autofill_service")
        ?: return false
    val ours = ComponentName(context, StudgeAutofillService::class.java).flattenToString()
    return current == ours
}

/** Notification permission state; always true below Android 13 (A1). */
private fun hasNotificationPermission(context: Context): Boolean =
    Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
        ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.POST_NOTIFICATIONS,
        ) == PackageManager.PERMISSION_GRANTED

/**
 * Open the system flow that lets the user approve Studge Pass as the
 * autofill service (A1). API 29+ has the official request-set action; on
 * API 28 the AOSP settings action string is used with a safe fallback.
 */
private fun turnOnAutofill(context: Context) {
    val intent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
        Intent(
            Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE,
            Uri.parse("package:${context.packageName}"),
        )
    } else {
        Intent("android.settings.AUTOFILL_SETTINGS")
    }
    runCatching { context.startActivity(intent) }.onFailure {
        runCatching { context.startActivity(Intent(Settings.ACTION_SETTINGS)) }
    }
}
