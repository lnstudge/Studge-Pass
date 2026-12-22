package com.studge.pass.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import com.studge.pass.R
import com.studge.pass.design.StudgeColors
import com.studge.pass.util.SensitiveClipboard
import com.studge.pass.vault.ItemFieldData
import com.studge.pass.vault.VaultUiState
import kotlinx.coroutines.delay

/**
 * Item detail (M2). Secret values appear only after an explicit reveal and
 * are held in [VaultUiState.revealed]; copy goes through
 * [SensitiveClipboard] (30 s OS-clipboard clear, SPEC §12.5). The TOTP code
 * refreshes itself at each period boundary.
 */
@Composable
fun ItemDetailScreen(
    ui: VaultUiState,
    onBack: () -> Unit,
    onReveal: (String) -> Unit,
    onRefreshTotp: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val detail = ui.detail ?: return
    val context = LocalContext.current
    var confirmDelete by remember { mutableStateOf(false) }

    // Re-fetch the TOTP code when the current period ends.
    val totp = ui.totp
    LaunchedEffect(totp) {
        if (totp != null) {
            delay(totp.remainingSeconds * 1000L + 250L)
            onRefreshTotp()
        }
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(StudgeColors.space4),
    ) {
        TextButton(onClick = onBack) { Text(stringResource(R.string.nav_back)) }
        Text(text = detail.title, style = MaterialTheme.typography.headlineMedium)
        Text(
            text = stringResource(KindLabels.labelRes(detail.kind)),
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(StudgeColors.space4))

        if (detail.hasTotp && totp != null) {
            TotpRow(
                code = totp.code,
                remainingSeconds = totp.remainingSeconds,
                onCopy = {
                    SensitiveClipboard.copy(
                        context = context,
                        label = context.getString(R.string.totp_code_label),
                        text = totp.code,
                    )
                },
            )
            HorizontalDivider(Modifier.padding(vertical = StudgeColors.space3))
        }

        for (field in detail.fields) {
            FieldRow(
                field = field,
                revealedValue = ui.revealed[field.name],
                onReveal = { onReveal(field.name) },
                onCopy = { value ->
                    SensitiveClipboard.copy(
                        context = context,
                        label = field.label,
                        text = value,
                    )
                },
            )
            HorizontalDivider()
        }
        for (field in detail.custom) {
            FieldRow(
                field = field,
                revealedValue = ui.revealed[field.name],
                onReveal = { onReveal(field.name) },
                onCopy = { value ->
                    SensitiveClipboard.copy(
                        context = context,
                        label = field.label,
                        text = value,
                    )
                },
            )
            HorizontalDivider()
        }

        for (url in detail.urls) {
            Text(
                text = url,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(vertical = StudgeColors.space1),
            )
        }

        Spacer(Modifier.height(StudgeColors.space6))
        Row(horizontalArrangement = Arrangement.spacedBy(StudgeColors.space3)) {
            OutlinedButton(onClick = onEdit, modifier = Modifier.weight(1f)) {
                Text(stringResource(R.string.item_edit))
            }
            OutlinedButton(onClick = { confirmDelete = true }, modifier = Modifier.weight(1f)) {
                Text(stringResource(R.string.item_delete))
            }
        }
    }

    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text(stringResource(R.string.item_delete)) },
            text = { Text(stringResource(R.string.item_delete_confirm)) },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmDelete = false
                        onDelete()
                    },
                    modifier = Modifier.testTag("delete_confirm"),
                ) { Text(stringResource(R.string.item_delete)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmDelete = false }) {
                    Text(stringResource(R.string.cancel))
                }
            },
        )
    }
}

@Composable
private fun FieldRow(
    field: ItemFieldData,
    revealedValue: String?,
    onReveal: () -> Unit,
    onCopy: (String) -> Unit,
) {
    Column(modifier = Modifier.fillMaxWidth().padding(vertical = StudgeColors.space2)) {
        Text(
            text = field.label,
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                text = when {
                    !field.secret -> field.value ?: ""
                    revealedValue != null -> revealedValue
                    else -> stringResource(R.string.field_masked)
                },
                style = MaterialTheme.typography.bodyLarge,
                modifier = Modifier.weight(1f),
            )
            if (field.secret && revealedValue == null) {
                TextButton(onClick = onReveal, modifier = Modifier.testTag("reveal_${field.name}")) {
                    Text(stringResource(R.string.field_reveal))
                }
            }
            val copyValue = if (field.secret) revealedValue else field.value
            if (copyValue != null) {
                TextButton(
                    onClick = { onCopy(copyValue) },
                    modifier = Modifier.testTag("copy_${field.name}"),
                ) {
                    Text(stringResource(R.string.field_copy))
                }
            }
        }
    }
}

/** TOTP code with a countdown ring; tap to copy through SensitiveClipboard. */
@Composable
private fun TotpRow(code: String, remainingSeconds: Long, onCopy: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onCopy)
            .testTag("totp_row")
            .padding(vertical = StudgeColors.space2),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(modifier = Modifier.size(StudgeColors.space12), contentAlignment = Alignment.Center) {
            val ringColor = MaterialTheme.colorScheme.primary
            Canvas(modifier = Modifier.fillMaxSize()) {
                val progress = (remainingSeconds.coerceIn(0L, 30L)) / 30f
                drawArc(
                    color = ringColor,
                    startAngle = -90f,
                    sweepAngle = 360f * progress,
                    useCenter = false,
                    style = Stroke(width = StudgeColors.space1.toPx()),
                )
            }
            Text(
                text = remainingSeconds.toString(),
                style = MaterialTheme.typography.labelSmall,
            )
        }
        Spacer(Modifier.width(StudgeColors.space4))
        Column {
            Text(
                text = code,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )
            Text(
                text = stringResource(R.string.totp_tap_to_copy),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
