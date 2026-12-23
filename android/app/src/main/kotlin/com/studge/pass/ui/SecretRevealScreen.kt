package com.studge.pass.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import com.studge.pass.R
import com.studge.pass.design.StudgeColors
import com.studge.pass.ui.theme.PrimaryButton
import com.studge.pass.util.SensitiveClipboard
import com.studge.pass.vault.AccountSecrets

/**
 * The Secret Key reveal, shown exactly once after account creation.
 * The copy button goes through [SensitiveClipboard] (marked sensitive,
 * cleared after 30 s — SPEC §12.5, R-1305). Finishing requires an explicit
 * confirmation that the key was saved; there is no skip.
 */
@Composable
fun SecretRevealScreen(
    secrets: AccountSecrets,
    busy: Boolean,
    onConfirmSaved: () -> Unit,
) {
    val context = LocalContext.current
    var confirmed by rememberSaveable { mutableStateOf(false) }
    var copied by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(StudgeColors.space6),
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            text = stringResource(R.string.secret_key_title),
            style = MaterialTheme.typography.headlineMedium,
        )
        Spacer(Modifier.height(StudgeColors.space3))
        Text(
            text = stringResource(R.string.secret_key_body),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(StudgeColors.space6))
        Surface(
            color = MaterialTheme.colorScheme.surfaceVariant,
            shape = MaterialTheme.shapes.medium,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(Modifier.padding(StudgeColors.space4)) {
                Text(
                    text = stringResource(R.string.secret_key_label),
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(StudgeColors.space2))
                Text(
                    text = secrets.secretKey,
                    style = MaterialTheme.typography.bodyLarge,
                    fontFamily = FontFamily.Monospace,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
        Spacer(Modifier.height(StudgeColors.space4))
        OutlinedButton(
            onClick = {
                SensitiveClipboard.copy(
                    context,
                    context.getString(R.string.secret_key_label),
                    secrets.secretKey,
                )
                copied = true
            },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(stringResource(R.string.copy_secret_key))
        }
        if (copied) {
            Spacer(Modifier.height(StudgeColors.space2))
            Text(
                text = stringResource(R.string.copied),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.height(StudgeColors.space6))
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .fillMaxWidth()
                .clickable(
                    role = Role.Checkbox,
                    onClick = { confirmed = !confirmed },
                ),
        ) {
            Checkbox(checked = confirmed, onCheckedChange = { confirmed = it })
            Spacer(Modifier.width(StudgeColors.space2))
            Text(
                text = stringResource(R.string.secret_key_confirmed),
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.weight(1f),
            )
        }
        Spacer(Modifier.height(StudgeColors.space4))
        PrimaryButton(
            onClick = onConfirmSaved,
            enabled = confirmed && !busy,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(stringResource(R.string.finish_onboarding))
        }
    }
}
