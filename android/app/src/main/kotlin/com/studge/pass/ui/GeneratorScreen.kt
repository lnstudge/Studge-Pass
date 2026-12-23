package com.studge.pass.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import com.studge.pass.R
import com.studge.pass.design.StudgeColors
import com.studge.pass.ui.theme.PrimaryButton
import com.studge.pass.util.SensitiveClipboard
import com.studge.pass.vault.VaultUiState

/**
 * Password generator (M2). The password comes from core's generator via
 * core-ffi; Kotlin only renders it. Copy goes through [SensitiveClipboard].
 */
@Composable
fun GeneratorScreen(
    ui: VaultUiState,
    onGenerate: (Int, Boolean) -> Unit,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    var length by remember { mutableFloatStateOf(20f) }
    var symbols by remember { mutableStateOf(true) }
    val generated = ui.generated

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(StudgeColors.space4),
        verticalArrangement = Arrangement.Top,
    ) {
        TextButton(onClick = onBack) { Text(stringResource(R.string.nav_back)) }
        Text(
            text = stringResource(R.string.generator_title),
            style = MaterialTheme.typography.headlineMedium,
        )
        Spacer(Modifier.height(StudgeColors.space4))

        Text(
            text = stringResource(R.string.generator_length, length.toInt()),
            style = MaterialTheme.typography.labelLarge,
        )
        Slider(
            value = length,
            onValueChange = { length = it },
            valueRange = 8f..64f,
            steps = 55,
            modifier = Modifier.fillMaxWidth(),
        )
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                text = stringResource(R.string.generator_symbols),
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.weight(1f),
            )
            Switch(checked = symbols, onCheckedChange = { symbols = it })
        }
        Spacer(Modifier.height(StudgeColors.space4))

        PrimaryButton(
            onClick = { onGenerate(length.toInt(), symbols) },
            modifier = Modifier.fillMaxWidth().testTag("generator_generate"),
        ) {
            Text(stringResource(R.string.generator_generate))
        }
        Spacer(Modifier.height(StudgeColors.space4))

        if (generated != null) {
            Text(
                text = generated,
                style = MaterialTheme.typography.titleLarge,
                modifier = Modifier.fillMaxWidth().testTag("generator_result"),
            )
            Spacer(Modifier.height(StudgeColors.space2))
            OutlinedButton(
                onClick = {
                    SensitiveClipboard.copy(
                        context = context,
                        label = context.getString(R.string.generator_title),
                        text = generated,
                    )
                },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(stringResource(R.string.field_copy))
            }
        }
    }
}
