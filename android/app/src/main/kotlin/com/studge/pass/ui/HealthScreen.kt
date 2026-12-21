package com.studge.pass.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import com.studge.pass.R
import com.studge.pass.design.StudgeColors
import com.studge.pass.vault.VaultUiState

/**
 * Health dashboard (M2). Scores, counts and machine-name flags only — the
 * report never carries plaintext (founder rule for the M2 health FFI). Item
 * titles are mapped from the already-loaded list; HIBP is off (opt-in,
 * desktop parity), so no "breached" flags appear here.
 */
@Composable
fun HealthScreen(
    ui: VaultUiState,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val health = ui.health
    val titles = ui.items.associate { it.id to it.title }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(StudgeColors.space4),
    ) {
        TextButton(onClick = onBack) { Text(stringResource(R.string.nav_back)) }
        Text(
            text = stringResource(R.string.health_title),
            style = MaterialTheme.typography.headlineMedium,
        )
        Spacer(Modifier.height(StudgeColors.space3))

        when {
            ui.healthLoading -> Text(
                text = stringResource(R.string.loading),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            health == null -> Text(
                text = stringResource(R.string.error_generic),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error,
            )
            health.empty -> Text(
                text = stringResource(R.string.health_empty),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            else -> {
                Text(
                    text = stringResource(R.string.health_score, health.score),
                    style = MaterialTheme.typography.headlineLarge,
                )
                Spacer(Modifier.height(StudgeColors.space3))

                health.counts.forEach { count ->
                    Text(
                        text = stringResource(
                            R.string.health_count_row,
                            stringResource(FindingLabels.labelRes(count.finding)),
                            count.count,
                        ),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
                HorizontalDivider(Modifier.padding(vertical = StudgeColors.space3))

                health.items.forEach { item ->
                    Column(modifier = Modifier.fillMaxWidth().padding(vertical = StudgeColors.space1)) {
                        Text(
                            text = titles[item.itemId] ?: stringResource(R.string.health_unknown_item),
                            style = MaterialTheme.typography.titleSmall,
                        )
                        Text(
                            text = item.findings
                                .map { finding -> stringResource(FindingLabels.labelRes(finding)) }
                                .joinToString(", "),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
    }
}
