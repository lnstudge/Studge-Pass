package com.studge.pass.ui

import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import com.studge.pass.R
import com.studge.pass.design.StudgeColors
import com.studge.pass.vault.ItemSummaryData
import com.studge.pass.vault.VaultUiState

/**
 * The unlocked vault list (M2): search, item rows, empty and no-result
 * states. Secrets never appear here — rows are redacted summaries only.
 */
@Composable
fun VaultListScreen(
    ui: VaultUiState,
    itemCount: Int,
    onQueryChange: (String) -> Unit,
    onOpenItem: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(modifier = modifier.fillMaxSize().padding(StudgeColors.space4)) {
        OutlinedTextField(
            value = ui.query,
            onValueChange = onQueryChange,
            modifier = Modifier.fillMaxWidth().testTag("search_field"),
            label = { Text(stringResource(R.string.search_hint)) },
            singleLine = true,
        )
        Spacer(Modifier.height(StudgeColors.space3))

        if (ui.error != null) {
            Text(
                text = stringResource(R.string.error_generic),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
                modifier = Modifier.padding(bottom = StudgeColors.space2),
            )
        }

        when {
            ui.listLoading -> ListSkeleton()
            ui.items.isEmpty() && ui.query.isBlank() -> EmptyVault(itemCount)
            ui.items.isEmpty() -> Text(
                text = stringResource(R.string.search_no_results),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(vertical = StudgeColors.space6),
            )
            else -> LazyColumn(modifier = Modifier.fillMaxSize()) {
                items(ui.items, key = { it.id }) { item ->
                    ItemRow(item = item, onClick = { onOpenItem(item.id) })
                    HorizontalDivider()
                }
            }
        }
    }
}

@Composable
private fun ItemRow(item: ItemSummaryData, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .testTag("item_row")
            .padding(vertical = StudgeColors.space3),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(text = item.title, style = MaterialTheme.typography.titleMedium)
            if (item.username.isNotBlank()) {
                Text(
                    text = item.username,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        Spacer(Modifier.width(StudgeColors.space2))
        Column(horizontalAlignment = Alignment.End) {
            Text(
                text = stringResource(KindLabels.labelRes(item.kind)),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Row {
                if (item.favourite) {
                    Text(
                        text = stringResource(R.string.item_favourite),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
                if (item.hasTotp) {
                    if (item.favourite) Spacer(Modifier.width(StudgeColors.space1))
                    Text(
                        text = stringResource(R.string.item_totp_badge),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

@Composable
private fun EmptyVault(itemCount: Int) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(StudgeColors.space6),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            text = stringResource(R.string.vault_empty_title),
            style = MaterialTheme.typography.titleLarge,
        )
        Spacer(Modifier.height(StudgeColors.space3))
        Text(
            text = stringResource(R.string.vault_empty_body),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(StudgeColors.space4))
        Text(
            text = stringResource(R.string.item_count, itemCount),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

/** Skeleton rows while the list loads (design bar: skeletons, not spinners). */
@Composable
private fun ListSkeleton() {
    Column {
        repeat(3) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = StudgeColors.space2)
                    .height(StudgeColors.space10)
                    .background(
                        MaterialTheme.colorScheme.surfaceVariant,
                        androidx.compose.foundation.shape.RoundedCornerShape(StudgeColors.radiusS),
                    ),
            )
            HorizontalDivider()
        }
    }
}
