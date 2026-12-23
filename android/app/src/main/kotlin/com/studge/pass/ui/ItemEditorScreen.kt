package com.studge.pass.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import com.studge.pass.R
import com.studge.pass.design.StudgeColors
import com.studge.pass.ui.theme.PrimaryButton
import com.studge.pass.vault.EditorDraft
import com.studge.pass.vault.UiError
import com.studge.pass.vault.VaultUiState

/**
 * The item editor (M2), generic over every kind: fields come from the
 * core-defined template ([VaultUiState.templates]), so no template knowledge
 * is duplicated here. Secret fields use a password transformation; their
 * values live only in the draft and are dropped on save/cancel/lock.
 *
 * Adding: the kind can be changed (resets the form). Editing: the kind is
 * fixed (core-ffi rejects kind changes). Only the first URL is editable;
 * further URLs and tags are preserved untouched.
 */
@Composable
fun ItemEditorScreen(
    ui: VaultUiState,
    busy: Boolean,
    onDraftChange: (EditorDraft) -> Unit,
    onKindChange: (String) -> Unit,
    onSave: () -> Unit,
    onCancel: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val draft = ui.draft ?: return
    val template = ui.templates.firstOrNull { it.kind == draft.kind }
    var showKindPicker by remember { mutableStateOf(false) }
    val adding = draft.itemId == null

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(StudgeColors.space4),
    ) {
        Text(
            text = stringResource(if (adding) R.string.editor_add_title else R.string.editor_edit_title),
            style = MaterialTheme.typography.headlineMedium,
        )
        Spacer(Modifier.height(StudgeColors.space3))

        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                text = stringResource(R.string.editor_kind),
                style = MaterialTheme.typography.labelLarge,
                modifier = Modifier.weight(1f),
            )
            OutlinedButton(onClick = { if (adding) showKindPicker = true }, enabled = adding) {
                Text(stringResource(KindLabels.labelRes(draft.kind)))
            }
        }
        Spacer(Modifier.height(StudgeColors.space3))

        template?.fields?.forEach { spec ->
            OutlinedTextField(
                value = draft.values[spec.name] ?: "",
                onValueChange = { new ->
                    onDraftChange(draft.copy(values = draft.values + (spec.name to new)))
                },
                modifier = Modifier.fillMaxWidth().testTag("field_${spec.name}"),
                label = {
                    Text(if (spec.required) "${spec.label} *" else spec.label)
                },
                singleLine = true,
                visualTransformation = if (spec.secret) {
                    PasswordVisualTransformation()
                } else {
                    VisualTransformation.None
                },
            )
            Spacer(Modifier.height(StudgeColors.space2))
        }

        if (template?.urls == true) {
            OutlinedTextField(
                value = draft.url,
                onValueChange = { new -> onDraftChange(draft.copy(url = new)) },
                modifier = Modifier.fillMaxWidth().testTag("field_url"),
                label = { Text(stringResource(R.string.editor_url)) },
                singleLine = true,
            )
            if (draft.extraUrls.isNotEmpty()) {
                Text(
                    text = stringResource(R.string.editor_extra_urls_kept, draft.extraUrls.size),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.height(StudgeColors.space2))
        }

        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(
                checked = draft.favourite,
                onCheckedChange = { checked -> onDraftChange(draft.copy(favourite = checked)) },
            )
            Text(stringResource(R.string.item_favourite))
        }
        Spacer(Modifier.height(StudgeColors.space4))

        if (ui.error == UiError.MISSING_REQUIRED) {
            Text(
                text = stringResource(R.string.editor_required_missing),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error,
            )
            Spacer(Modifier.height(StudgeColors.space2))
        }

        Row(horizontalArrangement = Arrangement.spacedBy(StudgeColors.space3)) {
            PrimaryButton(
                onClick = onSave,
                enabled = !busy,
                modifier = Modifier.weight(1f).testTag("editor_save"),
            ) {
                Text(stringResource(R.string.editor_save))
            }
            OutlinedButton(
                onClick = onCancel,
                modifier = Modifier.weight(1f).testTag("editor_cancel"),
            ) {
                Text(stringResource(R.string.cancel))
            }
        }
    }

    if (showKindPicker) {
        AlertDialog(
            onDismissRequest = { showKindPicker = false },
            title = { Text(stringResource(R.string.editor_kind)) },
            text = {
                Column {
                    ui.templates.forEach { kind ->
                        TextButton(
                            onClick = {
                                showKindPicker = false
                                onKindChange(kind.kind)
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(stringResource(KindLabels.labelRes(kind.kind)))
                        }
                    }
                }
            },
            confirmButton = {},
        )
    }
}
