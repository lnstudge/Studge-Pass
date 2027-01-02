package com.studge.pass.autofill

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.service.autofill.Dataset
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.SaveInfo
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.view.inputmethod.InlineSuggestionsRequest
import android.widget.RemoteViews
import android.widget.inline.InlinePresentationSpec
import androidx.annotation.RequiresApi
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import com.studge.pass.MainActivity
import com.studge.pass.R

/**
 * Builds the real fill response — one dataset per matched login item —
 * shared by [StudgeAutofillService] and [AutofillAuthActivity] (13b,
 * D-1314). Both must produce byte-identical dataset shapes: after a
 * locked-vault unlock the framework REPLACES the original response with
 * the one the auth activity returns (AOSP
 * `Session.setAuthenticationResultLocked`, `EXTRA_AUTHENTICATION_RESULT`),
 * so the auth activity cannot defer dataset building back to the service.
 *
 * Passwords cross the FFI only here, only while unlocked, only for the
 * framework origin's matches. Returns null when no reveal succeeded
 * (fail closed). SaveInfo activates the framework's save flow for the
 * form; without it the system never calls onSaveRequest (found by the
 * 13b e2e test).
 */
object AutofillResponseFactory {

    /**
     * The SaveInfo for a username/password form: the required ids are the
     * form's username/password fields, so the save request carries exactly
     * the credentials the user edited. Shared by the fill response, the
     * SaveOnly response (#156/A1) and the locked-vault auth response (A2).
     */
    fun saveInfo(usernameId: AutofillId, passwordId: AutofillId): SaveInfo =
        SaveInfo.Builder(
            SaveInfo.SAVE_DATA_TYPE_PASSWORD,
            arrayOf(usernameId, passwordId),
        ).build()

    /**
     * A FillResponse with ONLY SaveInfo and no dataset (#156/A1): the
     * official pattern for "the service knows how to fill this screen but
     * the user has no data for it" (developer.android.com/reference/android/
     * service/autofill/SaveInfo). Arms the framework save flow on a site
     * with no saved login; nothing is filled and nothing is saved without
     * the confirmation UI.
     */
    fun buildSaveOnlyResponse(usernameId: AutofillId, passwordId: AutofillId): FillResponse =
        FillResponse.Builder()
            .setSaveInfo(saveInfo(usernameId, passwordId))
            .build()

    /** Inline suggestion constraints handed over from the fill request. */
    data class InlineConfig(val spec: InlinePresentationSpec, val maxCount: Int)

    /** Result of building a fill response, with the evidence count (3.2):
     *  FillResponse exposes no dataset getter, so the count is tracked here. */
    data class BuiltFillResponse(
        val response: FillResponse?,
        val datasets: Int,
        val inlineIncluded: Boolean,
    )

    suspend fun buildFillResponse(
        context: Context,
        bridge: AutofillVaultBridge,
        matches: List<FillMatch>,
        usernameId: AutofillId,
        passwordId: AutofillId,
        inline: InlineConfig?,
    ): FillResponse? =
        buildFillResponseCounted(context, bridge, matches, usernameId, passwordId, inline).response

    suspend fun buildFillResponseCounted(
        context: Context,
        bridge: AutofillVaultBridge,
        matches: List<FillMatch>,
        usernameId: AutofillId,
        passwordId: AutofillId,
        inline: InlineConfig?,
    ): BuiltFillResponse {
        val response = FillResponse.Builder()
        var added = 0
        var inlineAdded = false
        for (match in matches) {
            val password = bridge.revealPassword(match.itemId) ?: continue
            val label = context.getString(R.string.autofill_dataset_label, match.title, match.username)
            val presentation = RemoteViews(context.packageName, R.layout.autofill_dataset_item)
                .apply { setTextViewText(R.id.autofill_dataset_text, label) }
            val datasetBuilder = Dataset.Builder(presentation)
                .setValue(usernameId, AutofillValue.forText(match.username))
                .setValue(passwordId, AutofillValue.forText(password))
            if (inline != null && added < inline.maxCount) {
                datasetBuilder.setInlinePresentation(inlinePresentation(context, label, inline.spec))
                inlineAdded = true
            }
            response.addDataset(datasetBuilder.build())
            added++
        }
        if (added == 0) return BuiltFillResponse(null, 0, false)
        // The required ids are the form's username/password fields, so the
        // save request carries exactly the credentials the user edited.
        response.setSaveInfo(saveInfo(usernameId, passwordId))
        return BuiltFillResponse(response.build(), added, inlineAdded)
    }

    /** The IME's inline presentation spec, when it supports UiVersions v1. */
    fun inlineConfigOrNull(request: FillRequest): InlineConfig? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            inlineConfigApi30(request)
        } else {
            null
        }

    @RequiresApi(Build.VERSION_CODES.R)
    private fun inlineConfigApi30(request: FillRequest): InlineConfig? {
        val inlineRequest = request.inlineSuggestionsRequest ?: return null
        val specs = inlineRequest.inlinePresentationSpecs
        if (specs.isEmpty()) return null
        val spec = specs.firstOrNull { candidate ->
            UiVersions.getVersions(candidate.style).contains(UiVersions.INLINE_UI_VERSION_1)
        } ?: return null
        val requested = inlineRequest.maxSuggestionCount
        val maxCount = if (requested == InlineSuggestionsRequest.SUGGESTION_COUNT_UNLIMITED || requested <= 0) {
            Int.MAX_VALUE
        } else {
            requested
        }
        return InlineConfig(spec, maxCount)
    }

    /** One inline suggestion slice for a dataset row (title — username). */
    @RequiresApi(Build.VERSION_CODES.R)
    fun inlinePresentation(
        context: Context,
        label: String,
        spec: InlinePresentationSpec,
    ): InlinePresentation {
        val content = InlineSuggestionUi.newContentBuilder(attributionIntent(context))
            .setTitle(label)
            .setContentDescription(label)
            .build()
        return InlinePresentation(content.slice, spec, false)
    }

    /** Long-press attribution on an inline suggestion opens the app. */
    private fun attributionIntent(context: Context): PendingIntent = PendingIntent.getActivity(
        context,
        REQUEST_ATTRIBUTION,
        Intent(context, MainActivity::class.java),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    private const val REQUEST_ATTRIBUTION = 1003
}
