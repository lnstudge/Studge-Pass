package com.studge.pass.autofill

import android.app.PendingIntent
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import com.studge.pass.MainActivity
import com.studge.pass.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * The autofill service (Phase 13b, SPEC §12.3, D-1314). The only new
 * exported component; the manifest guards it with the system signature
 * permission `BIND_AUTOFILL_SERVICE`, so only the system can bind (R-1306).
 *
 * Scope (founder-approved): browser/WebView fills by web origin only.
 * - Origin comes exclusively from framework structure data (web scheme +
 *   web domain); no origin → no fill, fail closed (R-1301).
 * - Matching runs in Rust core (`matches_for_url`, PSL-aware and
 *   scheme-bound) via [AutofillVaultBridge]; no matching logic in Kotlin.
 * - Locked vault → authentication intent only, never a dataset; the system
 *   re-issues the fill request after a successful unlock.
 * - Save requests offer an explicit confirmation UI
 *   ([SaveConfirmActivity]) which unlocks first when needed; nothing is
 *   saved without the user's tap.
 * - Native-app (package-name) filling is deferred to issue #104; TOTP fill
 *   to #105.
 *
 * No secrets are logged; datasets are built only while unlocked and only
 * for the framework-provided origin.
 */
class StudgeAutofillService : AutofillService() {

    private val job = SupervisorJob()
    private val scope = CoroutineScope(job + Dispatchers.IO)
    private val bridge = AutofillVaultBridge()
    private val parser = FillStructureParser()

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        scope.launch {
            val parsed = parser.parse(request.fillContexts.lastOrNull()?.structure)
            val unlocked = bridge.isUnlocked()
            val matches = if (unlocked && parsed.hasWebOrigin()) {
                bridge.matchesForUrl(parsed.originUrl().orEmpty())
            } else {
                emptyList()
            }
            when (val decision = decideFill(
                hasWebOrigin = parsed.hasWebOrigin(),
                scheme = parsed.webScheme,
                domain = parsed.webDomain,
                isUnlocked = unlocked,
                matches = matches,
            )) {
                FillDecision.NoOrigin, FillDecision.NoMatches -> callback.onSuccess(null)
                FillDecision.AuthRequired -> callback.onSuccess(authResponse())
                is FillDecision.Fill -> callback.onSuccess(buildFillResponse(parsed, decision))
            }
        }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        scope.launch {
            val parsed = parser.parse(request.fillContexts.lastOrNull()?.structure)
            when (val decision = decideSave(parser.toSaveDraft(parsed))) {
                SaveDecision.NothingToSave -> callback.onSuccess()
                is SaveDecision.Confirm -> {
                    val id = SaveRequestRegistry.put(decision.draft)
                    val intent = Intent(this@StudgeAutofillService, SaveConfirmActivity::class.java)
                        .putExtra(SaveConfirmActivity.EXTRA_SAVE_ID, id)
                    val pending = PendingIntent.getActivity(
                        this@StudgeAutofillService,
                        REQUEST_SAVE,
                        intent,
                        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                    )
                    // The system launches the confirmation UI from the
                    // autofilled app's context; the activity performs the
                    // save itself and returns RESULT_OK (API 28 contract).
                    callback.onSuccess(pending.intentSender)
                }
            }
        }
    }

    /**
     * Locked-vault answer: one dataset that carries only an authentication
     * intent ([Dataset.Builder.setAuthentication], API 26 — works on every
     * supported API level). The user taps the "Unlock" row, the system
     * launches MainActivity in auth mode, and on RESULT_OK re-issues the
     * fill request, which is then answered with real datasets.
     */
    private fun authResponse(): FillResponse {
        val intent = Intent(this, MainActivity::class.java)
            .putExtra(MainActivity.EXTRA_AUTOFILL_AUTH, true)
        val pending = PendingIntent.getActivity(
            this,
            REQUEST_AUTH,
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val presentation = RemoteViews(packageName, R.layout.autofill_dataset_item)
            .apply {
                setTextViewText(
                    R.id.autofill_dataset_text,
                    getString(R.string.autofill_unlock_action),
                )
            }
        val authDataset = Dataset.Builder(presentation)
            .setAuthentication(pending.intentSender)
            .build()
        return FillResponse.Builder()
            .addDataset(authDataset)
            .build()
    }

    /**
     * One dataset per matched login item. Passwords cross the FFI only
     * here, only while unlocked, only for the framework origin's matches.
     * Returns null when no field ids or no reveal succeeded (fail closed).
     */
    private suspend fun buildFillResponse(
        parsed: ParsedStructure,
        decision: FillDecision.Fill,
    ): FillResponse? {
        val usernameId = parsed.usernameFieldId ?: return null
        val passwordId = parsed.passwordFieldId ?: return null
        val response = FillResponse.Builder()
        var added = 0
        for (match in decision.matches) {
            val password = bridge.revealPassword(match.itemId) ?: continue
            val presentation = RemoteViews(packageName, R.layout.autofill_dataset_item)
                .apply {
                    setTextViewText(
                        R.id.autofill_dataset_text,
                        getString(R.string.autofill_dataset_label, match.title, match.username),
                    )
                }
            val dataset = Dataset.Builder(presentation)
                .setValue(usernameId, AutofillValue.forText(match.username))
                .setValue(passwordId, AutofillValue.forText(password))
                .build()
            response.addDataset(dataset)
            added++
        }
        return if (added == 0) null else response.build()
    }

    private companion object {
        const val REQUEST_AUTH = 1001
        const val REQUEST_SAVE = 1002
    }
}
