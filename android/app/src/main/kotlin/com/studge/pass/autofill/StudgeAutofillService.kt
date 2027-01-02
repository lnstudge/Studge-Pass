package com.studge.pass.autofill

import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.util.Log
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import com.studge.pass.BuildConfig
import com.studge.pass.R
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * The autofill service (Phase 13b, SPEC §12.3, D-1314). The only new
 * exported component; the manifest guards it with the system signature
 * permission `BIND_AUTOFILL_SERVICE`, so only the Android system can bind (R-1306).
 *
 * Scope (founder-approved): browser/WebView fills by web origin only.
 * - Origin comes exclusively from framework structure data (web scheme +
 *   web domain); no origin → no fill, fail closed (R-1301).
 * - Matching runs in Rust core (`matches_for_url`, PSL-aware and
 *   scheme-bound) via [AutofillVaultBridge]; no matching logic in Kotlin.
 * - Locked vault → one dataset carrying an authentication intent plus a
 *   placeholder field value (AOSP requires at least one field per
 *   dataset; the placeholder is never applied — on any auth result the
 *   framework discards this dataset). [AutofillAuthActivity] unlocks and
 *   returns the real FillResponse in
 *   AutofillManager.EXTRA_AUTHENTICATION_RESULT; the framework replaces
 *   the response (it never re-issues onFillRequest). No secrets in
 *   datasets before unlock.
 * - Inline suggestions on API 30+ keyboards (androidx.autofill
 *   `InlineSuggestionUi` v1 slices attached to each dataset); classic
 *   dataset picker everywhere, and the only UI on API 28–29.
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

    private companion object {
        /** Tag for the DEBUG-only boolean diagnostic (see onFillRequest). */
        const val SERVICE_LOG_TAG = "StudgeAutofillService"
    }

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
            try {
                val parsed = parser.parse(request.fillContexts.lastOrNull()?.structure)
                // A2/R-1301: the web domain is app-provided, so the caller
                // must be a verified browser (system-stamped component).
                val callerVerified = BrowserVerifier.isVerifiedBrowser(
                    this@StudgeAutofillService,
                    parsed.packageName,
                    parsed.activityClassName,
                )
                val unlocked = bridge.isUnlocked()
                val matches = if (unlocked && callerVerified && parsed.hasWebOrigin()) {
                    bridge.matchesForUrl(parsed.originUrl().orEmpty())
                } else {
                    emptyList()
                }
                val decision = decideFill(
                    hasWebOrigin = parsed.hasWebOrigin(),
                    scheme = parsed.webScheme,
                    domain = parsed.webDomain,
                    isUnlocked = unlocked,
                    matches = matches,
                    callerVerified = callerVerified,
                    hasBothCredentialFields =
                        parsed.usernameFieldId != null && parsed.passwordFieldId != null,
                )
                // DEBUG-only diagnostic for the R-1301 hostile-app test
                // (AutofillHostileAppTest reads it back via logcat). Booleans
                // and counts only — never origins, package names, item data
                // or any secret. Guarded by BuildConfig.DEBUG.
                if (BuildConfig.DEBUG) {
                    Log.i(
                        SERVICE_LOG_TAG,
                        "fill request: hasOrigin=${parsed.hasWebOrigin()} " +
                            "userField=${parsed.usernameFieldId != null} " +
                            "passField=${parsed.passwordFieldId != null} " +
                            "unlocked=$unlocked matches=${matches.size} " +
                            "callerVerified=$callerVerified " +
                            "decision=${decision::class.simpleName}",
                    )
                }
                when (decision) {
                    FillDecision.UnverifiedCaller,
                    FillDecision.NoOrigin,
                    FillDecision.NoMatches -> callback.onSuccess(null)
                    // #156/A1: no saved login for this origin, but the form
                    // has both credential fields — arm the save flow with a
                    // SaveInfo-only response (no dataset). Ids re-checked
                    // here (defence in depth behind the decision).
                    is FillDecision.SaveOnly -> {
                        val usernameId = parsed.usernameFieldId
                        val passwordId = parsed.passwordFieldId
                        callback.onSuccess(
                            if (usernameId != null && passwordId != null) {
                                AutofillResponseFactory.buildSaveOnlyResponse(usernameId, passwordId)
                            } else {
                                null
                            },
                        )
                    }
                    FillDecision.AuthRequired -> callback.onSuccess(authResponse(request, parsed))
                    is FillDecision.Fill -> callback.onSuccess(buildFillResponse(request, parsed, decision))
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // Fail closed: a vault error (e.g. the auto-lock landing
                // mid-request) must never crash the filled app's session —
                // fill nothing. Nothing secret is logged.
                callback.onSuccess(null)
            }
        }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        scope.launch {
            try {
                val parsed = parser.parse(request.fillContexts.lastOrNull()?.structure)
                // A5: the same verified-browser and origin gates as filling
                // apply before a website address is stored with a login.
                val callerVerified = BrowserVerifier.isVerifiedBrowser(
                    this@StudgeAutofillService,
                    parsed.packageName,
                    parsed.activityClassName,
                )
                val hasOrigin = parsed.hasWebOrigin()
                val draft = if (callerVerified && hasOrigin) parser.toSaveDraft(parsed) else null
                when (val decision = decideSave(draft, callerVerified, hasOrigin)) {
                    SaveDecision.NothingToSave -> callback.onSuccess()
                    is SaveDecision.Confirm -> {
                        val id = SaveRequestRegistry.put(decision.draft)
                        val intent = Intent(this@StudgeAutofillService, SaveConfirmActivity::class.java)
                            .putExtra(SaveConfirmActivity.EXTRA_SAVE_ID, id)
                        val pending = AutofillPendingIntents.createSave(this@StudgeAutofillService, intent)
                        // The system launches the confirmation UI from the
                        // autofilled app's context; the activity performs the
                        // save itself and returns RESULT_OK (API 28 contract).
                        callback.onSuccess(pending.intentSender)
                        // A1 (work order 2027-01-02): early Android 14 can
                        // block that activity start from the browser context,
                        // which would lose the login silently. The watchdog
                        // runs in a process-lifetime scope (the system unbinds
                        // this service right after the callback) and posts a
                        // reminder notification ~3 s later if the draft was
                        // never opened.
                        SaveReminder.watch(this@StudgeAutofillService, id)
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // Fail closed on any error (e.g. auto-lock mid-request):
                // save nothing. Nothing secret is logged.
                callback.onSuccess()
            }
        }
    }

    /**
     * Locked-vault answer: one dataset that carries an authentication
     * intent ([Dataset.Builder.setAuthentication], API 26 — works on every
     * supported API level) plus a placeholder field value.
     *
     * AOSP requires every dataset to carry at least one field value
     * (`Dataset.Builder.build` throws otherwise). The placeholder is an
     * empty string on a real form field and is never applied: on any auth
     * result the framework either replaces the whole response with the
     * FillResponse [AutofillAuthActivity] returns in
     * AutofillManager.EXTRA_AUTHENTICATION_RESULT, auto-fills only the
     * Dataset from that extra, or does nothing on cancel (verified against
     * AOSP `Session.setAuthenticationResultLocked`).
     *
     * The auth activity is not exported, so only this immutable
     * PendingIntent can launch it; the origin, field ids and inline spec
     * travel as extras and are re-validated there before any matching.
     */
    private fun authResponse(request: FillRequest, parsed: ParsedStructure): FillResponse? {
        val origin = parsed.originUrl() ?: return null
        val usernameId = parsed.usernameFieldId
        val passwordId = parsed.passwordFieldId
        val fieldId = usernameId ?: passwordId ?: return null
        val intent = Intent(this, AutofillAuthActivity::class.java)
            .putExtra(AutofillAuthActivity.EXTRA_AUTH_ORIGIN, origin)
            // A2: pass the verified calling package (and class, for the
            // debug-only component exception) in our own immutable
            // PendingIntent so AutofillAuthActivity can re-verify the
            // caller before building a response.
            .putExtra(AutofillAuthActivity.EXTRA_AUTH_CALLING_PACKAGE, parsed.packageName)
            .putExtra(AutofillAuthActivity.EXTRA_AUTH_CALLING_CLASS, parsed.activityClassName)
        if (usernameId != null) {
            intent.putExtra(AutofillAuthActivity.EXTRA_AUTH_USERNAME_ID, usernameId)
        }
        if (passwordId != null) {
            intent.putExtra(AutofillAuthActivity.EXTRA_AUTH_PASSWORD_ID, passwordId)
        }
        val inline = AutofillResponseFactory.inlineConfigOrNull(request)
        if (inline != null) {
            intent.putExtra(AutofillAuthActivity.EXTRA_AUTH_INLINE_SPEC, inline.spec)
            intent.putExtra(AutofillAuthActivity.EXTRA_AUTH_INLINE_MAX, inline.maxCount)
        }
        val pending = AutofillPendingIntents.createAuth(this, intent)
        val label = getString(R.string.autofill_unlock_action)
        val presentation = RemoteViews(packageName, R.layout.autofill_dataset_item)
            .apply { setTextViewText(R.id.autofill_dataset_text, label) }
        val datasetBuilder = Dataset.Builder(presentation)
            .setValue(fieldId, AutofillValue.forText(""))
            .setAuthentication(pending.intentSender)
        if (inline != null) {
            datasetBuilder.setInlinePresentation(
                AutofillResponseFactory.inlinePresentation(this, label, inline.spec),
            )
        }
        val responseBuilder = FillResponse.Builder()
            .addDataset(datasetBuilder.build())
        // #156/A2: the locked answer also arms the save flow, so a new
        // login can be saved after unlocking (the confirmation UI unlocks
        // first when needed). Same condition as the SaveOnly answer: both
        // credential fields present.
        if (usernameId != null && passwordId != null) {
            responseBuilder.setSaveInfo(AutofillResponseFactory.saveInfo(usernameId, passwordId))
        }
        return responseBuilder.build()
    }

    /**
     * One dataset per matched login item, built by the shared factory so
     * the auth activity returns the identical shape after an unlock.
     * Returns null when no field ids or no reveal succeeded (fail closed).
     */
    private suspend fun buildFillResponse(
        request: FillRequest,
        parsed: ParsedStructure,
        decision: FillDecision.Fill,
    ): FillResponse? {
        val usernameId = parsed.usernameFieldId ?: return null
        val passwordId = parsed.passwordFieldId ?: return null
        return AutofillResponseFactory.buildFillResponse(
            context = this,
            bridge = bridge,
            matches = decision.matches,
            usernameId = usernameId,
            passwordId = passwordId,
            inline = AutofillResponseFactory.inlineConfigOrNull(request),
        )
    }
}
