package com.studge.pass.autofill

import android.app.Activity
import android.content.Intent
import android.util.Log
import android.os.Build
import android.os.Bundle
import android.os.Parcelable
import android.view.WindowManager
import android.service.autofill.FillResponse
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.widget.inline.InlinePresentationSpec
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.annotation.RequiresApi
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.fragment.app.FragmentActivity
import com.studge.pass.BuildConfig
import com.studge.pass.R
import com.studge.pass.ui.BiometricGate
import com.studge.pass.ui.theme.StudgeTheme
import com.studge.pass.vault.AndroidVaultRepository
import com.studge.pass.vault.SharedVaultSession
import com.studge.pass.vault.VaultError
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

/**
 * The unlock-to-fill UI for the autofill auth flow (13b, SPEC §12.3,
 * D-1314). Launched by the system from the autofilled app's context via
 * the PendingIntent the service attaches to the locked-vault dataset.
 *
 * AOSP contract (verified against `Session.setAuthenticationResultLocked`
 * and `AutofillManager.onAuthenticationResult`): the framework never
 * re-issues onFillRequest after an auth activity. On success this
 * activity must return the real [android.service.autofill.FillResponse]
 * in [AutofillManager.EXTRA_AUTHENTICATION_RESULT]; the framework then
 * replaces the original response and re-shows the picker. On any failure
 * it returns RESULT_CANCELED and nothing is filled (fail closed).
 *
 * Security baseline: not exported (manifest) — only our own immutable
 * PendingIntent can launch it, so a malicious app cannot start it with
 * forged extras and harvest the returned response; FLAG_SECURE on the
 * window (R-1303, same guard as MainActivity); the origin extra is
 * re-validated ([isAllowedOriginUrl]) before any matching; no secrets in
 * Intent extras — credentials travel only inside the returned
 * FillResponse, which the framework routes to the autofill session
 * without delivering it to the filled app's own callbacks.
 */
/** Why an auth result was delivered as RESULT_CANCELED (3.2). Logged with
 *  the result code, the dataset count and the inline flag — never origins,
 *  account ids or any secret. */
enum class AuthCancelReason {
    NONE,
    USER_CANCELLED,
    MISSING_ORIGIN,
    ORIGIN_NOT_ALLOWED,
    CALLER_NOT_VERIFIED,
    MISSING_FIELD_IDS,
    REVEAL_FAILED,
    BUILD_ERROR,
}

/** The outcome of building the fill response (3.2): the response itself plus
 *  the evidence the phase-5 investigation needs. */
private data class BuildOutcome(
    val response: FillResponse?,
    val reason: AuthCancelReason,
    val datasets: Int,
    val inline: Boolean,
)

class AutofillAuthActivity : FragmentActivity() {

    companion object {
        private const val TAG = "AutofillAuth"
        const val EXTRA_AUTH_ORIGIN = "com.studge.pass.extra.AUTH_ORIGIN"
        const val EXTRA_AUTH_USERNAME_ID = "com.studge.pass.extra.AUTH_USERNAME_ID"
        const val EXTRA_AUTH_PASSWORD_ID = "com.studge.pass.extra.AUTH_PASSWORD_ID"
        const val EXTRA_AUTH_INLINE_SPEC = "com.studge.pass.extra.AUTH_INLINE_SPEC"
        const val EXTRA_AUTH_INLINE_MAX = "com.studge.pass.extra.AUTH_INLINE_MAX"
        /** A2: the calling package the service verified, passed in our own
         *  immutable PendingIntent so this activity can re-verify it. */
        const val EXTRA_AUTH_CALLING_PACKAGE = "com.studge.pass.extra.AUTH_CALLING_PACKAGE"
        /** A2: the calling activity class (for the debug-only component
         *  exception); null when the structure had no component. */
        const val EXTRA_AUTH_CALLING_CLASS = "com.studge.pass.extra.AUTH_CALLING_CLASS"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (!BuildConfig.ALLOW_SCREENSHOTS) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        setContent {
            StudgeTheme {
                AuthRoot()
            }
        }
    }

    @Composable
    private fun AuthRoot() {
        val scope = rememberCoroutineScope()
        val repository = remember {
            AndroidVaultRepository(
                context = applicationContext,
                gate = BiometricGate(this@AutofillAuthActivity),
            )
        }
        var unlocked by remember { mutableStateOf(SharedVaultSession.isUnlocked()) }
        var busy by remember { mutableStateOf(false) }
        var error by remember { mutableStateOf<String?>(null) }

        fun cancel() {
            deliverResult(BuildOutcome(null, AuthCancelReason.USER_CANCELLED, 0, false))
        }

        // Once the vault is unlocked (here or already), build the real
        // response and hand it to the framework, then close. Fail closed if
        // the vault locks (the auto-lock landing mid-flow) or any vault
        // error occurs while building: RESULT_CANCELED, nothing filled —
        // never a crash in the filled app's session.
        LaunchedEffect(unlocked) {
            if (unlocked) {
                val outcome = try {
                    buildResponse()
                } catch (e: CancellationException) {
                    // Never swallow cancellation (3.2): it must propagate so
                    // the coroutine machinery can do its job.
                    throw e
                } catch (_: Exception) {
                    BuildOutcome(null, AuthCancelReason.BUILD_ERROR, 0, false)
                }
                deliverResult(outcome)
            }
        }

        BackHandler { cancel() }

        if (!unlocked) {
            UnlockForm(
                title = stringResource(R.string.unlock_to_fill_title),
                body = stringResource(R.string.unlock_to_fill_body),
                busy = busy,
                error = error,
                onUnlock = { password ->
                    scope.launch {
                        busy = true
                        error = null
                        try {
                            repository.unlock(password)
                            unlocked = SharedVaultSession.isUnlocked()
                        } catch (_: VaultError) {
                            Log.i(TAG, "unlock rejected (VaultError)")
                            error = getString(R.string.unlock_failed)
                        } finally {
                            busy = false
                        }
                    }
                },
                onCancel = { cancel() },
            )
        } else {
            // Transient state while the result is being delivered.
            Box(Modifier.fillMaxSize())
        }
    }

    private fun deliverResult(outcome: BuildOutcome) {
        val ok = outcome.response != null
        // 3.2 evidence: result code, reason enum, dataset count, inline
        // flag. No origin, no account id, no secret — ever.
        Log.i(
            TAG,
            "auth result: code=${if (ok) "RESULT_OK" else "RESULT_CANCELED"}" +
                " reason=${outcome.reason} datasets=${outcome.datasets} inline=${outcome.inline}",
        )
        if (ok) {
            setResult(
                Activity.RESULT_OK,
                Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, outcome.response),
            )
        } else {
            setResult(Activity.RESULT_CANCELED)
        }
        finish()
    }

    /**
     * The real fill response for the origin and field ids the service
     * passed in. Fail closed on every missing or invalid input; matching
     * and reveal run through the same bridge and factory as the service.
     */
    private suspend fun buildResponse(): BuildOutcome {
        // A2/R-1301: re-verify the caller before building anything. The
        // package (and class) travel in our own immutable PendingIntent;
        // this second check is defence in depth behind the service's own
        // verification. Fail closed on missing or unverified callers.
        val callingPackage = intent.getStringExtra(EXTRA_AUTH_CALLING_PACKAGE)
        val callingClass = intent.getStringExtra(EXTRA_AUTH_CALLING_CLASS)
        if (!BrowserVerifier.isVerifiedBrowser(this, callingPackage, callingClass)) {
            return BuildOutcome(null, AuthCancelReason.CALLER_NOT_VERIFIED, 0, false)
        }
        val origin = intent.getStringExtra(EXTRA_AUTH_ORIGIN)
            ?: return BuildOutcome(null, AuthCancelReason.MISSING_ORIGIN, 0, false)
        if (!isAllowedOriginUrl(origin)) {
            return BuildOutcome(null, AuthCancelReason.ORIGIN_NOT_ALLOWED, 0, false)
        }
        val usernameId = parcelableExtra<AutofillId>(EXTRA_AUTH_USERNAME_ID)
            ?: return BuildOutcome(null, AuthCancelReason.MISSING_FIELD_IDS, 0, false)
        val passwordId = parcelableExtra<AutofillId>(EXTRA_AUTH_PASSWORD_ID)
            ?: return BuildOutcome(null, AuthCancelReason.MISSING_FIELD_IDS, 0, false)
        val bridge = AutofillVaultBridge()
        val matches = fillableMatches(bridge.matchesForUrl(origin))
        if (matches.isEmpty()) {
            // #156/A2: unlocked on a site with no saved login — arm the
            // save flow with a SaveInfo-only response instead of
            // cancelling, so the new login can be saved after this
            // unlock. Both field ids were required above, so the SaveInfo
            // is well-formed. Nothing is filled (no dataset) and nothing
            // is saved without the confirmation UI.
            val response = AutofillResponseFactory.buildSaveOnlyResponse(usernameId, passwordId)
            return BuildOutcome(response, AuthCancelReason.NONE, 0, false)
        }
        val inline = readInlineConfig()
        // FillResponse exposes no dataset getter, so the factory reports the
        // count it built (3.2).
        val built = AutofillResponseFactory.buildFillResponseCounted(
            context = this,
            bridge = bridge,
            matches = matches,
            usernameId = usernameId,
            passwordId = passwordId,
            inline = inline,
        )
        return BuildOutcome(
            response = built.response,
            // matches was non-empty here, so a null response means every
            // password reveal failed (3.2 lists "a failed reveal" separately).
            reason = if (built.response != null) AuthCancelReason.NONE else AuthCancelReason.REVEAL_FAILED,
            datasets = built.datasets,
            inline = built.inlineIncluded,
        )
    }

    @Suppress("DEPRECATION")
    private inline fun <reified T : Parcelable> parcelableExtra(name: String): T? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(name, T::class.java)
        } else {
            intent.getParcelableExtra(name) as? T
        }

    private fun readInlineConfig(): AutofillResponseFactory.InlineConfig? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            readInlineConfigApi30()
        } else {
            null
        }

    @RequiresApi(Build.VERSION_CODES.R)
    private fun readInlineConfigApi30(): AutofillResponseFactory.InlineConfig? {
        val spec = parcelableExtra<InlinePresentationSpec>(EXTRA_AUTH_INLINE_SPEC) ?: return null
        val max = intent.getIntExtra(EXTRA_AUTH_INLINE_MAX, Int.MAX_VALUE)
        return AutofillResponseFactory.InlineConfig(spec, max)
    }
}
