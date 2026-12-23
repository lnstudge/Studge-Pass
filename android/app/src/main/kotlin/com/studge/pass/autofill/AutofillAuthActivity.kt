package com.studge.pass.autofill

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Parcelable
import android.os.SystemClock
import android.util.Log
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
class AutofillAuthActivity : FragmentActivity() {

    companion object {
        const val EXTRA_AUTH_ORIGIN = "com.studge.pass.extra.AUTH_ORIGIN"
        const val EXTRA_AUTH_USERNAME_ID = "com.studge.pass.extra.AUTH_USERNAME_ID"
        const val EXTRA_AUTH_PASSWORD_ID = "com.studge.pass.extra.AUTH_PASSWORD_ID"
        const val EXTRA_AUTH_INLINE_SPEC = "com.studge.pass.extra.AUTH_INLINE_SPEC"
        const val EXTRA_AUTH_INLINE_MAX = "com.studge.pass.extra.AUTH_INLINE_MAX"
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
            setResult(Activity.RESULT_CANCELED)
            finish()
        }

        // Once the vault is unlocked (here or already), build the real
        // response and hand it to the framework, then close. Fail closed if
        // the vault locks (the auto-lock landing mid-flow) or any vault
        // error occurs while building: RESULT_CANCELED, nothing filled —
        // never a crash in the filled app's session.
        LaunchedEffect(unlocked) {
            if (unlocked) {
                diagUnlock("result shown success")
                val response = try {
                    buildResponse()
                } catch (_: Exception) {
                    null
                }
                deliverResult(response)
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
                    // 13b diagnostics (diag branch only): timestamped
                    // breadcrumbs for the unlock tap, debug builds only.
                    // Never log the password, keys or vault data.
                    diagUnlock("click received")
                    scope.launch {
                        busy = true
                        error = null
                        try {
                            diagUnlock("unlock started")
                            repository.unlock(password)
                            diagUnlock("unlock finished ok")
                            unlocked = SharedVaultSession.isUnlocked()
                        } catch (_: VaultError) {
                            diagUnlock("unlock finished error")
                            error = getString(R.string.unlock_failed)
                            diagUnlock("result shown error")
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

    /**
     * 13b diagnostics (diag branch only): timestamped breadcrumbs for the
     * unlock tap, emitted only in debug builds. Never logs the password,
     * keys or vault data — event names and uptime only.
     */
    private fun diagUnlock(event: String) {
        if (BuildConfig.DEBUG) {
            Log.d("DiagUnlock", "$event uptime=${SystemClock.uptimeMillis()}")
        }
    }

    private fun deliverResult(response: FillResponse?) {
        if (response != null) {
            setResult(
                Activity.RESULT_OK,
                Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response),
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
    private suspend fun buildResponse(): FillResponse? {
        val origin = intent.getStringExtra(EXTRA_AUTH_ORIGIN) ?: return null
        if (!isAllowedOriginUrl(origin)) return null
        val usernameId = parcelableExtra<AutofillId>(EXTRA_AUTH_USERNAME_ID) ?: return null
        val passwordId = parcelableExtra<AutofillId>(EXTRA_AUTH_PASSWORD_ID) ?: return null
        val bridge = AutofillVaultBridge()
        val matches = fillableMatches(bridge.matchesForUrl(origin))
        if (matches.isEmpty()) return null
        return AutofillResponseFactory.buildFillResponse(
            context = this,
            bridge = bridge,
            matches = matches,
            usernameId = usernameId,
            passwordId = passwordId,
            inline = readInlineConfig(),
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
