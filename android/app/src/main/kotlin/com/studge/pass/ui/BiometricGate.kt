package com.studge.pass.ui

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import com.studge.pass.vault.AuthKind
import com.studge.pass.vault.VaultError
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.util.concurrent.Executors
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Guards Secret Key release with BiometricPrompt (SPEC §12.1, R-1307).
 *
 * When [AuthKind.NONE] (no biometric and no device credential enrolled) the
 * block runs directly — the Keystore still wraps the secret, but no user
 * authentication is possible on such a device; settings shows a warning and
 * THREAT_MODEL records the degraded path.
 *
 * Otherwise a system BiometricPrompt is shown and the block runs only after
 * success, inside the Keystore authentication window (D-1307). Cancellation
 * or failure raises [VaultError.AuthFailed]; nothing secret is returned.
 */
class BiometricGate(private val activity: FragmentActivity) {

    suspend fun <T> authorize(authKind: AuthKind, block: () -> T): T {
        if (authKind == AuthKind.NONE) {
            return withContext(Dispatchers.IO) { block() }
        }
        withContext(Dispatchers.Main) { prompt(authKind) }
        return withContext(Dispatchers.IO) { block() }
    }

    private suspend fun prompt(authKind: AuthKind) =
        suspendCancellableCoroutine<Unit> { continuation ->
            val executor = Executors.newSingleThreadExecutor()
            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    executor.shutdown()
                    if (continuation.isActive) continuation.resume(Unit)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    executor.shutdown()
                    if (continuation.isActive) {
                        continuation.resumeWithException(VaultError.AuthFailed())
                    }
                }

                override fun onAuthenticationFailed() {
                    // A single non-matching biometric: the prompt stays up and
                    // the system limits retries; nothing to do here.
                }
            }
            val prompt = BiometricPrompt(activity, executor, callback)
            val allowed = when (authKind) {
                AuthKind.BIOMETRIC -> BiometricManager.Authenticators.BIOMETRIC_STRONG
                AuthKind.DEVICE_CREDENTIAL ->
                    BiometricManager.Authenticators.BIOMETRIC_STRONG or
                        BiometricManager.Authenticators.DEVICE_CREDENTIAL
                AuthKind.NONE -> 0 // unreachable: authorize() short-circuits
            }
            val builder = BiometricPrompt.PromptInfo.Builder()
                .setTitle(activity.getString(com.studge.pass.R.string.biometric_prompt_title))
                .setSubtitle(activity.getString(com.studge.pass.R.string.biometric_prompt_subtitle))
                .setAllowedAuthenticators(allowed)
                .setConfirmationRequired(false)
            if (allowed and BiometricManager.Authenticators.DEVICE_CREDENTIAL == 0) {
                // The system does not allow a negative button when the device
                // credential is an allowed authenticator.
                builder.setNegativeButtonText(activity.getString(com.studge.pass.R.string.biometric_cancel))
            }
            continuation.invokeOnCancellation { executor.shutdown() }
            prompt.authenticate(builder.build())
        }
}
