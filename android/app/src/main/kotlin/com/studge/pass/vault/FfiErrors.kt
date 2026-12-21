package com.studge.pass.vault

import com.studge.pass.core.FfiException

/**
 * Maps generated UniFFI errors to secret-free [VaultError]s. Shared by the
 * UI repository and the autofill bridge (13b) so every FFI boundary maps
 * errors the same way; the generated messages are static and carry no
 * secret material.
 */
internal object FfiErrors {

    fun map(e: FfiException): VaultError = when (e) {
        is FfiException.WrongCredentials -> VaultError.WrongCredentials()
        is FfiException.NoAccount -> VaultError.NoAccount()
        is FfiException.Locked -> VaultError.Locked()
        else -> VaultError.Internal()
    }
}
