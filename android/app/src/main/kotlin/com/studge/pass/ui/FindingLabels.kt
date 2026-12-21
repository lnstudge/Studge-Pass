package com.studge.pass.ui

import com.studge.pass.R

/** Display names for the health finding machine names (core `Finding::as_str`). */
object FindingLabels {
    fun labelRes(finding: String): Int = when (finding) {
        "breached" -> R.string.finding_breached
        "weak" -> R.string.finding_weak
        "reused" -> R.string.finding_reused
        "old" -> R.string.finding_old
        "no-2fa" -> R.string.finding_no_2fa
        "passkey-capable-password-only" -> R.string.finding_passkey_capable
        "fallback-password" -> R.string.finding_fallback_password
        "passkey-elsewhere" -> R.string.finding_passkey_elsewhere
        else -> R.string.finding_unknown
    }
}
