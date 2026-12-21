package com.studge.pass.ui

import com.studge.pass.R

/** Display names for the wire-stable item kind ids (core `ItemKind::as_str`). */
object KindLabels {
    fun labelRes(kind: String): Int = when (kind) {
        "login" -> R.string.kind_login
        "passkey" -> R.string.kind_passkey
        "secure_note" -> R.string.kind_secure_note
        "card" -> R.string.kind_card
        "identity" -> R.string.kind_identity
        "ssh_key" -> R.string.kind_ssh_key
        "aadhaar" -> R.string.kind_aadhaar
        "pan" -> R.string.kind_pan
        "upi" -> R.string.kind_upi
        "netbanking" -> R.string.kind_netbanking
        "digilocker" -> R.string.kind_digilocker
        "passport" -> R.string.kind_passport
        "voter_id" -> R.string.kind_voter_id
        else -> R.string.kind_unknown
    }
}
