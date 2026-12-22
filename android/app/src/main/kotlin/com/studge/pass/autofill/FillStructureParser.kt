package com.studge.pass.autofill

import android.app.assist.AssistStructure
import android.os.Build
import android.view.View
import android.view.autofill.AutofillId

/**
 * Walks the framework-provided [AssistStructure] and extracts only what
 * the autofill service may trust (SPEC §12.3, R-1301): the web origin
 * (scheme + domain, both set by the browser/WebView, never by page
 * scripts) and the username/password field ids. Page-controlled data is
 * never used as an origin.
 *
 * Fail-closed rules (founder-approved 13b scope):
 * - No web domain or no scheme → [ParsedStructure.hasWebOrigin] is false
 *   and the service offers nothing (compat mode included).
 * - Only `http`/`https` schemes are accepted; anything else is treated as
 *   no origin.
 */
data class ParsedStructure(
    val packageName: String,
    val webScheme: String?,
    val webDomain: String?,
    val usernameFieldId: AutofillId?,
    val passwordFieldId: AutofillId?,
    val enteredUsername: String?,
    val enteredPassword: String?,
) {
    fun hasWebOrigin(): Boolean =
        webScheme in ALLOWED_WEB_SCHEMES && !webDomain.isNullOrEmpty()

    /** The origin URL reconstructed from framework data, for core matching. */
    fun originUrl(): String? =
        if (hasWebOrigin()) "$webScheme://${webDomain!!.lowercase()}/" else null
}

class FillStructureParser {

    fun parse(structure: AssistStructure?): ParsedStructure {
        if (structure == null) {
            return ParsedStructure(
                packageName = "",
                webScheme = null,
                webDomain = null,
                usernameFieldId = null,
                passwordFieldId = null,
                enteredUsername = null,
                enteredPassword = null,
            )
        }
        val walk = Walk()
        // AssistStructure exposes window nodes, each with a root view node.
        for (w in 0 until structure.windowNodeCount) {
            walk.visit(structure.getWindowNodeAt(w)?.rootViewNode, 0)
        }
        return ParsedStructure(
            packageName = structure.activityComponent?.packageName.orEmpty(),
            webScheme = walk.scheme,
            webDomain = walk.domain,
            usernameFieldId = walk.usernameId,
            passwordFieldId = walk.passwordId,
            enteredUsername = walk.enteredUsername,
            enteredPassword = walk.enteredPassword,
        )
    }

    /** Build the save draft from parsed data; null when nothing usable. */
    fun toSaveDraft(parsed: ParsedStructure): SaveDraft? {
        val username = parsed.enteredUsername ?: return null
        val password = parsed.enteredPassword ?: return null
        val origin = parsed.originUrl()
        val title = parsed.webDomain?.lowercase()
            ?: parsed.packageName.ifEmpty { null }
            ?: return null
        return SaveDraft(
            title = title,
            username = username,
            password = password,
            originUrl = origin,
        )
    }

    private class Walk {
        var scheme: String? = null
        var domain: String? = null
        var usernameId: AutofillId? = null
        var passwordId: AutofillId? = null
        var enteredUsername: String? = null
        var enteredPassword: String? = null

        fun visit(node: AssistStructure.ViewNode?, depth: Int) {
            if (node == null || depth > MAX_DEPTH) return

            // Origin: first non-null wins; browsers set it on the web root.
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                if (scheme == null) scheme = node.webScheme?.lowercase()
            }
            if (domain == null) domain = node.webDomain?.lowercase()

            val hints = node.autofillHints
            val isUsername = hints?.any {
                it.equals(View.AUTOFILL_HINT_USERNAME, ignoreCase = true) ||
                    it.equals(View.AUTOFILL_HINT_EMAIL_ADDRESS, ignoreCase = true)
            } == true
            // Chromium reports the HTML autocomplete token as the hint
            // (e.g. "current-password"), not just View.AUTOFILL_HINT_PASSWORD
            // ("password") — found by the 13b e2e test on a real WebView.
            val isPassword = hints?.any {
                it.contains("password", ignoreCase = true)
            } == true

            if (isUsername && usernameId == null) {
                usernameId = node.autofillId
                enteredUsername = node.text?.toString() ?: node.autofillValue?.textValue?.toString()
            }
            if (isPassword && passwordId == null) {
                passwordId = node.autofillId
                enteredPassword = node.text?.toString() ?: node.autofillValue?.textValue?.toString()
            }

            for (i in 0 until node.childCount) {
                visit(node.getChildAt(i), depth + 1)
            }
        }
    }
}

/** Depth cap on the structure walk (defence in depth; system data). */
private const val MAX_DEPTH = 64
