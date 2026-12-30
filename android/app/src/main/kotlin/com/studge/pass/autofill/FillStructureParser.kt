package com.studge.pass.autofill

import android.app.assist.AssistStructure
import android.os.Build
import android.view.View
import android.view.autofill.AutofillId

/**
 * Walks the framework-provided [AssistStructure] and extracts what the
 * autofill service may use (SPEC §12.3, R-1301, work-order A2/A3):
 * the calling activity component (system-stamped, see below), the web
 * origin resolved PER FIELD ([resolveCommonOrigin]) and the
 * username/password field ids.
 *
 * Trust model (corrected 2026-12-30, R-1301):
 * - `webDomain`/`webScheme` are APP-PROVIDED: any app can call
 *   `ViewStructure.setWebDomain()` on its own views, and AOSP parses the
 *   scheme out of that text (`AssistStructure.ViewNode.setWebDomain`:
 *   `mWebScheme = uri.getScheme()`). They are NEVER trusted on their own —
 *   the caller must additionally be a verified browser (A2), and the origin
 *   must be consistent across the credential fields (A3, below).
 * - `activityComponent` is stamped by system_server
 *   (`ActivityTaskManagerService.reportAssistContextExtras` sets it from its
 *   own ActivityRecord), so it identifies the real calling activity.
 *
 * Fail-closed rules:
 * - No resolvable common origin for the credential fields →
 *   [ParsedStructure.hasWebOrigin] is false and the service offers nothing
 *   (compat mode included).
 * - Only `http`/`https` schemes are accepted; anything else is treated as
 *   no origin.
 */
data class ParsedStructure(
    val packageName: String,
    val activityClassName: String?,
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
                activityClassName = null,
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
        // All windows form one forest under a synthetic root: a field's
        // origin comes from its own window tree only, and fields in
        // different windows must still agree on one origin (fail closed).
        val roots = mutableListOf<StructureNode>()
        for (w in 0 until structure.windowNodeCount) {
            walk.visit(structure.getWindowNodeAt(w)?.rootViewNode, 0)?.let { roots.add(it) }
        }
        val common = resolveCommonOrigin(
            StructureNode(
                webScheme = null,
                webDomain = null,
                isUsernameField = false,
                isPasswordField = false,
                children = roots,
            )
        )
        val component = structure.activityComponent
        return ParsedStructure(
            packageName = component?.packageName.orEmpty(),
            activityClassName = component?.className,
            webScheme = common?.scheme,
            webDomain = common?.domain,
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

    /**
     * Builds the pure [StructureNode] tree (for [resolveCommonOrigin]) while
     * capturing the first username/password field ids and their entered text.
     * Returns null for a null node; depth-capped like the old walk.
     */
    private class Walk {
        var usernameId: AutofillId? = null
        var passwordId: AutofillId? = null
        var enteredUsername: String? = null
        var enteredPassword: String? = null

        fun visit(node: AssistStructure.ViewNode?, depth: Int): StructureNode? {
            if (node == null || depth > MAX_DEPTH) return null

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

            val children = mutableListOf<StructureNode>()
            for (i in 0 until node.childCount) {
                visit(node.getChildAt(i), depth + 1)?.let { children.add(it) }
            }
            return StructureNode(
                // webScheme exists only on API 29+; below that it stays null
                // and no origin resolves (fail closed, same as before A3).
                webScheme = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    node.webScheme
                } else {
                    null
                },
                webDomain = node.webDomain,
                isUsernameField = isUsername,
                isPasswordField = isPassword,
                children = children,
            )
        }
    }
}

/** Depth cap on the structure walk (defence in depth; system data). */
private const val MAX_DEPTH = 64
