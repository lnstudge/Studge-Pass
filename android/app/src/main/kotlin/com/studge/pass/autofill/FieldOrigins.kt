package com.studge.pass.autofill

/**
 * Per-field web-origin resolution (work-order step A3, R-1301 defence in
 * depth). Pure model — no Android framework types — so every rule is
 * unit-testable on the JVM ([FieldOriginsTest]).
 *
 * The bug this fixes: the parser used to take the FIRST web domain found
 * anywhere in the structure and apply it to every field. A page can contain
 * a frame from another website, so the domain that counts for a field is
 * that of the field itself or of its nearest parent that reports one.
 *
 * Rules (fail closed everywhere):
 * - A field's origin comes from the nearest node — the field itself or an
 *   ancestor — that reports a web domain. The scheme must be reported by
 *   the SAME node: AOSP sets scheme and domain together in
 *   `ViewNode.setWebDomain`, and a node that claims a domain without a
 *   valid http(s) scheme makes the field's origin UNRESOLVABLE — it must
 *   not fall through to an ancestor's origin (a hostile frame could
 *   otherwise borrow the bank page's origin).
 * - Username and password fields must all resolve to the SAME origin.
 *   If any hinted field is unresolvable, has no origin, or fields disagree
 *   (hostile frame in a bank page, bank frame in a hostile page, two forms
 *   of different origins), the result is null and the service offers
 *   nothing.
 */

/** One node of the pure structure tree the parser builds from the framework structure. */
data class StructureNode(
    val webScheme: String?,
    val webDomain: String?,
    val isUsernameField: Boolean,
    val isPasswordField: Boolean,
    val children: List<StructureNode> = emptyList(),
)

/** A resolved field origin: scheme + domain reported by one single node. */
data class ResolvedOrigin(val scheme: String, val domain: String) {
    fun toUrl(): String = "$scheme://${domain.lowercase()}/"
}

/** The origin state of one node while walking down the tree. */
private sealed class OriginState {
    data class Resolved(val origin: ResolvedOrigin) : OriginState()
    /** A node claimed a web domain but without a valid scheme on the same node. */
    data object Unresolvable : OriginState()
    /** No node up the chain claimed a domain. */
    data object None : OriginState()
}

/**
 * The single common origin of every username/password-hinted field in the
 * tree, or null when there is none or it is unclear (offer nothing).
 */
fun resolveCommonOrigin(root: StructureNode): ResolvedOrigin? {
    val fieldStates = mutableListOf<OriginState>()
    var usernameSeen = false
    var passwordSeen = false

    fun visit(node: StructureNode, inherited: OriginState) {
        val domain = node.webDomain
        val scheme = node.webScheme?.lowercase()
        val state = if (domain != null) {
            // This node claims a domain: it decides the origin for its whole
            // subtree, and the scheme must be on the same node.
            if (scheme != null && scheme in ALLOWED_WEB_SCHEMES && domain.isNotEmpty()) {
                OriginState.Resolved(ResolvedOrigin(scheme, domain.lowercase()))
            } else {
                OriginState.Unresolvable
            }
        } else {
            inherited
        }
        if (node.isUsernameField) {
            usernameSeen = true
            fieldStates.add(state)
        }
        if (node.isPasswordField) {
            passwordSeen = true
            fieldStates.add(state)
        }
        for (child in node.children) {
            visit(child, state)
        }
    }

    visit(root, OriginState.None)

    // A fill or save needs both credential fields (same rule as the service).
    if (!usernameSeen || !passwordSeen) return null
    if (fieldStates.any { it !is OriginState.Resolved }) return null
    val origins = fieldStates.map { (it as OriginState.Resolved).origin }
    val first = origins.first()
    return if (origins.all { it == first }) first else null
}
