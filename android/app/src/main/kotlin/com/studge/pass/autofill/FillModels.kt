package com.studge.pass.autofill

/**
 * Pure fill/save decision logic for the autofill service (Phase 13b,
 * D-1314). Kept free of Android framework types so every branch is
 * unit-testable on the JVM; the service maps framework objects to these
 * primitives and renders the decision.
 *
 * Security rules encoded here (SPEC §12.3, R-1301, founder-approved 13b
 * scope):
 * - The origin comes only from framework structure data (web scheme +
 *   web domain). No origin → no fill (fail closed, compat mode included).
 * - No fill while locked: the decision is [FillDecision.AuthRequired] and
 *   the service answers with an authentication intent, never a dataset.
 * - Matching itself happens in Rust core (`matches_for_url`, PSL-aware,
 *   scheme-bound); this engine only decides what to do with the result.
 */

/** A reconstructed page origin: `scheme://domain/`. */
data class PageOrigin(val scheme: String, val domain: String) {
    fun toUrl(): String = "$scheme://$domain/"
}

/** One vault item offered for filling (no secrets; secrets cross later). */
data class FillMatch(
    val itemId: String,
    val kind: String,
    val title: String,
    val username: String,
)

/** What the service should answer a fill request with. */
sealed class FillDecision {
    /** Caller is not a verified browser (A2/R-1301): offer nothing. */
    data object UnverifiedCaller : FillDecision()

    /** No framework origin (no web domain/scheme): fail closed, offer nothing. */
    data object NoOrigin : FillDecision()

    /** Vault locked: answer with an authentication intent, no datasets. */
    data object AuthRequired : FillDecision()

    /** Unlocked but no item matches this origin. */
    data object NoMatches : FillDecision()

    /**
     * Unlocked, no fillable login for this origin, but the form has both
     * credential fields: answer with a FillResponse that carries ONLY
     * SaveInfo (no dataset) so the system offers to save a new login
     * (#156/A1). Official pattern — developer.android.com/reference/
     * android/service/autofill/SaveInfo: "There might be cases where the
     * AutofillService knows how to fill the screen, but the user has no
     * data for it. In that case, the FillResponse should contain just the
     * SaveInfo, but no Dataset."
     */
    data class SaveOnly(val origin: PageOrigin) : FillDecision()

    /** Unlocked with matches: build one dataset per match. */
    data class Fill(val origin: PageOrigin, val matches: List<FillMatch>) : FillDecision()
}

/** Maximum datasets offered per fill request (keeps the picker usable). */
const val MAX_FILL_MATCHES = 5

/**
 * Decide a fill response from primitive inputs. `matches` must already be
 * the Rust-core result for the reconstructed origin URL; only `login`-kind
 * items are fillable into username/password fields.
 *
 * A2/R-1301: [callerVerified] is the [BrowserVerifier] verdict for the
 * system-stamped calling component. An unverified caller gets nothing —
 * before any origin or lock handling — because the web domain itself is
 * app-provided and cannot be trusted on its own.
 *
 * #156/A1: [hasBothCredentialFields] gates the SaveOnly answer — a
 * SaveInfo-only response is offered only when the form really has both
 * the username and the password field.
 */
fun decideFill(
    hasWebOrigin: Boolean,
    scheme: String?,
    domain: String?,
    isUnlocked: Boolean,
    matches: List<FillMatch>,
    callerVerified: Boolean,
    hasBothCredentialFields: Boolean,
): FillDecision {
    if (!callerVerified) {
        return FillDecision.UnverifiedCaller
    }
    if (!hasWebOrigin || scheme.isNullOrEmpty() || domain.isNullOrEmpty()) {
        return FillDecision.NoOrigin
    }
    if (!isUnlocked) {
        return FillDecision.AuthRequired
    }
    val origin = PageOrigin(scheme = scheme.lowercase(), domain = domain.lowercase())
    val fillable = fillableMatches(matches)
    if (fillable.isNotEmpty()) {
        return FillDecision.Fill(origin, fillable)
    }
    // #156/A1: no fillable login for this origin. Arm the save flow only
    // when the form really has both credential fields; anything less keeps
    // the old fail-closed null answer.
    return if (hasBothCredentialFields) {
        FillDecision.SaveOnly(origin)
    } else {
        FillDecision.NoMatches
    }
}

/** The only item kind with username/password fields fillable into forms. */
const val LOGIN_KIND = "login"

/** Schemes the autofill flow will ever fill into (SPEC §12.3, R-1301). */
val ALLOWED_WEB_SCHEMES = setOf("http", "https")

/**
 * True when an origin URL is a well-formed http(s) origin. The auth
 * activity re-validates the origin extra with this before matching
 * (defence in depth: the extra arrives through our own immutable
 * PendingIntent, but the activity still fails closed on anything else).
 */
fun isAllowedOriginUrl(url: String?): Boolean {
    if (url == null) return false
    val scheme = url.substringBefore("://", "")
    val rest = url.substringAfter("://", "")
    return scheme.lowercase() in ALLOWED_WEB_SCHEMES && rest.isNotEmpty()
}

/** The fillable subset of matches: login kind only, capped for the picker. */
fun fillableMatches(matches: List<FillMatch>): List<FillMatch> =
    matches.filter { it.kind == LOGIN_KIND }.take(MAX_FILL_MATCHES)

/** Field names inside a login item (core templates, D-1302). */
const val FIELD_USERNAME = "username"
const val FIELD_PASSWORD = "password"

/** Credentials captured from a save request (user-typed, not vault data). */
data class SaveDraft(
    val title: String,
    val username: String,
    val password: String,
    val originUrl: String?,
) {
    /** A save needs both credential fields; anything less is not offered. */
    fun isComplete(): Boolean = username.isNotEmpty() && password.isNotEmpty()
}

/** What the service should answer a save request with. */
sealed class SaveDecision {
    /** Nothing complete to save: answer success with no UI. */
    data object NothingToSave : SaveDecision()

    /** Offer the confirmation UI (which unlocks first if needed). */
    data class Confirm(val draft: SaveDraft) : SaveDecision()
}

/**
 * Decide a save response (A5): the same verified-browser and origin gates
 * as filling apply before a website address is stored with a saved login.
 * An unverified caller or a missing/unclear origin means no save offer.
 */
fun decideSave(
    draft: SaveDraft?,
    callerVerified: Boolean,
    hasWebOrigin: Boolean,
): SaveDecision {
    if (!callerVerified || !hasWebOrigin) {
        return SaveDecision.NothingToSave
    }
    return if (draft != null && draft.isComplete()) {
        SaveDecision.Confirm(draft)
    } else {
        SaveDecision.NothingToSave
    }
}

/** A3: one saved login considered for the duplicate check (password revealed by the bridge). */
data class SavedLoginCandidate(
    val itemId: String,
    val title: String,
    val username: String,
    val password: String?,
)

/**
 * A3 (work order 2027-01-02): what the save confirmation should do with a
 * draft once the vault is unlocked.
 */
sealed class SaveDuplicateCheck {
    /** No login item exists for this origin: normal save. */
    data object NoLoginForOrigin : SaveDuplicateCheck()

    /** Logins exist for this origin but only with other usernames: normal save. */
    data object OtherUsernamesOnly : SaveDuplicateCheck()

    /** Same username and same password: nothing may be added. */
    data class AlreadySaved(val itemId: String) : SaveDuplicateCheck()

    /** Same username, different (or unreadable) password: the user chooses. */
    data class SameUsernameOtherPassword(val itemId: String, val title: String) : SaveDuplicateCheck()

    /** The check itself failed (locked mid-flow / FFI error): fail closed, save nothing. */
    data object CheckFailed : SaveDuplicateCheck()
}

/**
 * A3: pure duplicate decision, unit-tested on the JVM ([SaveDuplicateTest]).
 * The bridge supplies the candidates (core matches for the draft's origin
 * with revealed passwords); this function only compares and never logs.
 * A null password (reveal failed) is treated as "cannot confirm a
 * duplicate": the user gets the update/save-as-new choice rather than a
 * false "Already saved" or a silent duplicate add.
 */
fun decideSaveDuplicate(
    draftUsername: String,
    draftPassword: String,
    candidates: List<SavedLoginCandidate>,
): SaveDuplicateCheck {
    if (candidates.isEmpty()) return SaveDuplicateCheck.NoLoginForOrigin
    val sameUser = candidates.filter { it.username == draftUsername }
    if (sameUser.isEmpty()) return SaveDuplicateCheck.OtherUsernamesOnly
    for (c in sameUser) {
        if (c.password != null && c.password == draftPassword) {
            return SaveDuplicateCheck.AlreadySaved(c.itemId)
        }
    }
    val first = sameUser.first()
    return SaveDuplicateCheck.SameUsernameOtherPassword(first.itemId, first.title)
}
