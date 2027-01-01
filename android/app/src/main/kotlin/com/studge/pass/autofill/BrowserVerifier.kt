package com.studge.pass.autofill

import android.content.Context
import android.content.pm.PackageManager
import android.util.Log
import java.security.MessageDigest

/**
 * Verified-browser gate (work-order step A2, the R-1301 fix; decision
 * D-1318). Fill and save offers require the calling app — identified by the
 * SYSTEM-stamped `structure.activityComponent` (see FillStructureParser) —
 * to be a verified browser:
 *
 *  1. its package name is on the bundled browser list, AND
 *  2. its signing certificate SHA-256 matches a listed release fingerprint.
 *
 * The list is Google's privileged-apps file for Google Password Manager
 * passkeys (https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json,
 * downloaded 2026-12-30 over HTTPS, verbatim copy at
 * docs/data/privileged-apps-source.json), release-filtered to real web
 * browsers by tools/build-browser-list.py — debug/test packages,
 * "userdebug" signatures and non-browser entries are left out (see
 * docs/privileged-browsers.md for the full exclusion list). It is bundled
 * as an asset, pinned by SHA-256, and NEVER fetched at run time.
 *
 * Certificate semantics (A2 fix, D-0627): Android documents
 * `signingCertificateHistory` oldest-first — index 0 is the ORIGINAL
 * certificate and the LAST entry is the CURRENT signer. With multiple
 * signers ALL current signer fingerprints must be listed (fail closed);
 * otherwise only the CURRENT signer (the last history entry) must be
 * listed. A rotated-away certificate never grants trust, and
 * `PackageManager.hasSigningCertificate` is not used for acceptance
 * because it also matches past certificates. The list format is the one
 * androidx.credentials `CallingAppInfo.getOrigin(privilegedAllowlist)`
 * consumes; the verification policy here is ours (D-0627).
 *
 * Debug builds only: the instrumented tests drive fills through the debug
 * [com.studge.pass.TestBrowserActivity] WebView, which is not a real
 * browser. The debug source set ships an extra asset
 * ([DEBUG_ASSET]) allowlisting that exact component; release builds do
 * not contain the asset (CI build check), so the exception is provably
 * absent from release. Everything else — other apps, apps with a web
 * view, unknown packages, wrong certificates, any error — gets nothing.
 */
object BrowserVerifier {

    private const val TAG = "BrowserVerifier"

    /** Bundled release-filtered browser list (main source set asset). */
    const val LIST_ASSET = "privileged_browsers.json"

    /** Debug-source-set-only asset allowlisting the instrumented test browser. */
    const val DEBUG_ASSET = "debug_test_browser.json"

    /**
     * SHA-256 of the bundled [LIST_ASSET] bytes, pinned at review time.
     * Provenance and regeneration: docs/privileged-browsers.md,
     * tools/build-browser-list.py. [BrowserVerifierTest] re-verifies the
     * repo file against this pin (the CI tamper check).
     */
    const val PINNED_LIST_SHA256 =
        "9f5c154e77af46a07f1bc7346a569cafa4a37ee7f8d5377a4499a6e2e1b633db"

    /** One allowlisted browser: package name + accepted release fingerprints. */
    data class BrowserEntry(val packageName: String, val fingerprints: Set<String>)

    private val FINGERPRINT_REGEX = Regex("([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}")
    private val PACKAGE_REGEX = Regex("[A-Za-z0-9_]+(\\.[A-Za-z0-9_]+)+")

    // ── Pure logic (JVM-tested in BrowserVerifierTest) ──

    /**
     * Current-signer fingerprints (colon-hex SHA-256) from the raw signing
     * info, pure and JVM-tested. The Android glue in [signingFingerprints]
     * feeds it the platform arrays.
     *
     * Android documents `SigningInfo.getSigningCertificateHistory` as
     * ordered oldest-first: index 0 is the ORIGINAL certificate and the
     * LAST entry is the CURRENT signer
     * (developer.android.com/reference/android/content/pm/SigningInfo).
     * Only the current signer is verified — a rotated-away certificate
     * never grants trust, so a package whose current key is unlisted is
     * refused even when an old listed key appears in its history.
     * [PackageManager.hasSigningCertificate] is deliberately NOT used for
     * acceptance: it matches past (rotated-away) certificates too, which
     * would re-open exactly that downgrade path. Multiple signers: every
     * CURRENT signer (`apkContentsSigners`) must be listed — fail closed
     * if any is missing (multi-signer packages cannot rotate, so these
     * are the current signers). Decision D-0627, risk R-1319.
     */
    fun currentSignerFingerprints(
        signingCertificateHistory: List<ByteArray>?,
        hasMultipleSigners: Boolean,
        apkContentsSigners: List<ByteArray>?,
    ): Set<String> {
        val fingerprints = linkedSetOf<String>()
        if (hasMultipleSigners) {
            if (apkContentsSigners != null) {
                for (sig in apkContentsSigners) {
                    fingerprints.add(sha256ColonHex(sig))
                }
            }
        } else {
            val history = signingCertificateHistory
            if (history != null && history.isNotEmpty()) {
                fingerprints.add(sha256ColonHex(history[history.size - 1]))
            }
        }
        return fingerprints
    }

    /**
     * Matching policy over already-computed current-signer fingerprints
     * (see [currentSignerFingerprints] for which certificates those are):
     * multiple signers -> every current signer fingerprint must be listed
     * (fail closed); otherwise any listed current-signer fingerprint
     * verifies. Decision D-0627.
     */
    fun signaturesMatch(
        entry: BrowserEntry,
        signerFingerprints: Set<String>,
        hasMultipleSigners: Boolean,
    ): Boolean {
        if (signerFingerprints.isEmpty()) return false
        return if (hasMultipleSigners) {
            entry.fingerprints.containsAll(signerFingerprints)
        } else {
            entry.fingerprints.intersect(signerFingerprints).isNotEmpty()
        }
    }

    /**
     * The pure caller verdict. [debugComponents] holds flattened components
     * ("package/Class") from the debug-only asset; it is empty in release.
     */
    fun isVerifiedCaller(
        packageName: String?,
        activityClass: String?,
        signerFingerprints: Set<String>,
        hasMultipleSigners: Boolean,
        entries: List<BrowserEntry>,
        debugComponents: Set<String>,
    ): Boolean {
        if (packageName.isNullOrEmpty()) return false
        if (activityClass != null &&
            debugComponents.contains("$packageName/$activityClass")
        ) {
            return true
        }
        val entry = entries.firstOrNull { it.packageName == packageName } ?: return false
        return signaturesMatch(entry, signerFingerprints, hasMultipleSigners)
    }

    /**
     * Strict parse of the bundled list. Any schema violation throws
     * [JsonException] or [IllegalArgumentException]; the Android glue turns
     * that into an empty list (fail closed). Only "release"-build
     * signatures are kept — a "userdebug" signature is never honored even
     * if one somehow appears in the file.
     */
    fun parseList(json: String): List<BrowserEntry> {
        val root = JsonParser(json).parse() as? Map<*, *>
            ?: throw IllegalArgumentException("list root must be an object")
        if (root.keys != setOf("apps")) {
            throw IllegalArgumentException("list root keys must be exactly {apps}")
        }
        val apps = root["apps"] as? List<*>
            ?: throw IllegalArgumentException("apps must be an array")
        val entries = mutableListOf<BrowserEntry>()
        for (app in apps) {
            val appMap = app as? Map<*, *>
                ?: throw IllegalArgumentException("app entry must be an object")
            if (appMap.keys != setOf("type", "info")) {
                throw IllegalArgumentException("app entry keys must be exactly {type, info}")
            }
            if (appMap["type"] != "android") continue // androidx-compatible skip
            val info = appMap["info"] as? Map<*, *>
                ?: throw IllegalArgumentException("info must be an object")
            if (info.keys != setOf("package_name", "signatures")) {
                throw IllegalArgumentException("info keys must be exactly {package_name, signatures}")
            }
            val pkg = info["package_name"] as? String
                ?: throw IllegalArgumentException("package_name must be a string")
            if (!PACKAGE_REGEX.matches(pkg)) {
                throw IllegalArgumentException("bad package name")
            }
            val sigs = info["signatures"] as? List<*>
                ?: throw IllegalArgumentException("signatures must be an array")
            val fingerprints = linkedSetOf<String>()
            for (sig in sigs) {
                val sigMap = sig as? Map<*, *>
                    ?: throw IllegalArgumentException("signature must be an object")
                if (sigMap.keys != setOf("build", "cert_fingerprint_sha256")) {
                    throw IllegalArgumentException(
                        "signature keys must be exactly {build, cert_fingerprint_sha256}"
                    )
                }
                val build = sigMap["build"] as? String
                    ?: throw IllegalArgumentException("build must be a string")
                val fp = sigMap["cert_fingerprint_sha256"] as? String
                    ?: throw IllegalArgumentException("fingerprint must be a string")
                if (!FINGERPRINT_REGEX.matches(fp)) {
                    throw IllegalArgumentException("malformed fingerprint")
                }
                if (build == "release") {
                    fingerprints.add(fp.uppercase())
                }
            }
            if (fingerprints.isNotEmpty()) {
                entries.add(BrowserEntry(pkg, fingerprints))
            }
        }
        return entries
    }

    /** Strict parse of the debug-only component allowlist asset. */
    fun parseDebugComponents(json: String): Set<String> {
        val root = JsonParser(json).parse() as? Map<*, *>
            ?: throw IllegalArgumentException("debug asset root must be an object")
        if (root.keys != setOf("components")) {
            throw IllegalArgumentException("debug asset keys must be exactly {components}")
        }
        val list = root["components"] as? List<*>
            ?: throw IllegalArgumentException("components must be an array")
        val out = linkedSetOf<String>()
        for (item in list) {
            val component = item as? String
                ?: throw IllegalArgumentException("component must be a string")
            val slash = component.indexOf('/')
            require(slash > 0 && slash < component.length - 1) { "bad component '$component'" }
            out.add(component)
        }
        return out
    }

    // ── Android glue ──

    @Volatile
    private var cachedEntries: List<BrowserEntry>? = null

    @Volatile
    private var cachedDebugComponents: Set<String>? = null

    /** The bundled list; empty on any load/hash/parse failure (fail closed). */
    fun entries(context: Context): List<BrowserEntry> {
        cachedEntries?.let { return it }
        val loaded = loadEntries(context)
        cachedEntries = loaded
        return loaded
    }

    /** The debug component allowlist; empty in release (asset absent). */
    fun debugComponents(context: Context): Set<String> {
        cachedDebugComponents?.let { return it }
        val loaded = loadDebugComponents(context)
        cachedDebugComponents = loaded
        return loaded
    }

    /**
     * The verdict for a caller identified by the system-stamped activity
     * component. Fail closed on every error path.
     */
    fun isVerifiedBrowser(
        context: Context,
        packageName: String?,
        activityClass: String?,
    ): Boolean {
        if (packageName.isNullOrEmpty()) return false
        val debug = debugComponents(context)
        if (activityClass != null && debug.contains("$packageName/$activityClass")) {
            return true
        }
        val signing = signingFingerprints(context, packageName) ?: return false
        return isVerifiedCaller(
            packageName = packageName,
            activityClass = activityClass,
            signerFingerprints = signing.first,
            hasMultipleSigners = signing.second,
            entries = entries(context),
            debugComponents = debug,
        )
    }

    private fun loadEntries(context: Context): List<BrowserEntry> {
        return try {
            val bytes = context.assets.open(LIST_ASSET).use { it.readBytes() }
            val digest = sha256Hex(bytes)
            if (!digest.equals(PINNED_LIST_SHA256, ignoreCase = true)) {
                Log.w(TAG, "browser list SHA-256 mismatch — refusing the list")
                return emptyList()
            }
            parseList(bytes.toString(Charsets.UTF_8))
        } catch (e: Exception) {
            Log.w(TAG, "browser list load failed: ${e::class.simpleName} — fail closed")
            emptyList()
        }
    }

    private fun loadDebugComponents(context: Context): Set<String> {
        return try {
            val bytes = context.assets.open(DEBUG_ASSET).use { it.readBytes() }
            parseDebugComponents(bytes.toString(Charsets.UTF_8))
        } catch (_: Exception) {
            emptySet() // absent in release builds; parse failure fails closed
        }
    }

    /**
     * Current signing-certificate fingerprints (colon-hex SHA-256) and the
     * multiple-signers flag. Multiple signers -> all current signers
     * (`apkContentsSigners`); otherwise the CURRENT certificate, i.e. the
     * LAST entry of `signingCertificateHistory` (index 0 is the
     * original/oldest per Android's documentation — see D-0627). Null when
     * the package is not visible or any error occurs (fail closed).
     */
    private fun signingFingerprints(context: Context, packageName: String): Pair<Set<String>, Boolean>? {
        val info = try {
            context.packageManager.getPackageInfo(
                packageName,
                PackageManager.GET_SIGNING_CERTIFICATES,
            )
        } catch (_: Exception) {
            return null
        }
        val signingInfo = info.signingInfo ?: return null
        return try {
            val multiple = signingInfo.hasMultipleSigners()
            val history = if (multiple) {
                null
            } else {
                signingInfo.signingCertificateHistory?.map { it.toByteArray() }
            }
            val apkSigners = if (multiple) {
                signingInfo.apkContentsSigners?.map { it.toByteArray() }
            } else {
                null
            }
            currentSignerFingerprints(history, multiple, apkSigners) to multiple
        } catch (_: Exception) {
            null
        }
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }

    private fun sha256ColonHex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString(":") { "%02X".format(it) }
}
