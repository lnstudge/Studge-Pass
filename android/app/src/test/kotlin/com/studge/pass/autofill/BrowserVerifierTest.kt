package com.studge.pass.autofill

import java.io.File
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * JVM tests for the A2 verified-browser gate: the pure caller verdict, the
 * current-signer signature semantics (D-0627), strict list parsing, and the
 * SHA-256 pin of the bundled list (the CI tamper check — the test reads the
 * repo file and re-verifies it against [BrowserVerifier.PINNED_LIST_SHA256]).
 */
class BrowserVerifierTest {

    private companion object {
        const val CHROME = "com.android.chrome"
        const val CHROME_RELEASE_FP =
            "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83"
        const val OTHER_FP =
            "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
        const val SILK_RELEASE_FP_1 =
            "2F:19:AD:EB:28:4E:B3:6F:7F:07:78:61:52:B9:A1:D1:4B:21:65:32:03:AD:0B:04:EB:BF:9C:73:AB:6D:76:25"
        const val SILK_RELEASE_FP_2 =
            "70:D5:68:EC:6A:E6:F3:38:BC:1A:63:99:A6:53:7E:E0:69:08:CA:1D:72:FB:8F:F0:48:74:AB:95:43:3B:25:0E"
        const val SILK_USERDEBUG_FP =
            "7C:AC:39:19:37:98:1B:61:34:BD:CE:1F:D9:83:4C:25:31:81:F5:AB:F9:1D:ED:60:78:21:0D:0F:91:AC:E3:60"
        const val TEST_BROWSER_COMPONENT = "com.studge.pass/com.studge.pass.TestBrowserActivity"
    }

    private fun bundledListFile(): File {
        // Unit tests run with the module dir as working directory; try the
        // known layouts so a layout change fails loudly instead of silently.
        val candidates = listOf(
            File("src/main/assets/${BrowserVerifier.LIST_ASSET}"),
            File("app/src/main/assets/${BrowserVerifier.LIST_ASSET}"),
        )
        return candidates.firstOrNull { it.isFile }
            ?: throw AssertionError("bundled list not found in $candidates")
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }

    @Test
    fun bundledListMatchesPinnedSha256() {
        // CI tamper check: the committed asset must hash to the reviewed pin.
        val bytes = bundledListFile().readBytes()
        assertEquals(BrowserVerifier.PINNED_LIST_SHA256, sha256Hex(bytes))
    }

    @Test
    fun bundledListParsesToRealBrowsersOnly() {
        val entries = BrowserVerifier.parseList(bundledListFile().readText())
        assertEquals(57, entries.size)
        val chrome = entries.first { it.packageName == CHROME }
        assertEquals(setOf(CHROME_RELEASE_FP), chrome.fingerprints)
        // No debug/test packages and no userdebug signatures made it in.
        assertFalse(entries.any { it.packageName == "com.google.android.gms" })
        assertFalse(entries.any { it.packageName == "com.microsoft.rdc.androidx" })
        assertFalse(entries.any { it.packageName == "com.fido.fido2client" })
        assertFalse(entries.any { it.packageName.endsWith(".debug") })
        assertFalse(entries.any { it.packageName == "com.google.android.apps.chrome" })
    }

    @Test
    fun bundledListContainsAmazonSilkWithReleaseFingerprintsOnly() {
        // A1: com.amazon.cloud9 is Amazon's Silk browser (was wrongly
        // excluded as "AWS Cloud9 IDE"). It must be allowlisted with its
        // release fingerprints from the same Google source file, and its
        // userdebug fingerprint must not be honored.
        val entries = BrowserVerifier.parseList(bundledListFile().readText())
        val silk = entries.firstOrNull { it.packageName == "com.amazon.cloud9" }
            ?: throw AssertionError("com.amazon.cloud9 (Amazon Silk) missing from the bundled list")
        assertEquals(setOf(SILK_RELEASE_FP_1, SILK_RELEASE_FP_2), silk.fingerprints)
        assertFalse(silk.fingerprints.contains(SILK_USERDEBUG_FP))
    }

    @Test
    fun listedBrowserWithMatchingCertificateIsVerified() {
        val entries = BrowserVerifier.parseList(bundledListFile().readText())
        assertTrue(
            BrowserVerifier.isVerifiedCaller(
                packageName = CHROME,
                activityClass = "com.google.android.apps.chrome.Main",
                signerFingerprints = setOf(CHROME_RELEASE_FP),
                hasMultipleSigners = false,
                entries = entries,
                debugComponents = emptySet(),
            )
        )
    }

    @Test
    fun wrongCertificateIsRejected() {
        val entries = BrowserVerifier.parseList(bundledListFile().readText())
        assertFalse(
            BrowserVerifier.isVerifiedCaller(
                packageName = CHROME,
                activityClass = "com.google.android.apps.chrome.Main",
                signerFingerprints = setOf(OTHER_FP),
                hasMultipleSigners = false,
                entries = entries,
                debugComponents = emptySet(),
            )
        )
    }

    @Test
    fun unknownPackageIsRejected() {
        val entries = BrowserVerifier.parseList(bundledListFile().readText())
        assertFalse(
            BrowserVerifier.isVerifiedCaller(
                packageName = "com.hostile.app",
                activityClass = "com.hostile.app.MainActivity",
                signerFingerprints = setOf(CHROME_RELEASE_FP),
                hasMultipleSigners = false,
                entries = entries,
                debugComponents = emptySet(),
            )
        )
    }

    @Test
    fun nullOrEmptyPackageIsRejected() {
        val entries = BrowserVerifier.parseList(bundledListFile().readText())
        assertFalse(
            BrowserVerifier.isVerifiedCaller(
                packageName = null,
                activityClass = null,
                signerFingerprints = setOf(CHROME_RELEASE_FP),
                hasMultipleSigners = false,
                entries = entries,
                debugComponents = emptySet(),
            )
        )
        assertFalse(
            BrowserVerifier.isVerifiedCaller(
                packageName = "",
                activityClass = null,
                signerFingerprints = setOf(CHROME_RELEASE_FP),
                hasMultipleSigners = false,
                entries = entries,
                debugComponents = emptySet(),
            )
        )
    }

    @Test
    fun singleSignerListedFingerprintMatches() {
        // Single-signer matching at the signaturesMatch level: a listed
        // fingerprint verifies, an unlisted one does not. (History ORDER —
        // which entry is the current signer — is covered by
        // rotationVerifiesTheCurrentSignerNotTheOriginal.)
        val entry = BrowserVerifier.BrowserEntry(CHROME, setOf(CHROME_RELEASE_FP))
        assertTrue(BrowserVerifier.signaturesMatch(entry, setOf(CHROME_RELEASE_FP), false))
        assertFalse(BrowserVerifier.signaturesMatch(entry, setOf(OTHER_FP), false))
    }

    @Test
    fun multipleSignersAllMustBeListed() {
        val entry = BrowserVerifier.BrowserEntry(
            "com.example.browser",
            setOf(CHROME_RELEASE_FP, OTHER_FP),
        )
        // Both signers listed -> verified.
        assertTrue(
            BrowserVerifier.signaturesMatch(
                entry, setOf(CHROME_RELEASE_FP, OTHER_FP), hasMultipleSigners = true
            )
        )
        // One signer missing from the list -> rejected.
        assertFalse(
            BrowserVerifier.signaturesMatch(
                entry, setOf(CHROME_RELEASE_FP, "11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF:11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF"),
                hasMultipleSigners = true,
            )
        )
        // Single-signer path with an empty fingerprint set -> rejected.
        assertFalse(BrowserVerifier.signaturesMatch(entry, emptySet(), false))
    }

    // ── A2: signing-certificate history semantics ──

    /** Deterministic fake certificate bytes (never a real certificate). */
    private fun certBytes(seed: String): ByteArray = ("fake-cert-$seed").toByteArray()

    /** Colon-hex SHA-256 of fake cert bytes, same shape as the verifier's. */
    private fun fp(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString(":") { "%02X".format(it) }

    @Test
    fun rotationVerifiesTheCurrentSignerNotTheOriginal() {
        // Android documents signingCertificateHistory oldest-first: index 0
        // is the ORIGINAL certificate and the LAST entry is the CURRENT
        // signer (developer.android.com/reference/android/content/pm/
        // SigningInfo). A rotated browser (original -> current) must be
        // verified by its CURRENT certificate only.
        val original = certBytes("original")
        val current = certBytes("current")
        val history = listOf(original, current)
        val fps = BrowserVerifier.currentSignerFingerprints(history, false, null)
        // Only the current signer's fingerprint may be returned...
        assertEquals(setOf(fp(current)), fps)
        // ...so a list carrying the new fingerprint accepts the rotated app...
        val entryNew = BrowserVerifier.BrowserEntry(CHROME, setOf(fp(current)))
        assertTrue(BrowserVerifier.signaturesMatch(entryNew, fps, false))
        // ...and a list carrying only the old (rotated-away) fingerprint
        // refuses it — an old listed key must never grant trust.
        val entryOld = BrowserVerifier.BrowserEntry(CHROME, setOf(fp(original)))
        assertFalse(BrowserVerifier.signaturesMatch(entryOld, fps, false))
    }

    @Test
    fun noRotationSingleEntryHistoryIsTheCurrentSigner() {
        val only = certBytes("only")
        val fps = BrowserVerifier.currentSignerFingerprints(listOf(only), false, null)
        assertEquals(setOf(fp(only)), fps)
    }

    @Test
    fun multipleSignersReturnsAllCurrentSignersAndAllMustBeListed() {
        val a = certBytes("signer-a")
        val b = certBytes("signer-b")
        val fps = BrowserVerifier.currentSignerFingerprints(null, true, listOf(a, b))
        assertEquals(setOf(fp(a), fp(b)), fps)
        // Every current signer must be listed; one missing -> refused.
        val entryBoth = BrowserVerifier.BrowserEntry(CHROME, setOf(fp(a), fp(b)))
        assertTrue(BrowserVerifier.signaturesMatch(entryBoth, fps, true))
        val entryOne = BrowserVerifier.BrowserEntry(CHROME, setOf(fp(a)))
        assertFalse(BrowserVerifier.signaturesMatch(entryOne, fps, true))
    }

    @Test
    fun wrongCertificateIsNotVerified() {
        val current = certBytes("current")
        val attacker = certBytes("attacker")
        val fps = BrowserVerifier.currentSignerFingerprints(listOf(current), false, null)
        val entry = BrowserVerifier.BrowserEntry(CHROME, setOf(fp(attacker)))
        assertFalse(BrowserVerifier.signaturesMatch(entry, fps, false))
    }

    @Test
    fun emptyOrNullSigningInfoFailsClosed() {
        assertTrue(BrowserVerifier.currentSignerFingerprints(null, false, null).isEmpty())
        assertTrue(BrowserVerifier.currentSignerFingerprints(emptyList(), false, null).isEmpty())
        assertTrue(BrowserVerifier.currentSignerFingerprints(null, true, null).isEmpty())
        val entry = BrowserVerifier.BrowserEntry(CHROME, setOf(CHROME_RELEASE_FP))
        assertFalse(BrowserVerifier.signaturesMatch(entry, emptySet(), false))
        assertFalse(BrowserVerifier.signaturesMatch(entry, emptySet(), true))
    }

    @Test
    fun debugComponentExceptionOnlyForExactComponent() {
        val entries = BrowserVerifier.parseList(bundledListFile().readText())
        val debug = setOf(TEST_BROWSER_COMPONENT)
        // The exact test-browser component is allowed (debug builds only).
        assertTrue(
            BrowserVerifier.isVerifiedCaller(
                packageName = "com.studge.pass",
                activityClass = "com.studge.pass.TestBrowserActivity",
                signerFingerprints = emptySet(),
                hasMultipleSigners = false,
                entries = entries,
                debugComponents = debug,
            )
        )
        // A different activity of the same package is NOT allowed — this is
        // what keeps the R-1301 hostile activity (same package, other class)
        // refused even in debug builds.
        assertFalse(
            BrowserVerifier.isVerifiedCaller(
                packageName = "com.studge.pass",
                activityClass = "com.studge.pass.HostileFormActivity",
                signerFingerprints = emptySet(),
                hasMultipleSigners = false,
                entries = entries,
                debugComponents = debug,
            )
        )
        // And with an empty debug set (release), nothing is excepted.
        assertFalse(
            BrowserVerifier.isVerifiedCaller(
                packageName = "com.studge.pass",
                activityClass = "com.studge.pass.TestBrowserActivity",
                signerFingerprints = emptySet(),
                hasMultipleSigners = false,
                entries = entries,
                debugComponents = emptySet(),
            )
        )
    }

    @Test
    fun parseListRejectsMalformedInput() {
        val valid = """{"apps":[{"type":"android","info":{"package_name":"com.example.browser","signatures":[{"build":"release","cert_fingerprint_sha256":"$CHROME_RELEASE_FP"}]}}]}"""
        assertEquals(1, BrowserVerifier.parseList(valid).size)

        val bad = listOf(
            "",                                     // empty
            "not json",                             // not JSON
            "{}",                                   // missing apps
            """{"apps":{},"extra":1}""",            // wrong root keys
            """{"apps":[{"type":"android"}]}""",    // missing info
            """{"apps":[{"type":"android","info":{"package_name":"com.example.browser","signatures":[],"extra":1}}]}""", // extra key
            """{"apps":[{"type":"android","info":{"package_name":"com.example.browser","signatures":[{"build":"release","cert_fingerprint_sha256":"ZZ"}]}}]}""", // bad fingerprint
            """{"apps":[{"type":"android","info":{"package_name":"com.example.browser","signatures":[{"build":"release"}]}}]}""", // missing fingerprint
            valid + " trailing",                    // trailing content
            """{"apps":[],"apps":[]}""",           // duplicate key
        )
        for (badJson in bad) {
            try {
                BrowserVerifier.parseList(badJson)
                throw AssertionError("expected parse failure for: $badJson")
            } catch (_: Exception) {
                // expected
            }
        }
    }

    @Test
    fun parseListSkipsNonAndroidTypesAndUserdebugSignatures() {
        val json = """{"apps":[
            {"type":"web","info":{"package_name":"com.example.web","signatures":[]}},
            {"type":"android","info":{"package_name":"com.example.browser","signatures":[
                {"build":"userdebug","cert_fingerprint_sha256":"$OTHER_FP"},
                {"build":"release","cert_fingerprint_sha256":"$CHROME_RELEASE_FP"}
            ]}}
        ]}"""
        val entries = BrowserVerifier.parseList(json)
        assertEquals(1, entries.size)
        assertEquals(setOf(CHROME_RELEASE_FP), entries[0].fingerprints)
    }

    @Test
    fun parseDebugComponentsStrict() {
        assertEquals(
            setOf(TEST_BROWSER_COMPONENT),
            BrowserVerifier.parseDebugComponents("""{"components":["$TEST_BROWSER_COMPONENT"]}"""),
        )
        for (bad in listOf("", "{}", """{"components":"x"}""", """{"components":["nofileSlash"]}""", """{"components":[],"x":1}""")) {
            try {
                BrowserVerifier.parseDebugComponents(bad)
                throw AssertionError("expected parse failure for: $bad")
            } catch (_: Exception) {
                // expected
            }
        }
    }

    @Test
    fun jsonParserHandlesEscapesAndNesting() {
        // '@' stands in for the backslash so this source file carries no
        // ambiguous escape sequences; it is replaced at run time.
        val json = """{"a":["x@ny","@u0041",{"c":[1,-2.5e3,true,false,null]}]}""".replace("@", 92.toChar().toString())
        val parsed = JsonParser(json).parse()
        val root = parsed as Map<*, *>
        val a = root["a"] as List<*>
        assertEquals("x" + 10.toChar() + "y", a[0]) // @n decoded to newline
        assertEquals("A", a[1])                     // @u0041 decoded to A
        val inner = a[2] as Map<*, *>
        val c = inner["c"] as List<*>
        assertEquals(1.0, c[0])
        assertEquals(-2500.0, c[1])
        assertEquals(true, c[2])
        assertEquals(false, c[3])
        assertEquals(null, c[4])
    }
}
