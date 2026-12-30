package com.studge.pass.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Unit tests for per-field origin resolution (work-order A3). Every rule of
 * [resolveCommonOrigin] is covered on the JVM: a hostile frame in a bank
 * page, a bank frame in a hostile page, two forms, a domain without a
 * scheme, and the fail-closed basics.
 */
class FieldOriginsTest {

    private fun field(
        username: Boolean = false,
        password: Boolean = false,
        scheme: String? = null,
        domain: String? = null,
        children: List<StructureNode> = emptyList(),
    ) = StructureNode(
        webScheme = scheme,
        webDomain = domain,
        isUsernameField = username,
        isPasswordField = password,
        children = children,
    )

    private fun bankRoot(children: List<StructureNode>) =
        field(scheme = "https", domain = "bank.example", children = children)

    private fun hostileRoot(children: List<StructureNode>) =
        field(scheme = "https", domain = "evil.example", children = children)

    @Test
    fun normalPageResolvesCommonOrigin() {
        val root = bankRoot(
            listOf(
                field(username = true),
                field(password = true),
            )
        )
        assertEquals(ResolvedOrigin("https", "bank.example"), resolveCommonOrigin(root))
    }

    @Test
    fun hostileFrameInBankPageOffersNothing() {
        // Bank page root; the password field sits inside a hostile frame.
        val root = bankRoot(
            listOf(
                field(username = true),
                hostileRoot(listOf(field(password = true))),
            )
        )
        assertNull(resolveCommonOrigin(root))
    }

    @Test
    fun bankFrameInHostilePageOffersNothing() {
        // Hostile page root; the password field sits inside a bank frame.
        val root = hostileRoot(
            listOf(
                field(username = true),
                bankRoot(listOf(field(password = true))),
            )
        )
        assertNull(resolveCommonOrigin(root))
    }

    @Test
    fun twoFormsWithDifferentOriginsOfferNothing() {
        val root = bankRoot(
            listOf(
                field(username = true),
                field(password = true),
                hostileRoot(
                    listOf(
                        field(username = true),
                        field(password = true),
                    )
                ),
            )
        )
        assertNull(resolveCommonOrigin(root))
    }

    @Test
    fun twoFormsWithSameOriginStillResolve() {
        val root = bankRoot(
            listOf(
                field(children = listOf(field(username = true), field(password = true))),
                field(children = listOf(field(username = true), field(password = true))),
            )
        )
        assertEquals(ResolvedOrigin("https", "bank.example"), resolveCommonOrigin(root))
    }

    @Test
    fun domainWithoutSchemeOffersNothing() {
        // A node claims a domain but reports no scheme (AOSP leaves
        // mWebScheme null when setWebDomain gets a scheme-less text).
        val root = field(
            domain = "bank.example",
            children = listOf(field(username = true), field(password = true)),
        )
        assertNull(resolveCommonOrigin(root))
    }

    @Test
    fun schemelessFrameDoesNotBorrowAncestorOrigin() {
        // The key blocking rule: a hostile frame that claims a domain
        // without a scheme must NOT inherit the bank page's origin.
        val root = bankRoot(
            listOf(
                field(username = true),
                field(
                    domain = "evil.example",
                    children = listOf(field(password = true)),
                ),
            )
        )
        assertNull(resolveCommonOrigin(root))
    }

    @Test
    fun nonHttpSchemeOffersNothing() {
        val root = field(
            scheme = "ftp",
            domain = "bank.example",
            children = listOf(field(username = true), field(password = true)),
        )
        assertNull(resolveCommonOrigin(root))
    }

    @Test
    fun noDomainAnywhereOffersNothing() {
        val root = field(children = listOf(field(username = true), field(password = true)))
        assertNull(resolveCommonOrigin(root))
    }

    @Test
    fun missingPasswordFieldOffersNothing() {
        val root = bankRoot(listOf(field(username = true)))
        assertNull(resolveCommonOrigin(root))
    }

    @Test
    fun missingUsernameFieldOffersNothing() {
        val root = bankRoot(listOf(field(password = true)))
        assertNull(resolveCommonOrigin(root))
    }

    @Test
    fun fieldOwnNodeDomainWins() {
        // The field itself reports the domain (nearest node = itself).
        val root = field(
            children = listOf(
                field(username = true, scheme = "https", domain = "bank.example"),
                field(password = true, scheme = "https", domain = "bank.example"),
            )
        )
        assertEquals(ResolvedOrigin("https", "bank.example"), resolveCommonOrigin(root))
    }

    @Test
    fun nearestAncestorWinsOverOuterFrame() {
        // Nested frames: the inner frame's origin counts for its fields.
        val root = hostileRoot(
            listOf(
                bankRoot(
                    listOf(
                        field(
                            scheme = "https",
                            domain = "sub.bank.example",
                            children = listOf(field(username = true), field(password = true)),
                        )
                    )
                )
            )
        )
        assertEquals(ResolvedOrigin("https", "sub.bank.example"), resolveCommonOrigin(root))
    }

    @Test
    fun domainCaseIsNormalised() {
        val root = field(
            scheme = "HTTPS",
            domain = "Bank.Example",
            children = listOf(field(username = true), field(password = true)),
        )
        assertEquals(ResolvedOrigin("https", "bank.example"), resolveCommonOrigin(root))
    }

    @Test
    fun mixedResolvedAndUnresolvableFieldsOfferNothing() {
        val root = bankRoot(
            listOf(
                field(username = true),
                field(password = true),
                field(domain = "evil.example", children = listOf(field(username = true))),
            )
        )
        assertNull(resolveCommonOrigin(root))
    }
}
