package com.studge.pass

import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.studge.pass.ui.BiometricGate
import com.studge.pass.vault.AndroidVaultRepository
import com.studge.pass.vault.AuthKind
import com.studge.pass.vault.FieldEntryData
import com.studge.pass.vault.ItemInputData
import com.studge.pass.vault.SecretsStore
import com.studge.pass.vault.StoreFile
import kotlinx.coroutines.runBlocking
import org.json.JSONTokener
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * Regression tests for the two M2 repository bugs found by the 13b e2e and
 * fixed on this branch. They run on the emulator against the REAL
 * repository: real UniFFI bindings and .so, real Keystore, real store file.
 *
 *  1. createAccount never established the core-ffi session (init() creates
 *     the account but does not unlock) — the UI showed "unlocked" while
 *     every operation threw Locked.
 *  2. add/update/delete never persisted the store file — every mutation
 *     was lost on process death.
 *
 * Both fail on unfixed main: (1) throws VaultError.Locked at the first
 * addItem after onboarding; (2) the repository rebuilt from disk reads a
 * store whose op log never received the mutations.
 *
 * Run against a fresh app state:
 *   adb shell pm clear com.studge.pass
 *   .\gradlew.bat connectedDebugAndroidTest
 *
 * The passwords are built at run time; no credential literal exists in
 * this file. The emulator has no biometric or device credential enrolled,
 * so the guard is AuthKind.NONE and no system prompt appears; on any other
 * configuration the tests skip through a visible JUnit assumption.
 */
@RunWith(AndroidJUnit4::class)
class VaultPersistenceRegressionTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val gate by lazy { BiometricGate(composeRule.activity) }
    private val repo by lazy { AndroidVaultRepository(context, gate) }

    /** Patterned, low-entropy test password — never a real credential. */
    private fun testPassword(): String = List(4) { "pw" }.joinToString("-") + "-demo"

    /** Patterned item password, built at run time like the master password. */
    private fun testItemPassword(): String = List(3) { "item" }.joinToString("-") + "-pw"

    @Before
    fun freshState() {
        // Wipe the store files, the Keystore blob and its key so every test
        // starts from no account, whatever ran before it.
        StoreFile(context).delete()
        SecretsStore(context).clear()
        Assume.assumeTrue(
            "needs AuthKind.NONE (no biometric/device credential enrolled) so no system prompt appears",
            repo.authKind() == AuthKind.NONE,
        )
    }

    private fun loginInput(title: String): ItemInputData = ItemInputData(
        kind = "login",
        fields = listOf(
            FieldEntryData("title", title),
            FieldEntryData("username", "demo.user"),
            FieldEntryData("password", testItemPassword()),
        ),
        urls = listOf("https://bank.example/login"),
        tags = emptyList(),
        favourite = false,
    )

    /** The store file on disk must always be complete, parseable JSON. */
    private fun assertStoreFileParses() {
        JSONTokener(StoreFile(context).read()).nextValue() // throws on partial JSON
    }

    @Test
    fun createAccountThenAddItemImmediately() = runBlocking {
        // Bug 1 regression: on unfixed main the first operation after
        // onboarding threw VaultError.Locked while the UI showed an
        // unlocked vault (currentStatus() was already non-null).
        val secrets = repo.createAccount(testPassword())
        assertTrue("UI-visible status exists right after onboarding", repo.currentStatus() != null)
        repo.persistAccount(secrets)

        val added = repo.addItem(loginInput("Demo Bank"))
        assertEquals("Demo Bank", added.title)
        assertEquals(1, repo.listItems().size)
        assertStoreFileParses()
    }

    @Test
    fun mutationsSurviveRepositoryRebuild() = runBlocking {
        // Establish the session through the (already correct) unlock path
        // so this test isolates bug 2 (persistence), not bug 1 (session).
        val secrets = repo.createAccount(testPassword())
        repo.persistAccount(secrets)
        repo.lock()
        repo.unlock(testPassword())

        val alpha = repo.addItem(loginInput("Alpha"))
        val beta = repo.addItem(loginInput("Beta"))
        repo.updateItem(beta.id, loginInput("Beta Edited"))
        repo.deleteItem(alpha.id)
        assertStoreFileParses()

        // Rebuild the repository from disk, as after a process death.
        val rebuilt = AndroidVaultRepository(context, gate)
        rebuilt.unlock(testPassword())
        val items = rebuilt.listItems()
        assertEquals(listOf("Beta Edited"), items.map { it.title })
        assertStoreFileParses()
    }

    @Test
    fun leftoverTempFromACrashIsNeverLoadedAsTheVault() = runBlocking {
        // A crash mid-write can leave a partial temp file next to the
        // complete store. It must never be read as the vault, and the next
        // write must clean it up.
        val secrets = repo.createAccount(testPassword())
        repo.persistAccount(secrets)
        repo.addItem(loginInput("Real Item"))

        val temp = File(context.filesDir, StoreFile.FILE_NAME + ".tmp")
        temp.writeText("""{"partial":"truncated""") // simulated crash mid-write

        val rebuilt = AndroidVaultRepository(context, gate)
        rebuilt.unlock(testPassword())
        // The read path must never load the leftover temp as the vault.
        // listItems() order is NOT promised: core materialises items from a
        // BTreeMap<ItemId, …>, i.e. random-ID order (issue #112), so compare
        // as a set and verify every item's contents instead of list order.
        assertEquals(
            "the read path must never load the leftover temp as the vault",
            setOf("Real Item"),
            rebuilt.listItems().map { it.title }.toSet(),
        )
        assertEquals(1, rebuilt.listItems().size)

        rebuilt.addItem(loginInput("Second Item"))
        assertFalse("the next write truncates and removes the stale temp", temp.exists())
        assertStoreFileParses()
        val items = rebuilt.listItems()
        assertEquals("no item may be lost", 2, items.size)
        assertEquals("no item may be duplicated", 2, items.map { it.id }.toSet().size)
        assertEquals(setOf("Real Item", "Second Item"), items.map { it.title }.toSet())
        // Every item's contents must round-trip, independent of list order.
        for (item in items) {
            val view = rebuilt.itemView(item.id)
            assertEquals("login", view.kind)
            assertEquals(item.title, view.title)
            assertEquals(listOf("https://bank.example/login"), view.urls)
            val fields = view.fields.associate { it.name to it.value }
            assertEquals("demo.user", fields["username"])
            assertTrue(
                "password field must be present and marked secret",
                view.fields.any { it.name == "password" && it.secret },
            )
        }
    }
}
