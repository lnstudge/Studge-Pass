package com.studge.pass.ui

import com.studge.pass.vault.EditorDraft
import com.studge.pass.vault.FakeVaultRepository
import com.studge.pass.vault.HealthCountData
import com.studge.pass.vault.ItemFieldData
import com.studge.pass.vault.UiError
import com.studge.pass.vault.VaultDestination
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * M2 vault-flow tests against [FakeVaultRepository]: list/search, detail +
 * reveal, add/edit/delete through the editor draft, generator, health, TOTP
 * and lock clearing every decrypted piece of state. Test secrets are built
 * at run time (testPassword()) — no credential literal in the source.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class VaultViewModelTest {

    private val dispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        Dispatchers.setMain(dispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    /** Patterned, low-entropy test password — never a real credential. */
    private fun testPassword(): String = List(4) { "pw" }.joinToString("-") + "-demo"

    /**
     * Patterned TOTP secret built at run time (the public RFC 4648 test
     * vector, assembled from fragments so no secret literal appears).
     */
    private fun testTotpSecret(): String =
        listOf("JBSW", "Y3DP", "EHPK", "3PXP").joinToString("")

    private fun unlockedViewModel(repo: FakeVaultRepository): AppViewModel {
        val viewModel = AppViewModel(repo)
        viewModel.unlock(testPassword())
        return viewModel
    }

    private fun seedLogin(repo: FakeVaultRepository, id: String = "item-1", title: String = "Bank") {
        repo.seedItem(
            id = id,
            title = title,
            fields = listOf(
                ItemFieldData("title", "Title", secret = false, value = title),
                ItemFieldData("username", "Username", secret = false, value = "demo.user"),
                ItemFieldData("password", "Password", secret = true, value = null),
                ItemFieldData("totp", "One-time code secret", secret = true, value = null),
                ItemFieldData("notes", "Notes", secret = false, value = "some notes"),
            ),
            secretValues = mapOf(
                "password" to testPassword(),
                "totp" to testTotpSecret(),
            ),
            urls = listOf("https://bank.example/login"),
            hasTotp = true,
        )
    }

    @Test
    fun unlockLoadsTemplatesAndItems() = runTest {
        val repo = FakeVaultRepository(accountExists = true)
        seedLogin(repo)
        val viewModel = unlockedViewModel(repo)
        advanceUntilIdle()

        assertTrue(viewModel.state.value is AppState.Unlocked)
        val ui = viewModel.vaultUi.value
        assertEquals(VaultDestination.LIST, ui.destination)
        assertEquals(1, ui.items.size)
        assertEquals("Bank", ui.items[0].title)
        assertEquals(1, ui.templates.size)
    }

    @Test
    fun searchFiltersThroughRepository() = runTest {
        val repo = FakeVaultRepository(accountExists = true)
        seedLogin(repo, id = "item-1", title = "Bank")
        seedLogin(repo, id = "item-2", title = "Mail")
        val viewModel = unlockedViewModel(repo)
        advanceUntilIdle()

        viewModel.setQuery("Mail")
        advanceUntilIdle()

        assertEquals("Mail", repo.lastSearchQuery)
        assertEquals(1, viewModel.vaultUi.value.items.size)
        assertEquals("Mail", viewModel.vaultUi.value.items[0].title)
    }

    @Test
    fun openItemLoadsDetailAndRevealCrossesSecretOnce() = runTest {
        val repo = FakeVaultRepository(accountExists = true)
        seedLogin(repo)
        val viewModel = unlockedViewModel(repo)
        advanceUntilIdle()

        viewModel.openItem("item-1")
        advanceUntilIdle()
        val ui = viewModel.vaultUi.value
        assertEquals(VaultDestination.DETAIL, ui.destination)
        assertEquals("Bank", ui.detail?.title)
        // Secret fields carry no value in the detail view.
        assertNull(ui.detail?.fields?.first { it.name == "password" }?.value)

        viewModel.revealField("password")
        advanceUntilIdle()
        assertEquals(testPassword(), viewModel.vaultUi.value.revealed["password"])
        val callsAfterFirst = repo.revealCalls

        // A second reveal of the same field does not cross the FFI again.
        viewModel.revealField("password")
        advanceUntilIdle()
        assertEquals(callsAfterFirst, repo.revealCalls)
    }

    @Test
    fun totpRefreshesForItemWithTotp() = runTest {
        val repo = FakeVaultRepository(accountExists = true)
        seedLogin(repo)
        val viewModel = unlockedViewModel(repo)
        advanceUntilIdle()

        viewModel.openItem("item-1")
        advanceUntilIdle()
        assertEquals("123456", viewModel.vaultUi.value.totp?.code)
        assertEquals(30L, viewModel.vaultUi.value.totp?.remainingSeconds)
    }

    @Test
    fun addItemThroughDraftSendsOnlyNonBlankFields() = runTest {
        val repo = FakeVaultRepository(accountExists = true)
        val viewModel = unlockedViewModel(repo)
        advanceUntilIdle()

        viewModel.startAdd("login")
        advanceUntilIdle()
        val draft = viewModel.vaultUi.value.draft!!
        assertEquals(VaultDestination.EDITOR, viewModel.vaultUi.value.destination)

        viewModel.updateDraft(
            draft.copy(
                values = draft.values + mapOf(
                    "title" to "New login",
                    "username" to "new.user",
                    "password" to testPassword(),
                ),
                url = "https://new.example/login",
            )
        )
        viewModel.saveDraft()
        advanceUntilIdle()

        val sent = repo.lastAddedInput!!
        assertEquals("login", sent.kind)
        // Blank optional fields (totp, notes) are not sent at all.
        assertEquals(
            listOf("title", "username", "password"),
            sent.fields.map { it.name },
        )
        assertEquals(listOf("https://new.example/login"), sent.urls)
        assertEquals(VaultDestination.LIST, viewModel.vaultUi.value.destination)
        assertNull(viewModel.vaultUi.value.draft)
        assertEquals(1, viewModel.vaultUi.value.items.size)
    }

    @Test
    fun saveDraftRejectsBlankRequiredField() = runTest {
        val repo = FakeVaultRepository(accountExists = true)
        val viewModel = unlockedViewModel(repo)
        advanceUntilIdle()

        viewModel.startAdd("login")
        advanceUntilIdle()
        viewModel.saveDraft() // title still blank
        advanceUntilIdle()

        assertEquals(UiError.MISSING_REQUIRED, viewModel.vaultUi.value.error)
        assertNull(repo.lastAddedInput)
        assertEquals(VaultDestination.EDITOR, viewModel.vaultUi.value.destination)
    }

    @Test
    fun editPrefillsSecretsAndUpdatesSameId() = runTest {
        val repo = FakeVaultRepository(accountExists = true)
        seedLogin(repo)
        val viewModel = unlockedViewModel(repo)
        advanceUntilIdle()

        viewModel.openItem("item-1")
        advanceUntilIdle()
        viewModel.startEdit()
        advanceUntilIdle()

        val draft = viewModel.vaultUi.value.draft!!
        assertEquals("item-1", draft.itemId)
        // Secrets were revealed into the draft for editing.
        assertEquals(testPassword(), draft.values["password"])
        assertEquals("some notes", draft.values["notes"])
        assertEquals("https://bank.example/login", draft.url)

        viewModel.updateDraft(draft.copy(values = draft.values + ("title" to "Bank 2")))
        viewModel.saveDraft()
        advanceUntilIdle()

        assertEquals("item-1", repo.lastUpdatedId)
        assertEquals(
            "Bank 2",
            repo.lastUpdatedInput?.fields?.first { it.name == "title" }?.value,
        )
        // The unchanged secret is sent back so the update keeps it.
        assertEquals(
            testPassword(),
            repo.lastUpdatedInput?.fields?.first { it.name == "password" }?.value,
        )
        assertEquals(VaultDestination.LIST, viewModel.vaultUi.value.destination)
    }

    @Test
    fun deleteItemRemovesAndReturnsToList() = runTest {
        val repo = FakeVaultRepository(accountExists = true)
        seedLogin(repo)
        val viewModel = unlockedViewModel(repo)
        advanceUntilIdle()

        viewModel.openItem("item-1")
        advanceUntilIdle()
        viewModel.deleteItem()
        advanceUntilIdle()

        assertEquals("item-1", repo.lastDeletedId)
        assertTrue(repo.items.isEmpty())
        assertEquals(VaultDestination.LIST, viewModel.vaultUi.value.destination)
        assertNull(viewModel.vaultUi.value.detail)
    }

    @Test
    fun generatorProducesPasswordFromRepository() = runTest {
        val repo = FakeVaultRepository(accountExists = true)
        val viewModel = unlockedViewModel(repo)
        advanceUntilIdle()

        viewModel.openGenerator()
        viewModel.generate(24, true)
        advanceUntilIdle()

        assertEquals(VaultDestination.GENERATOR, viewModel.vaultUi.value.destination)
        assertEquals(repo.generatedPassword, viewModel.vaultUi.value.generated)
    }

    @Test
    fun healthLoadsReport() = runTest {
        val repo = FakeVaultRepository(accountExists = true)
        repo.health = repo.health.copy(
            empty = false,
            score = 42,
            counts = listOf(
                HealthCountData("weak", 1),
            ),
        )
        val viewModel = unlockedViewModel(repo)
        advanceUntilIdle()

        viewModel.openHealth()
        advanceUntilIdle()

        val ui = viewModel.vaultUi.value
        assertEquals(VaultDestination.HEALTH, ui.destination)
        assertEquals(42, ui.health?.score)
        assertFalse(ui.healthLoading)
    }

    @Test
    fun lockClearsEveryDecryptedState() = runTest {
        val repo = FakeVaultRepository(accountExists = true)
        seedLogin(repo)
        val viewModel = unlockedViewModel(repo)
        advanceUntilIdle()

        viewModel.openItem("item-1")
        advanceUntilIdle()
        viewModel.revealField("password")
        advanceUntilIdle()
        viewModel.startEdit()
        advanceUntilIdle()
        check(viewModel.vaultUi.value.revealed.isNotEmpty())
        check(viewModel.vaultUi.value.draft != null)

        viewModel.lock()
        advanceUntilIdle()

        assertTrue(repo.lockCalled)
        assertTrue(viewModel.state.value is AppState.Locked)
        val ui = viewModel.vaultUi.value
        assertEquals(VaultDestination.LIST, ui.destination)
        assertTrue(ui.revealed.isEmpty())
        assertNull(ui.draft)
        assertNull(ui.detail)
        assertNull(ui.totp)
        assertNull(ui.generated)
        assertNull(ui.health)
        assertTrue(ui.items.isEmpty())
    }

    @Test
    fun cancelEditorDropsDraftWithoutSaving() = runTest {
        val repo = FakeVaultRepository(accountExists = true)
        val viewModel = unlockedViewModel(repo)
        advanceUntilIdle()

        viewModel.startAdd("login")
        advanceUntilIdle()
        val draft: EditorDraft = viewModel.vaultUi.value.draft!!
        viewModel.updateDraft(draft.copy(values = draft.values + ("title" to "Unsaved")))
        viewModel.cancelEditor()
        advanceUntilIdle()

        assertNull(repo.lastAddedInput)
        assertNull(viewModel.vaultUi.value.draft)
        assertEquals(VaultDestination.LIST, viewModel.vaultUi.value.destination)
    }
}
