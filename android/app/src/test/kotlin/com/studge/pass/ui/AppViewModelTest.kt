package com.studge.pass.ui

import com.studge.pass.vault.AccountSecrets
import com.studge.pass.vault.AuthKind
import com.studge.pass.vault.PasswordRules
import com.studge.pass.vault.UiError
import com.studge.pass.vault.VaultError
import com.studge.pass.vault.VaultRepository
import com.studge.pass.vault.VaultStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * State-machine tests for the M1 shell. The repository is a fake: no Android
 * framework, no native library, no real secrets. Test passwords are built at
 * run time (testPassword()) so no credential literal appears in the source.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class AppViewModelTest {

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

    private class FakeVaultRepository(
        private var accountExists: Boolean,
    ) : VaultRepository {
        var createdPassword: String? = null
        var persistedSecrets: AccountSecrets? = null
        var unlockError: VaultError? = null
        var lockCalled = false

        override fun hasAccount(): Boolean = accountExists
        override fun authKind(): AuthKind = AuthKind.NONE
        override fun coreVersion(): String = "test"

        override suspend fun createAccount(password: String): AccountSecrets {
            createdPassword = password
            accountExists = true
            return AccountSecrets(
                accountId = "account-1",
                secretKey = "SP1-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-A",
                deviceSeed = "00".repeat(32),
            )
        }

        override suspend fun persistAccount(secrets: AccountSecrets): VaultStatus {
            persistedSecrets = secrets
            return VaultStatus(itemCount = 0, accountId = secrets.accountId)
        }

        override suspend fun unlock(password: String): VaultStatus {
            unlockError?.let { throw it }
            return VaultStatus(itemCount = 0, accountId = "account-1")
        }

        override fun lock() {
            lockCalled = true
        }

        override fun currentStatus(): VaultStatus = VaultStatus(0, "account-1")
    }

    @Test
    fun initialStateIsOnboardingWhenNoAccount() = runTest {
        val viewModel = AppViewModel(FakeVaultRepository(accountExists = false))
        advanceUntilIdle()
        assertTrue(viewModel.state.value is AppState.Onboarding)
    }

    @Test
    fun initialStateIsLockedWhenAccountExists() = runTest {
        val viewModel = AppViewModel(FakeVaultRepository(accountExists = true))
        advanceUntilIdle()
        assertTrue(viewModel.state.value is AppState.Locked)
    }

    @Test
    fun tooShortPasswordIsRejectedLocally() = runTest {
        val repo = FakeVaultRepository(accountExists = false)
        val viewModel = AppViewModel(repo)
        viewModel.createAccount("short", "short")
        advanceUntilIdle()
        val state = viewModel.state.value as AppState.Onboarding
        assertEquals(PasswordRules.Problem.TOO_SHORT, state.passwordProblem)
        assertNull(repo.createdPassword)
    }

    @Test
    fun mismatchedPasswordsAreRejectedLocally() = runTest {
        val repo = FakeVaultRepository(accountExists = false)
        val viewModel = AppViewModel(repo)
        viewModel.createAccount(testPassword(), testPassword() + "x")
        advanceUntilIdle()
        val state = viewModel.state.value as AppState.Onboarding
        assertEquals(PasswordRules.Problem.MISMATCH, state.passwordProblem)
        assertNull(repo.createdPassword)
    }

    @Test
    fun createAccountRevealsSecretsThenPersists() = runTest {
        val repo = FakeVaultRepository(accountExists = false)
        val viewModel = AppViewModel(repo)

        viewModel.createAccount(testPassword(), testPassword())
        advanceUntilIdle()
        val reveal = viewModel.state.value as AppState.SecretReveal
        assertEquals(testPassword(), repo.createdPassword)
        assertTrue(reveal.secrets.secretKey.startsWith("SP1-"))

        viewModel.confirmSecretSaved()
        advanceUntilIdle()
        assertTrue(viewModel.state.value is AppState.Unlocked)
        assertEquals(reveal.secrets, repo.persistedSecrets)
    }

    @Test
    fun unlockSuccessShowsVault() = runTest {
        val viewModel = AppViewModel(FakeVaultRepository(accountExists = true))
        viewModel.unlock(testPassword())
        advanceUntilIdle()
        assertTrue(viewModel.state.value is AppState.Unlocked)
    }

    @Test
    fun wrongPasswordReturnsToLockedWithError() = runTest {
        val repo = FakeVaultRepository(accountExists = true).apply {
            unlockError = VaultError.WrongCredentials()
        }
        val viewModel = AppViewModel(repo)
        viewModel.unlock(testPassword())
        advanceUntilIdle()
        val state = viewModel.state.value as AppState.Locked
        assertEquals(UiError.WRONG_CREDENTIALS, state.error)
    }

    @Test
    fun authCancellationReturnsToLockedWithError() = runTest {
        val repo = FakeVaultRepository(accountExists = true).apply {
            unlockError = VaultError.AuthFailed()
        }
        val viewModel = AppViewModel(repo)
        viewModel.unlock(testPassword())
        advanceUntilIdle()
        val state = viewModel.state.value as AppState.Locked
        assertEquals(UiError.AUTH_CANCELLED, state.error)
    }

    @Test
    fun lockDropsToLockedState() = runTest {
        val repo = FakeVaultRepository(accountExists = true)
        val viewModel = AppViewModel(repo)
        viewModel.unlock(testPassword())
        advanceUntilIdle()
        viewModel.lock()
        advanceUntilIdle()
        assertTrue(repo.lockCalled)
        assertTrue(viewModel.state.value is AppState.Locked)
    }

    @Test
    fun dismissErrorClearsIt() = runTest {
        val repo = FakeVaultRepository(accountExists = true).apply {
            unlockError = VaultError.WrongCredentials()
        }
        val viewModel = AppViewModel(repo)
        viewModel.unlock(testPassword())
        advanceUntilIdle()
        viewModel.dismissError()
        advanceUntilIdle()
        val state = viewModel.state.value as AppState.Locked
        assertNull(state.error)
    }
}
