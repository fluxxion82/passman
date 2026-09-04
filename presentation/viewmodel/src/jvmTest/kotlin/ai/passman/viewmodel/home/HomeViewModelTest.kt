package ai.passman.viewmodel.home

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.keystore.ImportKeystore
import ai.passman.domain.pgp.ImportPgpKey
import ai.passman.domain.user.LogoutUser
import ai.passman.viewvo.home.HomeNavigation
import ai.passman.viewvo.home.HomeSection
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain

@OptIn(ExperimentalCoroutinesApi::class)
class HomeViewModelTest {
    private val importPgpKey: ImportPgpKey = mockk(relaxed = true)
    private val importKeystore: ImportKeystore = mockk(relaxed = true)
    private val logoutUser: LogoutUser = mockk(relaxed = true)
    private val homeViewModel = HomeViewModel(importPgpKeys = importPgpKey, importKeystore = importKeystore, logoutUser = logoutUser)

    @BeforeTest
    fun setup() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
        coEvery { importPgpKey.invoke(any()) } returns Outcome.Success(Unit)
        coEvery { importKeystore.invoke(any()) } returns Outcome.Success(Unit)
    }

    @AfterTest
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun `consecutive nav event test`() = runTest {
        homeViewModel.onPgpClick()

        assertTrue {
            homeViewModel.navigation.receive() == HomeNavigation.PgpTools
        }

        homeViewModel.onPasswordManagement()

        assertTrue {
            homeViewModel.navigation.receive() == HomeNavigation.PasswordManagement
        }
    }

    @Test
    fun `each section maps to its own create destination`() = runTest {
        homeViewModel.onActionClick(HomeSection.Passwords)
        assertEquals(HomeNavigation.AddPass, homeViewModel.navigation.tryReceive().getOrNull())

        homeViewModel.onActionClick(HomeSection.Pgp)
        assertEquals(HomeNavigation.AddPgpKey, homeViewModel.navigation.tryReceive().getOrNull())

        homeViewModel.onActionClick(HomeSection.Keystore)
        assertEquals(HomeNavigation.AddKeystore, homeViewModel.navigation.tryReceive().getOrNull())
    }

    @Test
    fun `the settings section has no create action`() = runTest {
        homeViewModel.onActionClick(HomeSection.Settings)

        assertNull(homeViewModel.navigation.tryReceive().getOrNull())
        assertNull(homeViewModel.userMessages.tryReceive().getOrNull())

        homeViewModel.onPgpClick()
        assertEquals(HomeNavigation.PgpTools, homeViewModel.navigation.tryReceive().getOrNull())
    }

    @Test
    fun `importFile only runs the importer for its own section`() = runTest {
        homeViewModel.importFile(HomeSection.Passwords, "/tmp/whatever")
        homeViewModel.importFile(HomeSection.Settings, "/tmp/whatever")

        coVerify(exactly = 0) { importPgpKey.invoke(any()) }
        coVerify(exactly = 0) { importKeystore.invoke(any()) }

        homeViewModel.importFile(HomeSection.Pgp, "/tmp/key.asc")
        coVerify(exactly = 1) { importPgpKey.invoke("/tmp/key.asc") }
    }
}
