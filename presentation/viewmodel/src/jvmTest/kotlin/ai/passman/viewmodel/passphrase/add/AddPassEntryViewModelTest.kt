package ai.passman.viewmodel.passphrase.add

import ai.passman.domain.password.AddPassword
import ai.passman.domain.password.DecodeTotpQrImage
import ai.passman.domain.password.model.CustomField
import ai.passman.domain.password.persistence.PasswordEventPersistence
import ai.passman.viewvo.navigation.InvalidEntry
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
import io.mockk.slot
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain

@OptIn(ExperimentalCoroutinesApi::class)
class AddPassEntryViewModelTest {
    private val addPassword: AddPassword = mockk(relaxed = true)
    private val passwordEventPersistence: PasswordEventPersistence = mockk(relaxed = true)

    @BeforeTest
    fun setup() {
        Dispatchers.setMain(StandardTestDispatcher())
        coEvery { passwordEventPersistence.events() } returns MutableSharedFlow()
    }

    @AfterTest
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private val decodeTotpQrImage: DecodeTotpQrImage = mockk(relaxed = true)

    private fun newVm() = AddPassEntryViewModel(
        addPassword = addPassword,
        passwordEventPersistence = passwordEventPersistence,
        decodeTotpQrImage = decodeTotpQrImage,
    )

    @Test
    fun `save forwards the totp seed and custom fields`() = runTest {
        val vm = newVm()
        vm.onEntryNameChanged("gmail")
        vm.onTotpSeedChanged("JBSWY3DPEHPK3PXP")
        vm.onAddCustomField()
        vm.onCustomFieldLabelChanged(0, "pin")
        vm.onCustomFieldValueChanged(0, "1234")
        vm.onCustomFieldSecretToggled(0)
        runCurrent()

        vm.onSaveClick()
        runCurrent()

        val saved = slot<AddPassword.EntryData>()
        coVerify(exactly = 1) { addPassword.invoke(capture(saved)) }
        assertEquals("JBSWY3DPEHPK3PXP", saved.captured.totpSeed)
        assertEquals(listOf(CustomField(label = "pin", value = "1234", secret = true)), saved.captured.customFields)
    }

    @Test
    fun `empty custom field rows are dropped on save`() = runTest {
        val vm = newVm()
        vm.onEntryNameChanged("gmail")
        vm.onAddCustomField()
        vm.onAddCustomField()
        vm.onCustomFieldLabelChanged(1, "seat")
        vm.onCustomFieldValueChanged(1, "12F")
        runCurrent()

        vm.onSaveClick()
        runCurrent()

        val saved = slot<AddPassword.EntryData>()
        coVerify(exactly = 1) { addPassword.invoke(capture(saved)) }
        assertEquals(listOf(CustomField(label = "seat", value = "12F")), saved.captured.customFields)
    }

    @Test
    fun `a blank name is rejected`() = runTest {
        val vm = newVm()
        vm.onSaveClick()
        runCurrent()

        assertEquals(InvalidEntry("Give this entry a name"), vm.navigation.receive())
        coVerify(exactly = 0) { addPassword.invoke(any()) }
    }

    @Test
    fun `a refused add reports the reason`() = runTest {
        coEvery { addPassword.invoke(any()) } returns false

        val vm = newVm()
        vm.onEntryNameChanged("gmail")
        runCurrent()

        vm.onSaveClick()
        runCurrent()

        assertEquals(InvalidEntry("Couldn't save that entry — try again"), vm.navigation.receive())
    }

    @Test
    fun `an unparseable totp seed blocks the save`() = runTest {
        val vm = newVm()
        vm.onEntryNameChanged("gmail")
        vm.onTotpSeedChanged("not base32 !!")
        runCurrent()

        vm.onSaveClick()
        runCurrent()

        assertIs<InvalidEntry>(vm.navigation.receive())
        coVerify(exactly = 0) { addPassword.invoke(any()) }
    }

    @Test
    fun `an otpauth uri seed is accepted`() = runTest {
        val vm = newVm()
        vm.onEntryNameChanged("gmail")
        vm.onTotpSeedChanged("otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&digits=8")
        runCurrent()

        vm.onSaveClick()
        runCurrent()

        coVerify(exactly = 1) { addPassword.invoke(any()) }
    }

    private fun kotlinx.coroutines.test.TestScope.assertSeedRejected(seed: String) {
        val vm = newVm()
        vm.onEntryNameChanged("gmail")
        vm.onTotpSeedChanged(seed)
        runCurrent()

        vm.onSaveClick()
        runCurrent()

        assertEquals(
            InvalidEntry("The TOTP seed is not a valid base32 secret or otpauth link"),
            vm.navigation.tryReceive().getOrNull(),
        )
        coVerify(exactly = 0) { addPassword.invoke(any()) }
    }

    @Test
    fun `an impossible base32 length blocks the save`() = runTest {
        assertSeedRejected("MYA")
    }

    @Test
    fun `duplicate totp parameters block the save`() = runTest {
        assertSeedRejected("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=6&DIGITS=8")
    }

    private fun kotlinx.coroutines.test.TestScope.assertSeedSaved(input: String, expected: String) {
        coEvery { addPassword.invoke(any()) } returns true
        val vm = newVm()
        vm.onEntryNameChanged("gmail")
        vm.onTotpSeedChanged(input)
        runCurrent()

        vm.onSaveClick()
        runCurrent()

        val saved = slot<AddPassword.EntryData>()
        coVerify(exactly = 1) { addPassword.invoke(capture(saved)) }
        assertEquals(expected, saved.captured.totpSeed)
    }

    @Test
    fun `a pasted default-parameter uri is saved as its secret`() = runTest {
        assertSeedSaved("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=6&period=30", "JBSWY3DPEHPK3PXP")
    }

    @Test
    fun `a blank totp field saves an empty string`() = runTest {
        assertSeedSaved("   ", "")
    }

    private val imageSeed = "MZXW6YTBOIMZXW6Y"

    private fun kotlinx.coroutines.test.TestScope.pickQrImage(
        vm: AddPassEntryViewModel,
        path: String = "/cache/qr.png",
    ): CompletableDeferred<DecodeTotpQrImage.Result> {
        val deferred = CompletableDeferred<DecodeTotpQrImage.Result>()
        coEvery { decodeTotpQrImage.invoke(path) } coAnswers { deferred.await() }
        vm.onQrImagePicked(vm.onQrImageRequested(), path)
        runCurrent()
        coVerify(exactly = 1) { decodeTotpQrImage.invoke(path) }
        return deferred
    }

    @Test
    fun `a late path from the first picker is ignored while the second still lands`() = runTest {
        coEvery { decodeTotpQrImage.invoke("/cache/second.png") } returns DecodeTotpQrImage.Result.Seed(imageSeed)
        val vm = newVm()
        val first = vm.onQrImageRequested()
        val second = vm.onQrImageRequested()

        vm.onQrImagePicked(first, "/cache/first.png")
        runCurrent()
        coVerify(exactly = 0) { decodeTotpQrImage.invoke("/cache/first.png") }

        vm.onQrImagePicked(second, "/cache/second.png")
        runCurrent()
        assertEquals(imageSeed, vm.totpSeed.value)
    }

    @Test
    fun `a late qr decode cannot replace a typed seed`() = runTest {
        val vm = newVm()
        val decode = pickQrImage(vm)

        vm.onTotpSeedChanged("JBSWY3DPEHPK3PXP")
        runCurrent()
        decode.complete(DecodeTotpQrImage.Result.Seed(imageSeed))
        runCurrent()

        assertEquals("JBSWY3DPEHPK3PXP", vm.totpSeed.value)
    }

    @Test
    fun `the second qr image wins when the first finishes last`() = runTest {
        val vm = newVm()
        val first = pickQrImage(vm, "/cache/first.png")
        val second = pickQrImage(vm, "/cache/second.png")

        second.complete(DecodeTotpQrImage.Result.Seed("JBSWY3DPEHPK3PXP"))
        runCurrent()
        assertEquals("JBSWY3DPEHPK3PXP", vm.totpSeed.value)
        first.complete(DecodeTotpQrImage.Result.Seed(imageSeed))
        runCurrent()

        assertEquals("JBSWY3DPEHPK3PXP", vm.totpSeed.value)
    }

    @Test
    fun `the first qr image cannot replace the seed while the second is still decoding`() = runTest {
        val vm = newVm()
        val initialSeed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        vm.onTotpSeedChanged(initialSeed)
        runCurrent()
        val first = pickQrImage(vm, "/cache/first.png")
        val second = pickQrImage(vm, "/cache/second.png")

        first.complete(DecodeTotpQrImage.Result.Seed(imageSeed))
        runCurrent()
        assertEquals(initialSeed, vm.totpSeed.value)
        second.complete(DecodeTotpQrImage.Result.Seed("JBSWY3DPEHPK3PXP"))
        runCurrent()

        assertEquals("JBSWY3DPEHPK3PXP", vm.totpSeed.value)
    }

    @Test
    fun `a late qr decode cannot replace a camera scan`() = runTest {
        val vm = newVm()
        val decode = pickQrImage(vm)

        vm.onQrScanned("otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP")
        runCurrent()
        decode.complete(DecodeTotpQrImage.Result.Seed(imageSeed))
        runCurrent()

        assertEquals("JBSWY3DPEHPK3PXP", vm.totpSeed.value)
    }

    @Test
    fun `a late qr decode cannot replace the seed after a failed save`() = runTest {
        coEvery { addPassword.invoke(any()) } returns false
        val vm = newVm()
        vm.onEntryNameChanged("gmail")
        vm.onTotpSeedChanged("JBSWY3DPEHPK3PXP")
        runCurrent()
        val decode = pickQrImage(vm)

        vm.onSaveClick()
        runCurrent()
        assertEquals(InvalidEntry("Couldn't save that entry — try again"), vm.navigation.receive())
        runCurrent()
        decode.complete(DecodeTotpQrImage.Result.Seed(imageSeed))
        runCurrent()

        assertEquals("JBSWY3DPEHPK3PXP", vm.totpSeed.value)
    }

    @Test
    fun `editing notes still lets a pending qr decode fill the seed`() = runTest {
        val vm = newVm()
        val decode = pickQrImage(vm)

        vm.onNotesChanged("berth 4")
        runCurrent()
        decode.complete(DecodeTotpQrImage.Result.Seed(imageSeed))
        runCurrent()

        assertEquals(imageSeed, vm.totpSeed.value)
    }

    @Test
    fun `a picked qr image fills the totp seed`() = runTest {
        coEvery { decodeTotpQrImage.invoke("/cache/qr.png") } returns
            DecodeTotpQrImage.Result.Seed("otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP")

        val vm = newVm()
        vm.onQrImagePicked(vm.onQrImageRequested(), "/cache/qr.png")
        runCurrent()

        assertEquals("otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP", vm.totpSeed.value)
    }

    @Test
    fun `an image without a qr reports the reason and keeps the seed`() = runTest {
        coEvery { decodeTotpQrImage.invoke(any()) } returns DecodeTotpQrImage.Result.NoQrFound

        val vm = newVm()
        vm.onTotpSeedChanged("JBSWY3DPEHPK3PXP")
        runCurrent()
        vm.onQrImagePicked(vm.onQrImageRequested(), "/cache/photo.png")
        runCurrent()

        assertEquals(InvalidEntry("No QR code found in that image"), vm.navigation.receive())
        assertEquals("JBSWY3DPEHPK3PXP", vm.totpSeed.value)
    }

    @Test
    fun `an unreadable image file reports the reason`() = runTest {
        coEvery { decodeTotpQrImage.invoke(any()) } returns DecodeTotpQrImage.Result.UnreadableImage

        val vm = newVm()
        vm.onQrImagePicked(vm.onQrImageRequested(), "/cache/photo.heic")
        runCurrent()

        assertEquals(
            InvalidEntry("Couldn't read that image file — try a PNG or JPEG"),
            vm.navigation.receive(),
        )
    }

    @Test
    fun `a non totp qr reports the reason`() = runTest {
        coEvery { decodeTotpQrImage.invoke(any()) } returns DecodeTotpQrImage.Result.NotTotp

        val vm = newVm()
        vm.onQrImagePicked(vm.onQrImageRequested(), "/cache/menu.png")
        runCurrent()

        assertEquals(InvalidEntry("That QR code is not a TOTP setup code"), vm.navigation.receive())
    }

    @Test
    fun `a camera scan of a default uri fills the field with the bare secret`() = runTest {
        val vm = newVm()
        vm.onQrScanned("otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&digits=6&period=30")
        runCurrent()

        assertEquals("JBSWY3DPEHPK3PXP", vm.totpSeed.value)
    }

    @Test
    fun `a camera scan of a non-totp qr reports the reason and keeps the seed`() = runTest {
        val vm = newVm()
        vm.onTotpSeedChanged("JBSWY3DPEHPK3PXP")
        runCurrent()
        vm.onQrScanned("https://example.com/menu")
        runCurrent()

        assertEquals(InvalidEntry("That QR code is not a TOTP setup code"), vm.navigation.receive())
        assertEquals("JBSWY3DPEHPK3PXP", vm.totpSeed.value)
    }

    @Test
    fun `a second save click while one is in flight is ignored`() = runTest {
        coEvery { addPassword.invoke(any()) } coAnswers {
            delay(5_000)
            true
        }

        val vm = newVm()
        vm.onEntryNameChanged("gmail")
        vm.onSaveClick()
        runCurrent()
        vm.onSaveClick()
        runCurrent()

        advanceUntilIdle()
        coVerify(exactly = 1) { addPassword.invoke(any()) }
    }

    @Test
    fun `a rejected save frees the button for the corrected retry`() = runTest {
        val vm = newVm()
        vm.onEntryNameChanged("gmail")
        vm.onTotpSeedChanged("not base32 !!")
        runCurrent()

        vm.onSaveClick()
        runCurrent()
        vm.navigation.receive()
        runCurrent()

        vm.onTotpSeedChanged("JBSWY3DPEHPK3PXP")
        runCurrent()
        vm.onSaveClick()
        runCurrent()

        coVerify(exactly = 1) { addPassword.invoke(any()) }
    }

    @Test
    fun `custom field rows can be removed`() = runTest {
        val vm = newVm()
        vm.onAddCustomField()
        vm.onAddCustomField()
        vm.onCustomFieldLabelChanged(0, "first")
        vm.onCustomFieldLabelChanged(1, "second")
        runCurrent()

        vm.onRemoveCustomField(0)
        runCurrent()

        assertEquals(listOf("second"), vm.customFields.value.map { it.label })
    }
}
