package ai.passman.design.core

import android.content.Context
import android.net.Uri
import android.view.accessibility.AccessibilityEvent
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.util.concurrent.BlockingQueue
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

private const val TOO_LARGE = "That file is larger than 64 MB."

// What only shows up once a real Activity hosts the picker: what a recreate does to the staged
// file, and whether the refusal reaches the user. PickedFileStagingTest covers staging itself.
@RunWith(AndroidJUnit4::class)
class PickedFileLifecycleTest {

    private val context: Context get() = ApplicationProvider.getApplicationContext()
    private val automation get() = InstrumentationRegistry.getInstrumentation().uiAutomation

    @Before
    @After
    fun sweep() {
        automation.setOnAccessibilityEventListener(null)
        clearStagedPicks(context)
        PickerHostActivity.reset()
    }

    @Test
    fun aStagedPickSurvivesTheActivityRecreateThatRotationCauses() {
        PickerHostActivity.pickedUri = named("keys.asc")

        ActivityScenario.launch(PickerHostActivity::class.java).use { scenario ->
            val staged = File(pick(scenario))

            scenario.recreate()

            assertTrue(staged.isFile, "the recreate swept the staged pick out from under the view model")
            assertEquals(StubDocumentProvider.PAYLOAD_TEXT, staged.readText())
        }
    }

    @Test
    fun aPickOverTheSizeCapSaysSoOutLoudInsteadOfFailingSilently() {
        PickerHostActivity.pickedUri = uri(StubDocumentProvider.ENDLESS)
        val announced = LinkedBlockingQueue<String>()
        automation.setOnAccessibilityEventListener { event ->
            if (event.eventType == AccessibilityEvent.TYPE_NOTIFICATION_STATE_CHANGED) {
                event.text.forEach { announced.offer(it.toString()) }
            }
        }

        ActivityScenario.launch(PickerHostActivity::class.java).use { scenario ->
            scenario.onActivity { it.awaitHandler().openFilePicker() }

            awaitAnnouncement(TOO_LARGE, announced)
        }
        assertNull(PickerHostActivity.stagedPath, "the oversized file was handed on regardless")
    }

    @Test
    fun overlappingPicksKeepTheirOwnRequestIdsWhileStaging() {
        ActivityScenario.launch(PickerHostActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                val handler = checkNotNull(activity.requestFileHandler)
                PickerHostActivity.pickedUri = named("slow.png", StubDocumentProvider.SLOW)
                handler.openFilePicker { "first" }
                PickerHostActivity.pickedUri = named("fast.png")
                handler.openFilePicker { "second" }
            }

            assertEquals(
                setOf("first" to "slow.png", "second" to "fast.png"),
                setOf(nextRequest(), nextRequest()),
            )
        }
    }

    @Test
    fun aPickKeepsItsRequestIdAcrossRecreationWhileThePickerIsOpen() {
        ActivityScenario.launch(PickerHostActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                activity.deferResult = true
                checkNotNull(activity.requestFileHandler).openFilePicker { "before rotation" }
            }

            scenario.recreate()
            scenario.onActivity { it.deliverDeferredResult(named("qr.png")) }

            assertEquals("before rotation" to "qr.png", nextRequest())
        }
    }

    @Test
    fun aSecondTapWhileThePickerIsOpenKeepsTheFirstRequest() {
        checkDeferredPick(recreate = false)
    }

    @Test
    fun aSecondTapAfterRecreationWhileThePickerIsOpenKeepsTheFirstRequest() {
        checkDeferredPick(recreate = true)
    }

    private fun checkDeferredPick(recreate: Boolean) {
        var allocated = 0
        fun nextId(): String = if (++allocated == 1) "first" else "second"

        ActivityScenario.launch(PickerHostActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                activity.deferResult = true
                checkNotNull(activity.requestFileHandler).openFilePicker(::nextId)
            }

            if (recreate) scenario.recreate()

            scenario.onActivity { activity ->
                activity.deferResult = true
                checkNotNull(activity.requestFileHandler).openFilePicker(::nextId)
                activity.deliverDeferredResult(named("first.png"))
            }

            assertEquals("first" to "first.png", nextRequest(), "the first image got the second request's id")
            assertEquals(1, allocated)
            assertEquals(1, PickerHostActivity.launchCount)
        }
    }

    private fun nextRequest(): Pair<String, String> {
        val (requestId, path) = PickerHostActivity.stagedRequests.poll(TIMEOUT_MS, TimeUnit.MILLISECONDS)
            ?: throw AssertionError("the picker never delivered a staged request")
        return requestId to File(path).name
    }

    private fun pick(scenario: ActivityScenario<PickerHostActivity>): String {
        scenario.onActivity { it.awaitHandler().openFilePicker() }
        return await("the pick never produced a staged file") { PickerHostActivity.stagedPath }
    }

    private fun PickerHostActivity.awaitHandler(): FileHandler =
        await("the composition never produced a file handler") { fileHandler }

    private fun awaitAnnouncement(expected: String, announced: BlockingQueue<String>) {
        val seen = mutableListOf<String>()
        val deadline = System.currentTimeMillis() + TIMEOUT_MS
        while (System.currentTimeMillis() < deadline) {
            val next = announced.poll(1, TimeUnit.SECONDS) ?: continue
            seen += next
            if (next == expected) return
        }
        throw AssertionError("nothing told the user \"$expected\"; announced instead: $seen")
    }

    private fun <T : Any> await(failure: String, value: () -> T?): T {
        val deadline = System.currentTimeMillis() + TIMEOUT_MS
        while (System.currentTimeMillis() < deadline) {
            value()?.let { return it }
            Thread.sleep(20)
        }
        throw AssertionError(failure)
    }

    private fun named(displayName: String, mode: String = StubDocumentProvider.NAMED): Uri =
        uri(mode).buildUpon()
            .appendQueryParameter(StubDocumentProvider.NAME_PARAM, displayName)
            .build()

    private fun uri(mode: String): Uri = Uri.parse("content://${context.packageName}.stubdocs/$mode")

    private companion object {
        const val TIMEOUT_MS = 60_000L
    }
}
