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

    private fun named(displayName: String): Uri =
        uri(StubDocumentProvider.NAMED).buildUpon()
            .appendQueryParameter(StubDocumentProvider.NAME_PARAM, displayName)
            .build()

    private fun uri(mode: String): Uri = Uri.parse("content://${context.packageName}.stubdocs/$mode")

    private companion object {
        const val TIMEOUT_MS = 60_000L
    }
}
