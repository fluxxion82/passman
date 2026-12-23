package ai.passman.platform.repository

import java.net.BindException
import java.net.InetSocketAddress
import java.net.ServerSocket
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.fail

class EphemeralPortsTest {

    private val isMac = System.getProperty("os.name", "").startsWith("Mac")

    @Test
    fun loopbackListenerShadowsThePortOnlyOnMacOS() {
        ServerSocket().use { blocker ->
            blocker.bind(InetSocketAddress("127.0.0.1", 0))
            assertEquals(isMac, isLoopbackPortShadowed(blocker.localPort))
        }
    }

    @Test
    fun wildcardListenerAloneDoesNotShadowThePort() {
        repeat(10) {
            ServerSocket().use { listener ->
                listener.reuseAddress = true
                listener.bind(InetSocketAddress(0))
                val port = listener.localPort
                // macOS may assign a shadowed port. Check independently before testing the helper.
                if (isMac) {
                    ServerSocket().use { probe ->
                        probe.reuseAddress = true
                        try {
                            probe.bind(InetSocketAddress("127.0.0.1", port))
                        } catch (_: BindException) {
                            return@repeat
                        }
                    }
                }
                assertFalse(isLoopbackPortShadowed(port))
                return
            }
        }
        fail("Could not find an unshadowed wildcard port in 10 attempts")
    }
}
