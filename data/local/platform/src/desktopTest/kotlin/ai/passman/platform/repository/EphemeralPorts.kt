package ai.passman.platform.repository

import io.ktor.server.engine.EmbeddedServer
import java.net.BindException
import java.net.InetSocketAddress
import java.net.ServerSocket
import kotlin.test.assertNotNull
import kotlin.test.fail

internal suspend fun EmbeddedServer<*, *>.startOnEphemeralPort(): Int {
    start(wait = false)
    return boundPort()
}

internal suspend fun EmbeddedServer<*, *>.boundPort(): Int = engine.resolvedConnectors().first().port

/** On macOS a wildcard bind can share a port with a loopback listener that gets all connections to 127.0.0.1. */
internal fun isLoopbackPortShadowed(port: Int): Boolean {
    if (!System.getProperty("os.name", "").startsWith("Mac")) return false
    return ServerSocket().use { probe ->
        probe.reuseAddress = true
        try {
            probe.bind(InetSocketAddress("127.0.0.1", port))
            false
        } catch (_: BindException) {
            true
        }
    }
}

internal suspend fun FileTransferRepository.startPairingOnEphemeralPort(): Int {
    val attempts = 10
    repeat(attempts) {
        startPairingServer()
        val port = assertNotNull(boundPairingPort(), "pairing listener failed to start")
        if (!isLoopbackPortShadowed(port)) return port
        stopPairingServer()
    }
    fail("All $attempts pairing ports were shadowed by listeners on 127.0.0.1")
}
