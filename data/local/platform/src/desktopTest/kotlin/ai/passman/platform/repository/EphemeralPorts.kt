package ai.passman.platform.repository

import io.ktor.server.engine.EmbeddedServer

internal suspend fun EmbeddedServer<*, *>.startOnEphemeralPort(): Int {
    start(wait = false)
    return boundPort()
}

internal suspend fun EmbeddedServer<*, *>.boundPort(): Int = engine.resolvedConnectors().first().port
