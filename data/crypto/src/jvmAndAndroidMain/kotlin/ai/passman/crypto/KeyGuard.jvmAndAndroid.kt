package ai.passman.crypto

/** JVM and Android: the platform monitor. Uncontended in every realistic case — see [KeyGuard]. */
internal actual class KeyGuard actual constructor() {
    private val monitor = Any()

    actual fun <T> withLock(block: () -> T): T = synchronized(monitor) { block() }
}
