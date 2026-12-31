package ai.passman.platform.service

import ai.passman.domain.initialization.AppInitializer
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.UserEvent
import ai.passman.domain.user.persistences.UserEventPersistence
import ai.passman.repo.Platform
import ai.passman.repo.SecretKeyExports
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.launch

internal class DesktopSecretExportCleanup(
    platform: Platform,
    private val events: UserEventPersistence,
    private val scope: CoroutineScope,
) : AppInitializer {
    private val exports = SecretKeyExports(platform)

    override suspend fun initialize() {
        exports.clear()
        scope.launch(start = CoroutineStart.UNDISPATCHED) {
            events.events().collect { event ->
                if (event is UserEvent.LoginChanged && event.user is AppUser.Anonymous) exports.clear()
            }
        }
    }
}
