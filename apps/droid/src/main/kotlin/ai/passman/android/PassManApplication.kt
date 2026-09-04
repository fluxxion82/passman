package ai.passman.android

import ai.passman.android.di.buildConfigModule
import ai.passman.android.di.buildTypeModule
import ai.passman.android.di.loggingModule
import ai.passman.design.core.clearStagedPicks
import ai.passman.domain.base.CoroutineScopeFacade
import ai.passman.domain.di.domainModule
import ai.passman.android.platform.di.platformModule
import ai.passman.repo.Platform
import ai.passman.repo.clearCryptOutputs
import ai.passman.repo.di.jvmRepoModule
import ai.passman.repo.di.sharedRepoModule
import ai.passman.repo.di.toolsModule
import ai.passman.domain.base.invoke
import ai.passman.domain.initialization.InitializeApplication
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.models.UserEvent
import ai.passman.domain.user.persistences.UserEventPersistence
import ai.passman.viewmodel.di.viewModelModule
import android.app.Application
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.koin.android.ext.android.inject
import org.koin.android.ext.koin.androidContext
import org.koin.core.context.GlobalContext.startKoin

class PassManApplication : Application() {
    private val initializeApp: InitializeApplication by inject()
    private val userEvents: UserEventPersistence by inject()
    private val scopeFacade: CoroutineScopeFacade by inject()
    private val platform: Platform by inject()

    override fun onCreate() {
        super.onCreate()

        registerKoin()

        sweepPlaintext()
        scopeFacade.globalScope.launch {
            userEvents.events().collect { event ->
                if (event is UserEvent.LoginChanged && event.user is AppUser.Anonymous) {
                    sweepPlaintext()
                }
            }
        }

        runBlocking {
            initializeApp.invoke()
        }
    }

    // Logout, which the idle lock also reaches, is a hook on purpose: decrypted plaintext does not
    // survive the lock, and Save is how a user keeps a copy deliberately.
    private fun sweepPlaintext() {
        clearStagedPicks(this)
        clearCryptOutputs(platform)
    }

    private fun registerKoin() {
        startKoin {
            androidContext(this@PassManApplication)

            modules(
                listOf(
                    buildTypeModule,
                    buildConfigModule,
                    domainModule,
                    loggingModule,
                    platformModule,
                    toolsModule,
                    jvmRepoModule,
                    sharedRepoModule,
                    viewModelModule,
                )
            )
        }
    }
}
