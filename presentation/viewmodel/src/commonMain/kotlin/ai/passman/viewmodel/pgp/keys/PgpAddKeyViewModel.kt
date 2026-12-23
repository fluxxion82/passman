package ai.passman.viewmodel.pgp.keys

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.password.AddPassword
import ai.passman.domain.pgp.CreatePgpKeyPair
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpKeyAlgorithm
import ai.passman.domain.settings.CopyToClipboard
import ai.passman.viewmodel.credential.CredentialPrompt
import ai.passman.viewmodel.credential.CredentialSubmission
import ai.passman.viewmodel.credential.PasswordProvenance
import ai.passman.viewmodel.credential.SubmittedCredential
import ai.passman.viewmodel.passphrase.PasswordViewModel
import ai.passman.viewmodel.pgp.launchPgpSubmission
import ai.passman.viewvo.navigation.Back
import ai.passman.viewvo.navigation.ErrorMessage
import ai.passman.viewvo.navigation.PgpCreateKeyNavigation
import androidx.lifecycle.viewModelScope
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.datetime.TimeZone
import kotlinx.datetime.number
import kotlinx.datetime.toLocalDateTime

class PgpAddKeyViewModel(
    private val createPgpKey: CreatePgpKeyPair,
    addPassword: AddPassword,
    copyToClipboard: CopyToClipboard,
    private val clock: Clock = Clock.System,
) : PasswordViewModel() {
    private data class KeyIdentity(val name: String, val email: String, val algorithm: PgpKeyAlgorithm)

    private val blockedIdentities = mutableSetOf<KeyIdentity>()
    private val submission = CredentialSubmission(addPassword, copyToClipboard)
    private val provenance = PasswordProvenance()
    val credentialPrompt = submission.prompt
    val copyFailed = submission.copyFailed
    val navigation = Channel<PgpCreateKeyNavigation>(Channel.BUFFERED)
    val nameState = MutableStateFlow("")
    val emailState = MutableStateFlow("")
    val currentAlgorithm = MutableStateFlow(PgpKeyAlgorithm.RSA_ENCRYPT)
    private var dateMillis = clock.now().plus(365.days).toEpochMilliseconds()
    val dateState = MutableStateFlow(formatInstant(Instant.fromEpochMilliseconds(dateMillis)))
    val lengthOptions = MutableStateFlow(rsaLengths)
    val lengthState = MutableStateFlow(rsaLengths.first())
    val isLoading = MutableStateFlow(false)
    val creationBlocked = MutableStateFlow(false)

    val isExpirationChecked = MutableStateFlow(false)
    val isSavePassToListChecked = MutableStateFlow(false)

    fun onDateSelected(date: Long) {
        dateMillis = date
        dateState.value = formatInstant(Instant.fromEpochMilliseconds(date))
    }

    private fun formatInstant(instant: Instant): String {
        // Convert the Instant to a LocalDateTime using the system default time zone
        val localDateTime = instant.toLocalDateTime(TimeZone.currentSystemDefault())
        val localDate = localDateTime.date

        // Extract the day, month, and year
        val day = localDate.day
        val month = localDate.month.number
        val year = localDate.year

        // Manually format the date using the pattern
        return "dd/MM/yyyy"
            .replace("dd", day.toString().padStart(2, '0'))
            .replace("MM", month.toString().padStart(2, '0'))
            .replace("yyyy", year.toString())
    }

    fun onAlgorithmSelected(algorithm: PgpKeyAlgorithm) {
        currentAlgorithm.value = algorithm
        updateCreationBlocked()
        lengthOptions.value = when (algorithm) {
            PgpKeyAlgorithm.RSA_SIGN,
            PgpKeyAlgorithm.RSA_ENCRYPT -> rsaLengths
            PgpKeyAlgorithm.ED25519,
            PgpKeyAlgorithm.ED25519_X25519 -> listOf("256")
            PgpKeyAlgorithm.ECDSA_ECDH -> listOf("256", "384", "521")
            PgpKeyAlgorithm.ED448_X448 -> listOf("448")
        }
        lengthState.value = lengthOptions.value.first()
    }

    fun onNameChange(name: String) {
        nameState.value = name
        updateCreationBlocked()
    }

    fun onEmailChange(email: String) {
        emailState.value = email
        updateCreationBlocked()
    }

    fun onLengthSelected(length: String) {
        lengthState.value = length
    }

    fun onExpirationEnabled(isChecked: Boolean) {
        isExpirationChecked.value = isChecked
    }

    fun onSavePasswordClicked(isChecked: Boolean) {
        isSavePassToListChecked.value = isChecked
    }

    fun onPasswordTyped(value: String) {
        provenance.onTyped(password.value, value)
        password.value = value
    }

    fun confirmCredentialPrompt(prompt: CredentialPrompt) = submission.confirm(prompt)

    fun cancelCredentialPrompt() = submission.cancel()

    fun copyCredential(value: String) = submission.copy(viewModelScope, value)

    fun onCreateSubkeyClick() {
        if (creationBlocked.value || isLoading.value || credentialPrompt.value != null) return
        val request = CreatePgpKeyPair.CreatePgpKey(
            name = nameState.value,
            email = emailState.value,
            length = lengthState.value.toInt(),
            algorithm = currentAlgorithm.value,
            // Zero means no expiry. Waiting for acknowledgement must not shorten the lifetime to zero.
            expirationSeconds = if (isExpirationChecked.value) {
                ((dateMillis - clock.now().toEpochMilliseconds()) / 1000).coerceAtLeast(0L)
            } else 0L,
            password = password.value,
        )
        val entry = if (isSavePassToListChecked.value) {
            AddPassword.EntryData(
                entryName = "${request.name} PGP Key",
                userName = request.email,
                password = request.password,
                website = "",
                notes = "",
            )
        } else null
        val credentials = listOf(
            SubmittedCredential("Key password", request.password, provenance.isGenerated(request.password), entry),
        )
        submission.start(credentials) {
            launchPgpSubmission(isLoading) { createKey(request, credentials) }
        }
    }

    private suspend fun createKey(request: CreatePgpKeyPair.CreatePgpKey, credentials: List<SubmittedCredential>) {
        // The use case can throw while notifying observers after the key has been written.
        val outcome = runCatching { createPgpKey(request) }.getOrNull()
        if (submission.cleared) return
        if (outcome is Outcome.Error && outcome.cause != PgpFailure.PublicKeyFileNotWritten) {
            navigate(ErrorMessage(outcome.message.ifBlank { "Could not create the PGP key" }))
            return
        }

        blockedIdentities.add(KeyIdentity(request.name, request.email, request.algorithm))
        updateCreationBlocked()
        if (outcome == null) {
            val message = "Passman could not confirm whether the key was created, so check the key list."
            val requested = credentials.filter { it.entry != null }
            if (requested.isEmpty()) {
                navigate(ErrorMessage(message))
            } else {
                submission.showUnconfirmed(requested, message, saveAttempted = false)
            }
            return
        }

        val publicationMessage = if (outcome is Outcome.Error) {
            "The key was created, but its public key file is missing."
        } else {
            "The key was created."
        }
        submission.saveAfterPublication(credentials, publicationMessage) {
            val event: PgpCreateKeyNavigation = if (outcome is Outcome.Error) {
                ErrorMessage(outcome.message.ifBlank { "Key created, but the public key file could not be written" })
            } else Back
            navigate(event)
        }
    }

    private fun navigate(event: PgpCreateKeyNavigation) {
        viewModelScope.launch { navigation.send(event) }
    }

    override fun onCleared() {
        submission.clear()
        provenance.clear()
        password.value = ""
        super.onCleared()
    }

    private fun updateCreationBlocked() {
        creationBlocked.value = KeyIdentity(nameState.value, emailState.value, currentAlgorithm.value) in blockedIdentities
    }
}
