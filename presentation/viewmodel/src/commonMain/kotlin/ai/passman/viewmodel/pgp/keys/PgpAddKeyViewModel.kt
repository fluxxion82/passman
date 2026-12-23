package ai.passman.viewmodel.pgp.keys

import ai.passman.domain.base.catchingCancellable
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.password.AddPassword
import ai.passman.domain.pgp.CreatePgpKeyPair
import ai.passman.domain.pgp.exception.PgpFailure
import ai.passman.domain.pgp.model.PgpKeyAlgorithm
import ai.passman.viewmodel.pgp.launchPgpSubmission
import ai.passman.viewvo.navigation.Back
import ai.passman.viewvo.navigation.ErrorMessage
import ai.passman.viewvo.navigation.PgpCreateKeyNavigation
import ai.passman.viewmodel.passphrase.PasswordViewModel
import androidx.lifecycle.viewModelScope
import kotlin.time.Duration.Companion.days
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlin.time.Clock
import kotlin.time.Instant
import kotlinx.datetime.TimeZone
import kotlinx.datetime.number
import kotlinx.datetime.toLocalDateTime

class PgpAddKeyViewModel(
    private val createPgpKey: CreatePgpKeyPair,
    private val addPassword: AddPassword,
): PasswordViewModel() {
    val navigation = Channel<PgpCreateKeyNavigation>(Channel.BUFFERED)
    val nameState = MutableStateFlow("")
    val emailState = MutableStateFlow("")
    val currentAlgorithm = MutableStateFlow(PgpKeyAlgorithm.RSA_ENCRYPT)
    val dateState = MutableStateFlow("")
    val lengthOptions = MutableStateFlow(rsaLengths)
    val lengthState = MutableStateFlow(rsaLengths.first())
    val isLoading = MutableStateFlow(false)
    val creationBlocked = MutableStateFlow(false)

    val isExpirationChecked = MutableStateFlow(false)
    val isSavePassToListChecked = MutableStateFlow(false)

    private var dateMillis: Long = 0L

    init {
        val now = Clock.System.now()
        val nextYear = now.plus(365.days)
        dateMillis = nextYear.toEpochMilliseconds()

        viewModelScope.launch {
            dateState.emit(formatInstant(nextYear))
        }
    }

    fun onDateSelected(date: Long) {
        viewModelScope.launch {
            dateMillis = date
            dateState.emit(formatInstant(Instant.fromEpochMilliseconds(dateMillis)))
        }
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
        viewModelScope.launch {
            if (currentAlgorithm.value != algorithm) creationBlocked.value = false
            currentAlgorithm.emit(algorithm)
            when(algorithm) {
                PgpKeyAlgorithm.RSA_SIGN,
                PgpKeyAlgorithm.RSA_ENCRYPT -> lengthOptions.emit(rsaLengths)
                PgpKeyAlgorithm.ED25519 -> lengthOptions.emit(listOf("256"))
                // The one curve family whose size is still a choice; the value picks the NIST
                // curve. The rest have exactly one size because the curve *is* the algorithm.
                PgpKeyAlgorithm.ECDSA_ECDH -> lengthOptions.emit(listOf("256", "384", "521"))
                PgpKeyAlgorithm.ED25519_X25519 -> lengthOptions.emit(listOf("256"))
                PgpKeyAlgorithm.ED448_X448 -> lengthOptions.emit(listOf("448"))
            }

            lengthState.emit(lengthOptions.value.first())
        }
    }

    fun onNameChange(name: String) {
        viewModelScope.launch {
            if (nameState.value != name) creationBlocked.value = false
            nameState.emit(name)
        }
    }

    fun onEmailChange(email: String) {
        viewModelScope.launch {
            if (emailState.value != email) creationBlocked.value = false
            emailState.emit(email)
        }
    }

    fun onLengthSelected(length: String) {
        viewModelScope.launch {
            lengthState.emit(length)
        }
    }

    fun onExpirationEnabled(isChecked: Boolean) {
        viewModelScope.launch {
            isExpirationChecked.emit(isChecked)
        }
    }

    fun onSavePasswordClicked(isChecked: Boolean) {
        viewModelScope.launch {
            isSavePassToListChecked.emit(isChecked)
        }
    }

    fun onCreateSubkeyClick() {
        if (creationBlocked.value) return
        launchPgpSubmission(isLoading) {
            val request = CreatePgpKeyPair.CreatePgpKey(
                name = nameState.value,
                email = emailState.value,
                length = lengthState.value.toInt(),
                algorithm = currentAlgorithm.value,
                expirationSeconds = if (isExpirationChecked.value) {
                    ((dateMillis - Clock.System.now().toEpochMilliseconds()) / 1000).coerceAtLeast(0L)
                } else 0L,
                password = password.value,
            )
            val outcome = catchingCancellable { createPgpKey(request) }.getOrElse {
                navigation.send(ErrorMessage("Could not create the PGP key"))
                return@launchPgpSubmission
            }
            if (outcome is Outcome.Error) {
                val fallback = if (outcome.cause == PgpFailure.PublicKeyFileNotWritten) {
                    blockDuplicateCreation(request)
                    "Key created, but the public key file could not be written"
                } else {
                    "Could not create the PGP key"
                }
                navigation.send(ErrorMessage(outcome.message.ifBlank { fallback }))
                return@launchPgpSubmission
            }

            if (isSavePassToListChecked.value) {
                catchingCancellable {
                    addPassword(
                        AddPassword.EntryData(
                            entryName = "${nameState.value} PGP Key",
                            userName = emailState.value,
                            password = password.value,
                            website = "",
                            notes = "",
                        )
                    )
                }.onFailure {
                    blockDuplicateCreation(request)
                    navigation.send(ErrorMessage("Key created, but the password could not be saved"))
                    return@launchPgpSubmission
                }
            }
            navigation.send(Back)
        }
    }

    private fun blockDuplicateCreation(request: CreatePgpKeyPair.CreatePgpKey) {
        // The key exists. Keep the password available without creating the same key again.
        creationBlocked.value = request.name == nameState.value && request.email == emailState.value &&
            request.algorithm == currentAlgorithm.value
    }
}
