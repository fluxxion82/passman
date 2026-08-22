package ai.passman.domain.user

import ai.passman.domain.base.Usecase
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.user.exception.AuthFailure
import ai.passman.domain.user.models.AppUser
import ai.passman.domain.user.repository.UserPreferences
import ai.passman.domain.user.repository.UserRepository

/**
 * Replaces the signed-in account's master password.
 *
 * ## The trim is part of the credential, not cosmetics
 *
 * [LoginUser] and [SignUpUser] `trim()` the typed password before it reaches the KDF, so the
 * credential on disk is **always the trimmed form**. Both passwords are trimmed here for the same
 * reason: the old one so it is compared the way it was stored, the new one so what gets stored is
 * what the next login will derive. For a while this use case handed the new password through
 * verbatim — a user who typed `"abc "` had `"abc "` stored, the next login trimmed it to `"abc"`,
 * nothing matched, and because a successful change retires the biometric enrolment there was no
 * second way in. Removing the trim here without removing it from login recreates that lockout.
 *
 * ## Why the new password is validated here and not only on the screen
 *
 * The master password is the sole input to the vault KDF, and [SignUpUser]'s caller enforces
 * [ValidateSignUpCredentials] before an account exists. Nothing enforced it on a *change*: the
 * settings dialog gated its button on "not already changing" and nothing else, so an empty field
 * submitted by accident became the credential — the same lockout as above, without even a
 * whitespace typo to blame. The rules a credential must meet are an invariant of the credential,
 * so they live with the operation that sets it. Only the password issues are enforced; the username
 * is not being changed and its rules are [SignUpUser]'s business.
 *
 * The refusal carries the reason in user-readable form because the settings dialog shows
 * [Outcome.Error.message] verbatim — a generic "validation failed" would leave the user guessing.
 */
class ChangeUserPassword(
    private val userRepository: UserRepository,
    private val userPreferences: UserPreferences,
    private val validateSignUpCredentials: ValidateSignUpCredentials,
) : Usecase<ChangeUserPassword.ChangePasswordRequest, Outcome<Unit>> {
    data class ChangePasswordRequest(val oldPassword: String, val newPassword: String)

    override suspend fun invoke(param: ChangePasswordRequest): Outcome<Unit> {
        val oldPassword = param.oldPassword.trim()
        val newPassword = param.newPassword.trim()

        // The contains-username rule needs the account's name; with nobody signed in the validator
        // skips that one rule and the repository refuses the change itself, as it always has.
        val username = (userPreferences.getUser() as? AppUser.LoggedIn)?.userName.orEmpty()
        val issue = validateSignUpCredentials(username, newPassword).issues.firstOrNull { it in PASSWORD_ISSUES }
        if (issue != null) {
            return Outcome.Error(issue.reason(), AuthFailure.InvalidPassword)
        }

        return when (val outcome = userRepository.changeUserPassword(oldPassword, newPassword)) {
            is Outcome.Success -> {
                userPreferences.upsert(outcome.value)
                Outcome.Success(Unit)
            }
            is Outcome.Error -> outcome
        }
    }

    /**
     * What the user is told. An empty or whitespace-only password trims to `""` and is reported as
     * too short, which is true and tells them what to do; the wording matches the sign-up screen so
     * the two places that set this credential describe it the same way.
     */
    private fun ValidateSignUpCredentials.Issue.reason(): String = when (this) {
        ValidateSignUpCredentials.Issue.PasswordTooShort ->
            "Master password must be at least ${ValidateSignUpCredentials.MIN_PASSWORD_LENGTH} characters"
        ValidateSignUpCredentials.Issue.PasswordContainsUsername ->
            "Password must not contain your username"
        ValidateSignUpCredentials.Issue.PasswordSingleCharacter ->
            "Password can't be one repeated character"
        ValidateSignUpCredentials.Issue.UsernameTooShort,
        ValidateSignUpCredentials.Issue.UsernameTooLong,
        ValidateSignUpCredentials.Issue.UsernameHasIllegalCharacters,
        -> error("$this is not a password issue and must have been filtered out")
    }

    private companion object {
        /**
         * Listed rather than inferred, mirroring [SignUpUser]'s `USERNAME_ISSUES`: adding a username
         * rule to the validator must not start refusing password changes for an account whose name
         * was accepted when it was created.
         */
        val PASSWORD_ISSUES = setOf(
            ValidateSignUpCredentials.Issue.PasswordTooShort,
            ValidateSignUpCredentials.Issue.PasswordContainsUsername,
            ValidateSignUpCredentials.Issue.PasswordSingleCharacter,
        )
    }
}
