package ai.passman.domain.base

import ai.passman.domain.base.model.Outcome
import ai.passman.domain.keystore.model.KeyStoreInfo
import ai.passman.domain.keystore.model.KeyStoreType
import ai.passman.domain.keystore.model.KeystoreKey
import ai.passman.domain.keystore.model.KeystoreKeyAlgorithm
import ai.passman.domain.password.model.CustomField
import ai.passman.domain.password.model.PasswordEntry
import ai.passman.domain.settings.model.PortableVaultAccess
import ai.passman.domain.settings.model.PortableVaultRecoveryFormat
import ai.passman.domain.settings.model.PortableVaultStatus
import ai.passman.domain.settings.model.PortableVaultUpgradeProposal
import ai.passman.domain.user.models.Password
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertFalse

class RedactedToStringTest {
    private val keystoreKey = KeystoreKey(
        keyAlias = "signing",
        keyPassword = "$SECRET-alias",
        keyAlgorithm = KeystoreKeyAlgorithm.RSA,
    )

    private val keyStoreInfo = KeyStoreInfo(
        path = "/keys",
        name = "ster.p12",
        keystorePassword = "$SECRET-store",
        keyList = listOf(keystoreKey),
        type = KeyStoreType.PKCS12,
    )

    @Test
    fun `a keystore hides its own password and every alias password it carries`() {
        assertRedacted(keyStoreInfo)
        assertRedacted(keystoreKey)
    }

    @Test
    fun `a vault entry hides its password and its totp seed`() {
        assertRedacted(
            PasswordEntry(
                id = "1",
                entryName = "gmail",
                username = "ada",
                password = "$SECRET-entry",
                website = "gmail.com",
                notes = "",
                dateCreated = 1000L,
                uuid = "8a1f",
                totpSeed = "$SECRET-seed",
            )
        )
    }

    /**
     * The [KeystoreKey]-inside-[KeyStoreInfo] lesson again, one layer down: a field the user marked
     * secret is rendered by the entry that carries it, and only [CustomField] can redact it.
     */
    @Test
    fun `a custom field marked secret is hidden through the entry that carries it`() {
        val secretField = CustomField(label = "recovery code", value = "$SECRET-field", secret = true)
        val entry = PasswordEntry(
            id = "1",
            entryName = "gmail",
            username = "ada",
            password = "pw",
            website = "gmail.com",
            notes = "$SECRET-notes",
            dateCreated = 1000L,
            uuid = "8a1f",
            customFields = listOf(secretField, CustomField(label = "account", value = "public-1234")),
        )

        assertRedacted(secretField)
        assertRedacted(entry)
        assertContains(entry.toString(), "recovery code", message = "the label names the field, not the secret")
        assertContains(entry.toString(), "public-1234", message = "a field not marked secret still renders")
    }

    @Test
    fun `recovery material hides the phrase but keeps the paths`() {
        val access = PortableVaultAccess(
            profileDirectory = "/profile",
            pkcs12Path = "/profile/id.p12",
            certificatePath = "/profile/id.crt",
            vaultPath = "/profile/vault",
            recoveryPassword = "$SECRET-phrase",
            recoveryFormat = PortableVaultRecoveryFormat.Bip39English24,
            status = PortableVaultStatus.UpgradePending,
            previousRecoveryPassword = "$SECRET-previous",
        )

        assertRedacted(access)
        assertContains(access.toString(), "/profile/vault")
    }

    @Test
    fun `a credential verifier hides its hash and salt`() {
        assertRedacted(Password(hash = "$SECRET-hash", salt = "$SECRET-salt"))
    }

    @Test
    fun `a proposed recovery phrase is redacted even inside an outcome`() {
        val proposal = object : PortableVaultUpgradeProposal("work", "$SECRET-proposed") {}
        assertRedacted(proposal)
        assertRedacted(Outcome.Success(proposal))
    }

    private fun assertRedacted(value: Any) {
        val rendered = value.toString()
        assertFalse(rendered.contains(SECRET), "secret rendered by toString: $rendered")
        assertContains(rendered, REDACTED)
    }

    private companion object {
        const val SECRET = "correct-horse-battery-staple"
    }
}
