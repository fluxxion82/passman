package ai.passman.domain.crypto.model

import ai.passman.domain.keystore.model.KeyStoreInfo
import ai.passman.domain.keystore.model.KeyStoreType
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals

class CryptoInfoEqualityTest {
    private fun keyStore(name: String) = KeyStoreInfo(
        path = "/keys",
        name = name,
        keystorePassword = "store-secret",
        keyList = emptyList(),
        type = KeyStoreType.PKCS12,
    )

    @Test
    fun `comparing against null is false rather than a crash`() {
        assertFalse(keyStore("ster.p12").equals(null))
        assertFalse(EncryptInfo(keyStore("ster.p12"), "signing").equals(null))
        assertFalse(DecryptInfo(keyStore("ster.p12"), "signing", byteArrayOf(1)).equals(null))
    }

    /** The old hashCode hashed keyAlias twice and never the keystore, so these two collided. */
    @Test
    fun `one alias in two keystores hashes differently`() {
        val one = EncryptInfo(keyStore("ster.p12"), "signing")
        val other = EncryptInfo(keyStore("other.p12"), "signing")

        assertNotEquals(one, other)
        assertNotEquals(one.hashCode(), other.hashCode())
    }
}
