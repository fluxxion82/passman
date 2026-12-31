package ai.passman.domain.pgp

import ai.passman.domain.base.Usecase
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.repository.PgpRepository

/**
 * Returns a temporary armored copy of the selected secret ring. Every non-empty secret must
 * be protected and the passphrase must unlock the primary. The copy retains that protection.
 * Call [discard] when the copy is no longer needed. An Android recipient may read it later.
 */
class ExportPgpPrivateKey(
    private val pgpRepository: PgpRepository,
) : Usecase<ExportPgpPrivateKey.Request, Outcome<String>> {
    data class Request(val keyId: Long, val passphrase: String) {
        /** Keeps the passphrase out of logs and error messages. */
        override fun toString(): String = "Request(keyId=$keyId, passphrase=***)"
    }

    override suspend fun invoke(param: Request): Outcome<String> {
        return pgpRepository.getSecretKeyPath(keyId = param.keyId, passphrase = param.passphrase)
    }

    fun discard(path: String) = pgpRepository.discardPrivateKeyExport(path)
}
