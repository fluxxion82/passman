package ai.passman.domain.pgp

import ai.passman.domain.base.Usecase
import ai.passman.domain.base.model.Outcome
import ai.passman.domain.pgp.model.PgpPrivateKeyExport
import ai.passman.domain.pgp.repository.PgpRepository

/**
 * Returns a temporary armored copy of the selected secret ring. Every non-empty secret must
 * be protected and the passphrase must unlock the primary. The copy retains that protection.
 * Signature packets are copied as they are, including versions this app cannot read.
 * Show the user any files that could not be fully checked before confirming the export.
 * These include unreadable files and apparent secret keys whose identity could not be recovered.
 *
 * Call [discard] when the copy is no longer needed. Android recipients may read it later,
 * but logout, idle lock, process start or another export can remove it before they do.
 */
class ExportPgpPrivateKey(
    private val pgpRepository: PgpRepository,
) : Usecase<ExportPgpPrivateKey.Request, Outcome<PgpPrivateKeyExport>> {
    data class Request(val keyId: Long, val passphrase: String) {
        /** Keeps the passphrase out of logs and error messages. */
        override fun toString(): String = "Request(keyId=$keyId, passphrase=***)"
    }

    override suspend fun invoke(param: Request): Outcome<PgpPrivateKeyExport> {
        return pgpRepository.getSecretKeyPath(keyId = param.keyId, passphrase = param.passphrase)
    }

    fun discard(path: String) = pgpRepository.discardPrivateKeyExport(path)
}
