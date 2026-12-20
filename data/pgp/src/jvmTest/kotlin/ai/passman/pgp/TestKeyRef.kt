package ai.passman.pgp

import ai.passman.domain.pgp.model.PgpKeyRef
import ai.passman.pgp.utils.PgpKeys
import java.io.File

/** Fixture shortcut for files known to contain exactly one primary. */
internal fun String.singleKeyRef(): PgpKeyRef {
    val primary = PgpKeys.readCertificates(File(this)).single().publicKey
    return PgpKeyRef(this, primary.fingerprint.joinToString("") { "%02X".format(it) })
}
