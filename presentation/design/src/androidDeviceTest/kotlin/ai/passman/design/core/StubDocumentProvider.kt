package ai.passman.design.core

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import kotlin.concurrent.thread

/** A provider that misbehaves on demand, addressed by the mode in its Uri path. */
class StubDocumentProvider : ContentProvider() {

    override fun onCreate(): Boolean = true

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor? = when (uri.mode()) {
        NO_CURSOR -> null
        NO_NAME_COLUMN -> MatrixCursor(arrayOf(OpenableColumns.SIZE)).apply { addRow(arrayOf<Any>(PAYLOAD.size)) }
        else -> MatrixCursor(arrayOf(OpenableColumns.DISPLAY_NAME))
            .apply { addRow(arrayOf<Any?>(uri.getQueryParameter(NAME_PARAM))) }
    }

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor? {
        val behaviour = uri.mode()
        if (behaviour == NO_STREAM) return null
        val pipe = ParcelFileDescriptor.createPipe()
        thread(isDaemon = true) {
            ParcelFileDescriptor.AutoCloseOutputStream(pipe[1]).use { out ->
                runCatching {
                    when (behaviour) {
                        ENDLESS -> while (true) out.write(FILLER)
                        SLOW -> repeat(SLOW_CHUNKS) { out.write(PAYLOAD); out.flush(); Thread.sleep(SLOW_STEP_MS) }
                        else -> out.write(PAYLOAD)
                    }
                }
            }
        }
        return pipe[0]
    }

    override fun getType(uri: Uri): String = "application/octet-stream"

    override fun insert(uri: Uri, values: ContentValues?): Uri? = null

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0

    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?): Int = 0

    private fun Uri.mode(): String = pathSegments.firstOrNull().orEmpty()

    companion object {
        const val NAMED = "named"
        const val NO_CURSOR = "no-cursor"
        const val NO_NAME_COLUMN = "no-name-column"
        const val NO_STREAM = "no-stream"
        const val ENDLESS = "endless"
        const val SLOW = "slow"

        const val NAME_PARAM = "n"
        const val PAYLOAD_TEXT = "staged-content"
        val PAYLOAD: ByteArray = PAYLOAD_TEXT.encodeToByteArray()
        val FILLER = ByteArray(64 * 1024)

        const val SLOW_CHUNKS = 30
        const val SLOW_STEP_MS = 100L
    }
}
