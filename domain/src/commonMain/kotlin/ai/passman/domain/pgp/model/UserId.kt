package ai.passman.domain.pgp.model

import kotlinx.serialization.Serializable

@Serializable
data class UserId(
    val name: String,
    val email: String,
    val comment: String = "",
    val isRevoked: Boolean,
    // The uid as the ring spells it, empty for one being created; certifications match by exact string.
    val raw: String = "",
) {
    fun wireForm(): String = raw.ifEmpty { toString() }

    val displayName: String get() = if (comment.isEmpty()) name else "$name ($comment)"

    override fun toString(): String = buildString {
        append(name)
        if (comment.isNotEmpty()) {
            if (isNotEmpty()) append(' ')
            append("($comment)")
        }
        if (email.isNotEmpty()) {
            if (isNotEmpty()) append(' ')
            append("<$email>")
        }
    }

    companion object {
        private val CONVENTIONAL = Regex("""\s*(.*?)\s*\((.*)\)\s*<(.*)>\s*""")
        private val TRAILING_COMMENT = Regex("""\s*(.*?)\s*<(.*)>\s*\((.*)\)\s*""")
        private val NAME_EMAIL = Regex("""\s*(.*?)\s*<(.*)>\s*""")

        fun processUserId(userId: String, isRevoked: Boolean): UserId {
            CONVENTIONAL.matchEntire(userId)?.destructured?.let { (name, comment, email) ->
                return UserId(name, email, comment, isRevoked, raw = userId)
            }
            TRAILING_COMMENT.matchEntire(userId)?.destructured?.let { (name, email, comment) ->
                return UserId(name, email, comment, isRevoked, raw = userId)
            }
            NAME_EMAIL.matchEntire(userId)?.destructured?.let { (name, email) ->
                return UserId(name, email, isRevoked = isRevoked, raw = userId)
            }
            return UserId(name = userId, email = "", isRevoked = isRevoked, raw = userId)
        }
    }
}
