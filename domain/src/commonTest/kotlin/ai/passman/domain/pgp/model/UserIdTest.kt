package ai.passman.domain.pgp.model

import kotlin.test.Test
import kotlin.test.assertEquals

class UserIdTest {

    private fun roundTrips(raw: String) =
        assertEquals(raw, UserId.processUserId(raw, isRevoked = false).wireForm())

    @Test
    fun `a uid in OpenPGP order round trips`() = roundTrips("Alice (work) <a@ex.com>")

    @Test
    fun `a uid with a trailing comment round trips`() = roundTrips("Alice <a@ex.com> (work)")

    @Test
    fun `a uid with no name round trips`() = roundTrips("<a@ex.com>")

    @Test
    fun `a uid with no email round trips`() = roundTrips("Alice")

    @Test
    fun `a uid with two parenthesised parts round trips`() = roundTrips("Alice <a@ex.com> (x) (y)")

    @Test
    fun `a plain uid round trips`() = roundTrips("Alice <a@ex.com>")

    @Test
    fun `a trailing comment is parsed rather than dropped`() {
        val parsed = UserId.processUserId("Alice <a@ex.com> (work)", isRevoked = false)

        assertEquals("Alice", parsed.name)
        assertEquals("a@ex.com", parsed.email)
        assertEquals("work", parsed.comment)
    }

    @Test
    fun `a comment in OpenPGP order is not folded into the name`() {
        val parsed = UserId.processUserId("Alice (work) <a@ex.com>", isRevoked = false)

        assertEquals("Alice", parsed.name)
        assertEquals("work", parsed.comment)
        assertEquals("Alice (work)", parsed.displayName)
    }

    @Test
    fun `a uid built for a new key renders in OpenPGP order`() {
        val fresh = UserId(name = "Alice", email = "a@ex.com", comment = "work", isRevoked = false)

        assertEquals("Alice (work) <a@ex.com>", fresh.wireForm())
    }

    @Test
    fun `a new uid with no name carries no leading space`() {
        val fresh = UserId(name = "", email = "a@ex.com", isRevoked = false)

        assertEquals("<a@ex.com>", fresh.wireForm())
    }
}
