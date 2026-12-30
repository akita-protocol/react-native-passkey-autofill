package co.algorand.passkeyautofill.credentials

import org.junit.Assert.assertEquals
import org.junit.Test

class TransactionPreviewClientDataTest {
    @Test
    fun matchesTheBytesBrowsersHash() {
        val base = """{"type":"webauthn.get","challenge":"q83vEjRWeJA","origin":"https://subscriptions.akita.community""""
        assertEquals(
            listOf(
                // Chrome and Firefox
                """$base,"crossOrigin":false}""",
                // Safari
                """$base}""",
                // Chrome, about one request in five
                """$base,"crossOrigin":false,"other_keys_can_be_added_here":"do not compare clientDataJSON against a template. See https://goo.gl/yabPex"}""",
            ),
            TransactionPreviewClientData.candidates("q83vEjRWeJA", "https://subscriptions.akita.community")
                .map { it.toString(Charsets.UTF_8) },
        )
    }

    @Test
    fun escapesValuesThatWouldBreakOutOfTheString() {
        val first = TransactionPreviewClientData.candidates("a\"b\\c\n", "https://x")
            .first().toString(Charsets.UTF_8)
        assertEquals(
            """{"type":"webauthn.get","challenge":"a\"b\\c\u000a","origin":"https://x","crossOrigin":false}""",
            first,
        )
    }
}
