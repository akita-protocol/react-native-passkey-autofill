package co.algorand.passkeyautofill

import co.algorand.passkeyautofill.credentials.Credential
import co.algorand.passkeyautofill.credentials.SiteCredentialDerivation
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Akita site passkeys answer PRF from the site passkey's own handle, so the
 * wallet (akita-rn `@akta/accounts` sitePrf) and iOS compute the same output.
 * The vector is computed independently from the WebAuthn PRF formula.
 */
class PrfTest {
    private val root = ByteArray(32) { it.toByte() }
    private val siteSalt = MessageDigest.getInstance("SHA-256")
        .digest("akita/falcon-1024-site-prf-salt/v1".toByteArray(Charsets.UTF_8))

    private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

    @Test
    fun siteHandleRuleMatchesTheSharedVector() {
        val handle = SiteCredentialDerivation.handleForUserName("Akita Subscriptions")
        val credRandom = Prf.credRandom(root, "Subscriptions.Akita.Community", handle)
        assertEquals(
            "3faed542e0afe7d1c89ea28017813aa584d98fdb1130e1512dac8f07d816f871",
            hex(Prf.evaluate(credRandom, siteSalt, alreadyHashed = false)),
        )
    }

    @Test
    fun prfHandleWinsOverTheLegacyUserHandle() {
        val base = Credential(
            credentialId = "id", origin = "example.com", userHandle = "Legacy Name", userId = "dXNlcg",
            publicKey = "", privateKey = "", count = 0,
        )
        assertEquals("Legacy Name", base.prfDerivationHandle())
        assertEquals("akita subscriptions", base.copy(prfHandle = "akita subscriptions").prfDerivationHandle())
    }
}
