package co.algorand.passkeyautofill.credentials

/**
 * The exact `clientDataJSON` bytes a browser hashes for a `webauthn.get`, used
 * to bind a transaction preview to the request being signed. The provider only
 * receives the hash, so every serialization a supported browser emits is listed.
 */
object TransactionPreviewClientData {
    /** Chromium appends this member to about one request in five. */
    private const val CHROMIUM_EXTRA_MEMBER =
        ",\"other_keys_can_be_added_here\":\"do not compare clientDataJSON against a template. " +
            "See https://goo.gl/yabPex\""

    fun candidates(challenge: String, origin: String): List<ByteArray> {
        val base = "{\"type\":\"webauthn.get\",\"challenge\":${jsonString(challenge)},\"origin\":${jsonString(origin)}"
        return listOf(
            "$base,\"crossOrigin\":false}",
            "$base}",
            "$base,\"crossOrigin\":false$CHROMIUM_EXTRA_MEMBER}",
        ).map { it.toByteArray(Charsets.UTF_8) }
    }

    /**
     * WebAuthn's CCDToString. Not `JSONObject.quote`: Android's writes `/` as
     * `\/`, which browsers never do and which changes the hash of every origin.
     */
    private fun jsonString(value: String): String = buildString {
        append('"')
        for (character in value) {
            when {
                character == '"' || character == '\\' -> append('\\').append(character)
                character < ' ' -> append("\\u%04x".format(character.code))
                else -> append(character)
            }
        }
        append('"')
    }
}
