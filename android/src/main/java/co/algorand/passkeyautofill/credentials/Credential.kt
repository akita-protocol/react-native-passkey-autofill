package co.algorand.passkeyautofill.credentials

data class Credential(
    val credentialId: String,
    val origin: String,
    val userHandle: String,
    val userId: String,
    val publicKey: String,
    /**
     * Base64 private material, or `""` when the credential was read without
     * it. Only `CredentialRepository.getCredential` fills this, for the one
     * credential the user selected; enumeration and metadata lookups leave it
     * empty, and a split-layout record never carries material at all (its key
     * is re-derived from the parent on demand).
     */
    val privateKey: String,
    val count: Int,
    val biometricIv: String? = null,
    /** The root record this credential's key was derived from, when known. */
    val parentKeyId: String? = null,
    /**
     * The derivation scheme this credential is pinned to for life
     * ([KeystoreRecords.SCHEME_PBKDF2_P256] or
     * [KeystoreRecords.SCHEME_BIP32_ED25519]).
     *
     * `null` on every credential created before the wallet exposed its
     * deterministic-P256 main key, and those all derive from the BIP32-Ed25519
     * root — re-deriving one against a different parent would produce a
     * different key and silently break the passkey the relying party already
     * trusts.
     */
    val derivationScheme: String? = null,
    /**
     * Which identity string this credential's material is derived from (see
     * [PasskeyDerivation]). Records written before the field existed read back as
     * [PasskeyDerivation.VERSION_LEGACY_LABEL], leaving their derivation
     * unchanged.
     */
    val derivationVersion: Int = PasskeyDerivation.VERSION_LEGACY_LABEL,
    /** Akita: whether an assertion must first show a native transaction preview. */
    val showTransactionRequests: Boolean = false,
    val previewApiBaseUrl: String? = null,
    val previewToken: String? = null,
    /**
     * Akita: the handle this credential's WebAuthn PRF secret is derived from,
     * the site passkey's own [SiteCredentialDerivation] handle. Set on every
     * credential created or restored from the wallet's HD root, so a site
     * passkey answers PRF the same on iOS, Android and every synced device.
     * `null` on older credentials, which keep deriving it from [userHandle] so
     * the PRF outputs a site already relies on do not change.
     */
    val prfHandle: String? = null,
) {
    /** Akita: the handle [Prf.credRandom] takes for this credential. */
    fun prfDerivationHandle(): String = prfHandle ?: userHandle

    /**
     * Akita: the closed preview policy of this record. Throws for a stored
     * tuple that is required but incomplete or invalid — callers treat that as
     * "cannot be used", never as "no preview".
     */
    fun transactionPreviewPolicy(): TransactionPreviewPolicy =
        if (showTransactionRequests) {
            TransactionPreviewPolicy.validatedRequired(previewApiBaseUrl ?: "", previewToken ?: "")
        } else {
            TransactionPreviewPolicy.Never
        }
}