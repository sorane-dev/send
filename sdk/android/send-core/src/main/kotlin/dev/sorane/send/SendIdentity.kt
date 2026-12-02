package dev.sorane.send

import uniffi.send_crypto_ffi.generateIdentityJson
import uniffi.send_crypto_ffi.inspectIdentity
import uniffi.send_crypto_ffi.keyHashFromDidStr

/**
 * Holds a Sorane Send identity (ES256 signing key + X-Wing PQC encryption key)
 * backed by serialized JSON managed via `send-crypto-ffi`.
 */
class SendIdentity private constructor(
    internal val identityJson: String,
    val did: String,
    val keyHash: String,
) {
    companion object {
        fun generate(): SendIdentity {
            val json = generateIdentityJson()
            val info = inspectIdentity(json)
            return SendIdentity(
                identityJson = json,
                did = info.did,
                keyHash = info.keyHash,
            )
        }

        fun fromJson(identityJson: String): SendIdentity {
            val info = inspectIdentity(identityJson)
            return SendIdentity(
                identityJson = identityJson,
                did = info.did,
                keyHash = info.keyHash,
            )
        }

        fun keyHashFromDid(did: String): String = keyHashFromDidStr(did)
    }

    fun exportJson(): String = identityJson
}
