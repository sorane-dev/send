package dev.sorane.send

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import uniffi.send_crypto_ffi.EphemeralJweKeyPair
import uniffi.send_crypto_ffi.VerifiedMdocInfo
import uniffi.send_crypto_ffi.buildOid4vpMdocTranscript
import uniffi.send_crypto_ffi.decryptOid4vpJwe
import uniffi.send_crypto_ffi.generateEphemeralJweKey
import uniffi.send_crypto_ffi.verifyMdocDeviceResponse
import java.util.Base64

@Serializable
data class Oid4vpRequestPayload(
    val protocol: String = "openid4vp-v1-unsigned",
    val nonce: String,
    val clientId: String,
    val dcqlQueryJson: String,
    val signedRequestJwt: String? = null,
    val ephemeralPublicJwkJson: String? = null,
)

@Serializable
data class Oid4vpResponsePayload(
    val protocol: String,
    val credentialJson: String,
)

/**
 * Helpers for connecting Sorane Send E2E (`oid4vp.request` / `oid4vp.response`)
 * with Android Digital Credentials API (`GetDigitalCredentialOption`) and native mdoc verification.
 */
object Oid4vpDcApiBridge {
    private val json = Json { ignoreUnknownKeys = true }

    fun createEphemeralJweKey(kid: String = "send-oid4vp-1"): EphemeralJweKeyPair =
        generateEphemeralJweKey(kid)

    /**
     * Builds the `requestJson` string expected by `androidx.credentials.GetDigitalCredentialOption`.
     */
    fun buildGetDigitalCredentialRequestJson(req: Oid4vpRequestPayload): String {
        val dataObj: JsonObject = if (req.signedRequestJwt != null) {
            buildJsonObject {
                put("request", req.signedRequestJwt)
            }
        } else {
            val dcqlEl = json.parseToJsonElement(req.dcqlQueryJson)
            buildJsonObject {
                put("client_id", req.clientId)
                put("nonce", req.nonce)
                put("response_type", "vp_token")
                put("response_mode", "dc_api")
                put("dcql_query", dcqlEl)
                if (req.ephemeralPublicJwkJson != null) {
                    val jwkEl = json.parseToJsonElement(req.ephemeralPublicJwkJson)
                    put(
                        "client_metadata",
                        buildJsonObject {
                            put(
                                "jwks",
                                buildJsonObject {
                                    put("keys", buildJsonArray { add(jwkEl) })
                                },
                            )
                        },
                    )
                }
            }
        }

        val wrapper = buildJsonObject {
            put(
                "requests",
                buildJsonArray {
                    add(
                        buildJsonObject {
                            put("protocol", req.protocol)
                            put("data", dataObj)
                        },
                    )
                },
            )
        }
        return json.encodeToString(wrapper)
    }

    /**
     * Extracts `(protocol, response_token_or_jwe)` from `DigitalCredential.credentialJson`.
     */
    fun parseCredentialJson(credentialJson: String): Pair<String, JsonObject> {
        val root = json.parseToJsonElement(credentialJson).jsonObject
        val protocol = root["protocol"]?.jsonPrimitive?.content ?: "openid4vp-v1-unsigned"
        val data = root["data"]?.jsonObject
            ?: throw SendException("DigitalCredential JSON missing 'data' object")
        return protocol to data
    }

    /**
     * Decrypts an encrypted OpenID4VP JWE response (if `jweKeyJson` is provided) or decodes
     * base64url `DeviceResponse` CBOR and verifies it natively via `send-crypto-ffi`.
     */
    fun verifyMdocFromDigitalCredential(
        credentialJson: String,
        jweKeyJson: String?,
        clientId: String,
        nonce: String,
        origin: String,
        issuerPublicJwkJson: String,
        queryId: String = "mdl",
    ): List<VerifiedMdocInfo> {
        val (_, data) = parseCredentialJson(credentialJson)
        val deviceResponseCbor: ByteArray = if (data.containsKey("response") && jweKeyJson != null) {
            val jwe = data["response"]!!.jsonPrimitive.content
            val decryptedBytes = decryptOid4vpJwe(jweKeyJson, jwe)
            // Decrypted JWE payload may be raw DeviceResponse CBOR or JSON `{"vp_token": ...}`
            val decryptedText = decryptedBytes.decodeToString()
            if (decryptedText.trimStart().startsWith("{")) {
                val inner = json.parseToJsonElement(decryptedText).jsonObject
                val vpToken = inner["vp_token"]?.jsonObject?.get(queryId)
                    ?.let { el -> el.toString() }
                val b64 = inner["vp_token"]?.jsonObject?.get(queryId)
                    ?.let { it as? kotlinx.serialization.json.JsonArray }
                    ?.firstOrNull()?.jsonPrimitive?.content
                    ?: vpToken
                    ?: throw SendException("Decrypted JWE missing vp_token")
                Base64.getUrlDecoder().decode(b64)
            } else {
                decryptedBytes
            }
        } else {
            val vpTokenObj = data["vp_token"]?.jsonObject
                ?: throw SendException("Missing vp_token in DigitalCredential data")
            val arr = vpTokenObj[queryId] as? kotlinx.serialization.json.JsonArray
                ?: throw SendException("Missing vp_token entry for query '$queryId'")
            val b64 = arr.firstOrNull()?.jsonPrimitive?.content
                ?: throw SendException("Empty vp_token array for query '$queryId'")
            Base64.getUrlDecoder().decode(b64)
        }

        val transcript = buildOid4vpMdocTranscript(
            clientId = clientId,
            nonce = nonce,
            jwkThumbprint = null,
            origin = origin,
        )
        return verifyMdocDeviceResponse(
            deviceResponseCbor = deviceResponseCbor,
            sessionTranscriptCbor = transcript,
            issuerPublicJwkJson = issuerPublicJwkJson,
        )
    }
}
