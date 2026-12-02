package dev.sorane.send

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import uniffi.send_crypto_ffi.DcqlClaimRecord
import uniffi.send_crypto_ffi.EphemeralJweKeyPair
import uniffi.send_crypto_ffi.StatutoryBasisRecord
import uniffi.send_crypto_ffi.VerifiedMdocInfo
import uniffi.send_crypto_ffi.VerifiedSessionResult
import uniffi.send_crypto_ffi.buildOid4vpMdocTranscript
import uniffi.send_crypto_ffi.buildStrictDcqlQuery
import uniffi.send_crypto_ffi.createOid4vpVerifierSessionJson
import uniffi.send_crypto_ffi.decryptOid4vpJwe
import uniffi.send_crypto_ffi.extractX5chainDer
import uniffi.send_crypto_ffi.generateEphemeralJweKey
import uniffi.send_crypto_ffi.validateOid4vpDcqlPolicy
import uniffi.send_crypto_ffi.verifyMdocDeviceResponseStrict
import uniffi.send_crypto_ffi.verifyOid4vpVerifierSessionResponse
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.format.DateTimeFormatter
import java.util.Base64

@Serializable
data class StatutoryBasisDto(
    val lawName: String,
    val provision: String,
    val purpose: String,
    val authorizedVerifierId: String,
) {
    internal fun toFfi(): StatutoryBasisRecord = StatutoryBasisRecord(
        lawName = lawName,
        provision = provision,
        purpose = purpose,
        authorizedVerifierId = authorizedVerifierId,
    )
}

@Serializable
data class DcqlClaimDto(
    val namespace: String,
    val claimName: String,
) {
    internal fun toFfi(): DcqlClaimRecord = DcqlClaimRecord(
        namespace = namespace,
        claimName = claimName,
    )
}

@Serializable
data class Oid4vpRequestPayload(
    val protocol: String = "openid4vp-v1-signed",
    val nonce: String,
    val clientId: String,
    val dcqlQueryJson: String,
    val signedRequestJwt: String? = null,
    val ephemeralPublicJwkJson: String? = null,
    val statutoryBasis: StatutoryBasisDto? = null,
)

@Serializable
data class Oid4vpResponsePayload(
    val protocol: String,
    val credentialJson: String,
)

/**
 * Helpers for connecting Sorane Send E2E (`oid4vp.request` / `oid4vp.response`)
 * with Android Digital Credentials API (`GetDigitalCredentialOption`) and Verifier-side
 * native `mdoc` + `x5chain` PKIX verification.
 */
object Oid4vpDcApiBridge {
    private val json = Json { ignoreUnknownKeys = true }

    fun createEphemeralJweKey(kid: String = "send-oid4vp-1"): EphemeralJweKeyPair =
        generateEphemeralJweKey(kid)

    /**
     * Builds a strict DCQL query enumerating only required claims (data minimization).
     * Individual Number (My Number) claims are rejected unless [statutoryBasis] is provided.
     */
    fun buildMinimalDcqlQuery(
        queryId: String,
        docType: String,
        claims: List<DcqlClaimDto>,
        statutoryBasis: StatutoryBasisDto? = null,
    ): String = buildStrictDcqlQuery(
        queryId = queryId,
        docType = docType,
        claims = claims.map { it.toFfi() },
        statutoryBasis = statutoryBasis?.toFfi(),
    )

    /**
     * Validates an incoming [Oid4vpRequestPayload] policy before invoking OS Credential Manager.
     * Rejects unsigned requests or missing [StatutoryBasisDto] if Individual Number is requested.
     */
    fun validateRequestPolicy(req: Oid4vpRequestPayload): List<DcqlClaimDto> {
        val isSigned = req.protocol == "openid4vp-v1-signed" && !req.signedRequestJwt.isNullOrBlank()
        val parsed = validateOid4vpDcqlPolicy(
            dcqlJson = req.dcqlQueryJson,
            isSignedRequest = isSigned,
            statutoryBasis = req.statutoryBasis?.toFfi(),
        )
        return parsed.map { DcqlClaimDto(it.namespace, it.claimName) }
    }

    /**
     * Creates a one-time Verifier session binding `expectedHolderDid`, `expectedOrigin`
     * (`android:apk-key-hash:...`), `allowedClaims`, and a cryptographic `bound_nonce`.
     */
    fun createVerifierSessionJson(
        sessionId: String,
        verifierDid: String,
        expectedHolderDid: String,
        expectedOrigin: String,
        clientId: String,
        saltHex: String,
        allowedClaims: List<DcqlClaimDto>,
        statutoryBasis: StatutoryBasisDto? = null,
        expiresAtSec: Long,
    ): String = createOid4vpVerifierSessionJson(
        sessionId = sessionId,
        verifierDid = verifierDid,
        expectedHolderDid = expectedHolderDid,
        expectedOrigin = expectedOrigin,
        clientId = clientId,
        saltHex = saltHex,
        allowedClaims = allowedClaims.map { it.toFfi() },
        statutoryBasis = statutoryBasis?.toFfi(),
        expiresAt = expiresAtSec.toULong(),
    )

    /**
     * Builds the `requestJson` string expected by `androidx.credentials.GetDigitalCredentialOption`.
     */
    fun buildGetDigitalCredentialRequestJson(req: Oid4vpRequestPayload): String {
        validateRequestPolicy(req)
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
     * Extracts `(protocol, data)` from `DigitalCredential.credentialJson`.
     */
    fun parseCredentialJson(credentialJson: String): Pair<String, JsonObject> {
        val root = json.parseToJsonElement(credentialJson).jsonObject
        val protocol = root["protocol"]?.jsonPrimitive?.content ?: "openid4vp-v1-unsigned"
        val data = root["data"]?.jsonObject
            ?: throw SendException("DigitalCredential JSON missing 'data' object")
        return protocol to data
    }

    fun extractDeviceResponseCbor(
        credentialJson: String,
        jweKeyJson: String?,
        queryId: String = "mdl",
    ): ByteArray {
        val (_, data) = parseCredentialJson(credentialJson)
        return if (data.containsKey("response") && jweKeyJson != null) {
            val jwe = data["response"]!!.jsonPrimitive.content
            val decryptedBytes = decryptOid4vpJwe(jweKeyJson, jwe)
            val decryptedText = decryptedBytes.decodeToString()
            if (decryptedText.trimStart().startsWith("{")) {
                val inner = json.parseToJsonElement(decryptedText).jsonObject
                val arr = inner["vp_token"]?.jsonObject?.get(queryId) as? JsonArray
                    ?: throw SendException("Decrypted JWE missing vp_token['$queryId']")
                val b64 = arr.firstOrNull()?.jsonPrimitive?.content
                    ?: throw SendException("Empty vp_token array")
                Base64.getUrlDecoder().decode(b64)
            } else {
                decryptedBytes
            }
        } else {
            val vpTokenObj = data["vp_token"]?.jsonObject
                ?: throw SendException("Missing vp_token in DigitalCredential data")
            val arr = vpTokenObj[queryId] as? JsonArray
                ?: throw SendException("Missing vp_token entry for query '$queryId'")
            val b64 = arr.firstOrNull()?.jsonPrimitive?.content
                ?: throw SendException("Empty vp_token array for query '$queryId'")
            Base64.getUrlDecoder().decode(b64)
        }
    }

    /**
     * Full Verifier-side verification:
     * 1. Decrypts JWE (if encrypted) into `DeviceResponse` CBOR.
     * 2. Extracts `x5chain` and validates PKIX chain against [trustedIacaRoots].
     * 3. Consumes one-time [sessionJson] verifying `actualSenderDid == expectedHolderDid`,
     *    `expectedOrigin`, `bound_nonce`, `DeviceAuth`, `validityInfo`, and `allowedClaims`.
     */
    fun verifySessionResponseWithIacaRoots(
        sessionJson: String,
        actualSenderDid: String,
        credentialJson: String,
        jweKeyJson: String?,
        trustedIacaRoots: List<X509Certificate>,
        queryId: String = "mdl",
        nowEpochSec: Long = Instant.now().epochSecond,
        nowRfc3339: String = DateTimeFormatter.ISO_INSTANT.format(Instant.now()),
    ): VerifiedSessionResult {
        val cbor = extractDeviceResponseCbor(credentialJson, jweKeyJson, queryId)
        val chains = extractX5chainDer(cbor)
        val firstChain = chains.firstOrNull()
            ?: throw SendException("No mdoc document present in DeviceResponse")
        val verifiedLeafJwk = X5ChainVerifier.verifyAndExtractLeafP256Jwk(
            certChainDer = firstChain,
            trustedIacaRoots = trustedIacaRoots,
        )
        return verifyOid4vpVerifierSessionResponse(
            sessionJson = sessionJson,
            actualSenderDid = actualSenderDid,
            deviceResponseCbor = cbor,
            issuerPublicJwkJson = verifiedLeafJwk,
            nowSec = nowEpochSec.toULong(),
            nowRfc3339 = nowRfc3339,
        )
    }

    fun verifyMdocFromDigitalCredential(
        credentialJson: String,
        jweKeyJson: String?,
        clientId: String,
        nonce: String,
        origin: String,
        issuerPublicJwkJson: String,
        queryId: String = "mdl",
        nowRfc3339: String? = null,
        allowedClaims: List<DcqlClaimDto>? = null,
    ): List<VerifiedMdocInfo> {
        val deviceResponseCbor = extractDeviceResponseCbor(credentialJson, jweKeyJson, queryId)
        val transcript = buildOid4vpMdocTranscript(
            clientId = clientId,
            nonce = nonce,
            jwkThumbprint = null,
            origin = origin,
        )
        return verifyMdocDeviceResponseStrict(
            deviceResponseCbor = deviceResponseCbor,
            sessionTranscriptCbor = transcript,
            issuerPublicJwkJson = issuerPublicJwkJson,
            nowRfc3339 = nowRfc3339,
            allowedClaims = allowedClaims?.map { it.toFfi() },
        )
    }
}
