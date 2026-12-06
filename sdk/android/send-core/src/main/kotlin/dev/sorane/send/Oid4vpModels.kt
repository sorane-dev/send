package dev.sorane.send

import kotlinx.serialization.SerialName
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
import uniffi.send_crypto_ffi.VerifiedOid4vpRequestJwtRecord
import uniffi.send_crypto_ffi.VerifiedSessionResult
import uniffi.send_crypto_ffi.buildOid4vpMdocTranscript
import uniffi.send_crypto_ffi.buildStrictDcqlQuery
import uniffi.send_crypto_ffi.computeJwkThumbprintSha256
import uniffi.send_crypto_ffi.createOid4vpVerifierSessionJson
import uniffi.send_crypto_ffi.decryptOid4vpJwe
import uniffi.send_crypto_ffi.extractX5chainDer
import uniffi.send_crypto_ffi.generateEphemeralJweKey
import uniffi.send_crypto_ffi.signOid4vpRequestJwtFfi
import uniffi.send_crypto_ffi.validateOid4vpDcqlPolicy
import uniffi.send_crypto_ffi.verifyMdocDeviceResponseStrict
import uniffi.send_crypto_ffi.verifyOid4vpRequestJwtFfi
import uniffi.send_crypto_ffi.verifyOid4vpVerifierSessionResponseWithEncryption
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.format.DateTimeFormatter
import java.util.Base64

@Serializable
data class StatutoryBasisDto(
    @SerialName("law_name") val lawName: String,
    val provision: String,
    val purpose: String,
    @SerialName("authorized_verifier_id") val authorizedVerifierId: String,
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
    @SerialName("claim_name") val claimName: String,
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
    @SerialName("client_id") val clientId: String,
    @SerialName("dcql_query_json") val dcqlQueryJson: String,
    @SerialName("signed_request_jwt") val signedRequestJwt: String? = null,
    @SerialName("ephemeral_public_jwk_json") val ephemeralPublicJwkJson: String? = null,
    @SerialName("statutory_basis") val statutoryBasis: StatutoryBasisDto? = null,
)

@Serializable
data class Oid4vpResponsePayload(
    val protocol: String,
    @SerialName("credential_json") val credentialJson: String,
)

/**
 * Helpers for connecting soraneSend E2E (`oid4vp.request` / `oid4vp.response`)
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
     * Cryptographically verifies an OpenID4VP 1.0 JAR (`oauth-authz-req+jwt`) via Rust FFI.
     */
    fun verifyRequestJwt(
        jwt: String,
        expectedSignerJwkJson: String? = null,
        expectedClientId: String? = null,
        expectedAud: String? = null,
        expectedNonce: String? = null,
        nowSec: Long? = Instant.now().epochSecond,
    ): VerifiedOid4vpRequestJwtRecord = verifyOid4vpRequestJwtFfi(
        jwt = jwt,
        expectedSignerJwkJson = expectedSignerJwkJson,
        expectedClientId = expectedClientId,
        expectedAud = expectedAud,
        expectedNonce = expectedNonce,
        nowSec = nowSec?.toULong(),
    )

    /**
     * Validates an incoming [Oid4vpRequestPayload] policy before invoking OS Credential Manager.
     * When `protocol == "openid4vp-v1-signed"`, cryptographically verifies [Oid4vpRequestPayload.signedRequestJwt]
     * and enforces equality between inner JAR and outer `dcqlQueryJson` / `statutoryBasis`.
     */
    fun validateRequestPolicy(
        req: Oid4vpRequestPayload,
        expectedSignerJwkJson: String? = null,
        nowSec: Long? = Instant.now().epochSecond,
    ): List<DcqlClaimDto> {
        val isSigned = req.protocol == "openid4vp-v1-signed"
        val effectiveDcqlJson: String
        val effectiveStatutoryBasis: StatutoryBasisRecord?
        if (isSigned) {
            val jar = req.signedRequestJwt?.takeIf { it.isNotBlank() }
                ?: throw IllegalArgumentException("signed OID4VP request requires non-empty signed_request_jwt")
            val verified = verifyRequestJwt(
                jwt = jar,
                expectedSignerJwkJson = expectedSignerJwkJson,
                expectedClientId = req.clientId,
                expectedAud = null,
                expectedNonce = req.nonce,
                nowSec = nowSec,
            )
            if (json.parseToJsonElement(verified.dcqlQueryJson) != json.parseToJsonElement(req.dcqlQueryJson)) {
                throw IllegalArgumentException("signed_request_jwt dcql_query does not match outer dcql_query_json")
            }
            val outerBasis = req.statutoryBasis?.toFfi()
            if (verified.statutoryBasis != outerBasis) {
                throw IllegalArgumentException("signed_request_jwt statutory_basis does not match outer statutory_basis")
            }
            effectiveDcqlJson = verified.dcqlQueryJson
            effectiveStatutoryBasis = verified.statutoryBasis
        } else {
            effectiveDcqlJson = req.dcqlQueryJson
            effectiveStatutoryBasis = req.statutoryBasis?.toFfi()
        }
        val parsed = validateOid4vpDcqlPolicy(
            dcqlJson = effectiveDcqlJson,
            isSignedRequest = isSigned,
            statutoryBasis = effectiveStatutoryBasis,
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

    fun computeJwkThumbprint(publicJwkJson: String): String =
        computeJwkThumbprintSha256(publicJwkJson)

    fun signRequestJwt(
        identity: SendIdentity,
        clientId: String,
        nonce: String,
        dcqlQueryJson: String,
        ephemeralPublicJwkJson: String,
        statutoryBasis: StatutoryBasisDto? = null,
        iat: Long = Instant.now().epochSecond,
        exp: Long = Instant.now().epochSecond + 300L,
    ): String = signOid4vpRequestJwtFfi(
        identityJson = identity.identityJson,
        clientId = clientId,
        nonce = nonce,
        dcqlQueryJson = dcqlQueryJson,
        ephemeralPublicJwkJson = ephemeralPublicJwkJson,
        statutoryBasis = statutoryBasis?.toFfi(),
        iat = iat.toULong(),
        exp = exp.toULong(),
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
                put(
                    "client_metadata",
                    buildJsonObject {
                        if (req.ephemeralPublicJwkJson != null) {
                            val jwkEl = json.parseToJsonElement(req.ephemeralPublicJwkJson)
                            put(
                                "jwks",
                                buildJsonObject {
                                    put("keys", buildJsonArray { add(jwkEl) })
                                },
                            )
                        }
                        put(
                            "vp_formats_supported",
                            buildJsonObject {
                                put(
                                    "mso_mdoc",
                                    buildJsonObject {
                                        put("issuerauth_alg_values", buildJsonArray { add(kotlinx.serialization.json.JsonPrimitive(-7)) })
                                        put("deviceauth_alg_values", buildJsonArray { add(kotlinx.serialization.json.JsonPrimitive(-7)) })
                                    },
                                )
                            },
                        )
                    },
                )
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
    ): ByteArray = extractDeviceResponseCborWithEncryptionInfo(credentialJson, jweKeyJson, queryId).first

    private fun extractVpTokenEntry(vpTokenObj: JsonObject, queryId: String): ByteArray {
        val entry = vpTokenObj[queryId]
            ?: throw SendException("Missing vp_token entry for query '$queryId'")
        val b64 = when (entry) {
            is JsonArray -> entry.firstOrNull()?.jsonPrimitive?.content
                ?: throw SendException("Empty vp_token array for query '$queryId'")
            else -> entry.jsonPrimitive.content
        }
        return Base64.getUrlDecoder().decode(b64)
    }

    fun extractDeviceResponseCborWithEncryptionInfo(
        credentialJson: String,
        jweKeyJson: String?,
        queryId: String = "mdl",
    ): Pair<ByteArray, Boolean> {
        val (_, data) = parseCredentialJson(credentialJson)
        return if (data.containsKey("response") && jweKeyJson != null) {
            val jwe = data["response"]!!.jsonPrimitive.content
            val decryptedBytes = decryptOid4vpJwe(jweKeyJson, jwe)
            val decryptedText = decryptedBytes.decodeToString()
            val cbor = if (decryptedText.trimStart().startsWith("{")) {
                val inner = json.parseToJsonElement(decryptedText).jsonObject
                val vpTokenObj = inner["vp_token"]?.jsonObject
                    ?: throw SendException("Decrypted JWE missing vp_token")
                extractVpTokenEntry(vpTokenObj, queryId)
            } else {
                decryptedBytes
            }
            cbor to true
        } else {
            val vpTokenObj = data["vp_token"]?.jsonObject
                ?: throw SendException("Missing vp_token in DigitalCredential data")
            extractVpTokenEntry(vpTokenObj, queryId) to false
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
        val (cbor, isEncrypted) = extractDeviceResponseCborWithEncryptionInfo(credentialJson, jweKeyJson, queryId)
        val chains = extractX5chainDer(cbor)
        if (chains.isEmpty()) {
            throw SendException("No mdoc document present in DeviceResponse")
        }
        val verifiedLeafJwks = chains.map { chain ->
            X5ChainVerifier.verifyAndExtractLeafP256Jwk(
                certChainDer = chain,
                trustedIacaRoots = trustedIacaRoots,
            )
        }
        val verifiedLeafJwk = verifiedLeafJwks.first()
        if (verifiedLeafJwks.drop(1).any { it != verifiedLeafJwk }) {
            throw SendException(
                "Multi-document DeviceResponse contains mismatched issuer DS keys across documents"
            )
        }
        return verifyOid4vpVerifierSessionResponseWithEncryption(
            sessionJson = sessionJson,
            actualSenderDid = actualSenderDid,
            deviceResponseCbor = cbor,
            issuerPublicJwkJson = verifiedLeafJwk,
            nowSec = nowEpochSec.toULong(),
            nowRfc3339 = nowRfc3339,
            isJweEncrypted = isEncrypted,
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
        jwkThumbprint: String? = null,
    ): List<VerifiedMdocInfo> {
        val deviceResponseCbor = extractDeviceResponseCbor(credentialJson, jweKeyJson, queryId)
        val transcript = buildOid4vpMdocTranscript(
            clientId = clientId,
            nonce = nonce,
            jwkThumbprint = jwkThumbprint,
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
