// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.net.InetAddress
import java.net.URI
import java.util.Base64
import java.util.concurrent.TimeUnit

enum class MikakiIntakeErrorReason(val message: String) {
    INVALID_ISSUER_ORIGIN("Invalid Mikaki issuer origin"),
    INVALID_EVIDENCE("Invalid passport evidence payload"),
    PAYLOAD_TOO_LARGE("Intake request payload exceeds size limit"),
    RATE_LIMITED("Mikaki intake rate limited"),
    VERIFICATION_FAILED("Mikaki passport verification failed"),
    FEATURE_UNAVAILABLE("Mikaki passport intake feature unavailable"),
    SERVICE_UNAVAILABLE("Mikaki intake service unavailable"),
    UNEXPECTED_STATUS("Mikaki intake returned unexpected status"),
    INVALID_RESPONSE("Invalid Mikaki intake response"),
    TRANSPORT("Mikaki intake transport failed"),
}

/**
 * Zero-PII exception raised by [MikakiIntakeClient].
 * Never carries evidence bytes, transaction IDs, approval URLs, or server response bodies.
 */
class MikakiIntakeException(
    val reason: MikakiIntakeErrorReason,
    val httpStatus: Int? = null,
) : Exception(
    if (httpStatus != null) "${reason.message} ($httpStatus)" else reason.message,
)

data class MikakiPassportLinkOnlyResponse(
    val transactionId: String,
    val approvalUrl: String,
    val expiresIn: Long,
    val checkedDataGroups: List<Int>,
)

object MikakiIntakeContract {
    const val DEFAULT_MIKAKI_ISSUER_ORIGIN = "https://auth.mikaki.org"
    const val MIKAKI_LINK_COMPLETION_HOST = "send.sorane.dev"
    const val MIKAKI_LINK_COMPLETION_PATH = "/identity/complete"
    const val MIKAKI_LINK_COMPLETION_URL = "https://send.sorane.dev/identity/complete"
    const val MIKAKI_PASSPORT_INTAKE_PATH = "/identity/passport/intake"
    const val MIKAKI_PASSPORT_APPROVE_PATH = "/identity/passport/approve"
    const val DG1_BYTES = 93
    const val MAX_SOD_BYTES = 8192
    const val MAX_DG11_BYTES = 4096
    const val MAX_REQUEST_BYTES = 32 * 1024
    const val MAX_RESPONSE_BYTES = 8192

    private val jsonParser = Json { isLenient = false }
    private val b64Encoder = Base64.getUrlEncoder().withoutPadding()
    private val b64Decoder = Base64.getUrlDecoder()
    private val requestKeys = setOf("evidence", "mode")
    private val evidenceKeys = setOf("dg1", "sod", "dg11")
    private val responseKeys = setOf(
        "transaction_id",
        "mode",
        "approval_url",
        "expires_in",
        "checked_data_groups",
    )

    private fun isValidId(value: String): Boolean =
        value.length == 43 && value.all {
            it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_'
        }

    private fun isIpLiteral(host: String): Boolean {
        val clean = host.trim('[', ']')
        if (clean.contains(':')) return true
        val parts = clean.split('.')
        if (parts.size == 4 && parts.all { p -> p.toIntOrNull()?.let { it in 0..255 } == true }) {
            return true
        }
        return false
    }

    private fun decodeCanonicalBase64Url(raw: String, maxBytes: Int): ByteArray {
        if (raw.isEmpty() || raw.any { !(it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_') }) {
            throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_EVIDENCE)
        }
        val decoded = try {
            b64Decoder.decode(raw)
        } catch (_: IllegalArgumentException) {
            throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_EVIDENCE)
        }
        if (decoded.isEmpty() || decoded.size > maxBytes) {
            decoded.fill(0)
            throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_EVIDENCE)
        }
        if (b64Encoder.encodeToString(decoded) != raw) {
            decoded.fill(0)
            throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_EVIDENCE)
        }
        return decoded
    }

    fun validateIssuerOrigin(raw: String): String {
        if (raw.isEmpty() || raw.length > 256 || raw.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7f }) {
            throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_ISSUER_ORIGIN)
        }
        val uri = try {
            URI(raw)
        } catch (_: Exception) {
            throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_ISSUER_ORIGIN)
        }
        if (!uri.scheme.equals("https", ignoreCase = false) ||
            uri.rawUserInfo != null ||
            uri.port != -1 ||
            uri.rawQuery != null ||
            uri.rawFragment != null ||
            (uri.rawPath != "" && uri.rawPath != "/")
        ) {
            throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_ISSUER_ORIGIN)
        }
        val host = uri.host ?: throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_ISSUER_ORIGIN)
        val lower = host.lowercase()
        if (host != lower ||
            isIpLiteral(lower) ||
            !lower.contains('.') ||
            SsrfGuard.isBlockedHostname(lower)
        ) {
            throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_ISSUER_ORIGIN)
        }
        return "https://$lower"
    }

    /** Validates an issuer origin and enforces strict host separation from `send.sorane.dev`. */
    fun validateExternalIssuerOrigin(raw: String): String {
        val origin = validateIssuerOrigin(raw)
        if (URI(origin).host.lowercase() == MIKAKI_LINK_COMPLETION_HOST) {
            throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_ISSUER_ORIGIN)
        }
        return origin
    }

    /** Matches only the exact stateless App Link completion cue. */
    fun isMikakiLinkCompletionUrl(raw: String): Boolean = raw == MIKAKI_LINK_COMPLETION_URL

    /**
     * Validates a `POST /identity/passport/intake` JSON body in `link_only` mode.
     * Returns `true` if optional `dg11` is present.
     */
    fun validateRequestJson(raw: String): Boolean {
        val rawBytes = raw.toByteArray(Charsets.UTF_8)
        try {
            if (rawBytes.isEmpty()) {
                throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_EVIDENCE)
            }
            if (rawBytes.size > MAX_REQUEST_BYTES) {
                throw MikakiIntakeException(MikakiIntakeErrorReason.PAYLOAD_TOO_LARGE)
            }
        } finally {
            rawBytes.fill(0)
        }

        val root = try {
            jsonParser.parseToJsonElement(raw) as? JsonObject
        } catch (_: Exception) {
            null
        } ?: throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_EVIDENCE)

        if (root.keys != requestKeys) {
            throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_EVIDENCE)
        }
        val mode = (root["mode"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_EVIDENCE)
        if (mode != "link_only") {
            throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_EVIDENCE)
        }
        val evidence = root["evidence"] as? JsonObject
            ?: throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_EVIDENCE)
        if (!evidenceKeys.containsAll(evidence.keys) || !evidence.containsKey("dg1") || !evidence.containsKey("sod")) {
            throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_EVIDENCE)
        }
        val dg1Raw = (evidence["dg1"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_EVIDENCE)
        val sodRaw = (evidence["sod"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_EVIDENCE)

        val dg1 = decodeCanonicalBase64Url(dg1Raw, DG1_BYTES)
        val dg1Size = dg1.size
        dg1.fill(0)
        if (dg1Size != DG1_BYTES) {
            throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_EVIDENCE)
        }
        decodeCanonicalBase64Url(sodRaw, MAX_SOD_BYTES).fill(0)

        val dg11Elem = evidence["dg11"] ?: return false
        val dg11Raw = (dg11Elem as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_EVIDENCE)
        decodeCanonicalBase64Url(dg11Raw, MAX_DG11_BYTES).fill(0)
        return true
    }

    fun parseAndValidateResponse(
        origin: String,
        rawBody: ByteArray,
        hasDg11: Boolean,
    ): MikakiPassportLinkOnlyResponse {
        if (rawBody.isEmpty() || rawBody.size > MAX_RESPONSE_BYTES) {
            throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_RESPONSE)
        }
        val root = try {
            jsonParser.parseToJsonElement(rawBody.toString(Charsets.UTF_8)) as? JsonObject
        } catch (_: Exception) {
            null
        } ?: throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_RESPONSE)

        if (root.keys != responseKeys) {
            throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_RESPONSE)
        }
        val txId = (root["transaction_id"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_RESPONSE)
        val mode = (root["mode"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_RESPONSE)
        val approvalUrl = (root["approval_url"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_RESPONSE)
        val expiresPrim = root["expires_in"] as? JsonPrimitive
            ?: throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_RESPONSE)
        if (expiresPrim.isString) {
            throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_RESPONSE)
        }
        val expiresIn = expiresPrim.longOrNull
            ?: throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_RESPONSE)
        val groupsArr = root["checked_data_groups"] as? JsonArray
            ?: throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_RESPONSE)
        val groups = groupsArr.map { elem ->
            val prim = elem as? JsonPrimitive
                ?: throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_RESPONSE)
            if (prim.isString) {
                throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_RESPONSE)
            }
            val n = prim.longOrNull
                ?: throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_RESPONSE)
            if (n !in 1..16) {
                throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_RESPONSE)
            }
            n.toInt()
        }

        if (mode != "link_only" ||
            !isValidId(txId) ||
            expiresIn !in 1..600 ||
            (groups != listOf(1) && groups != listOf(1, 11)) ||
            (!hasDg11 && groups != listOf(1))
        ) {
            throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_RESPONSE)
        }
        val expectedUrl = "$origin$MIKAKI_PASSPORT_APPROVE_PATH?tx=$txId"
        if (approvalUrl != expectedUrl) {
            throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_RESPONSE)
        }
        return MikakiPassportLinkOnlyResponse(
            transactionId = txId,
            approvalUrl = approvalUrl,
            expiresIn = expiresIn,
            checkedDataGroups = groups,
        )
    }
}

class MikakiIntakeClient internal constructor(
    private val origin: String,
    private val http: OkHttpClient,
    validateProductionOrigin: Boolean,
) {
    private val intakeUrl: String

    init {
        val checkedOrigin = if (validateProductionOrigin) {
            MikakiIntakeContract.validateIssuerOrigin(origin)
        } else {
            origin.trimEnd('/')
        }
        intakeUrl = "$checkedOrigin${MikakiIntakeContract.MIKAKI_PASSPORT_INTAKE_PATH}"
    }

    constructor(issuerOrigin: String) : this(
        origin = MikakiIntakeContract.validateIssuerOrigin(issuerOrigin),
        http = OkHttpClient.Builder()
            .dns(SsrfGuard.createSafeDns())
            .followRedirects(false)
            .followSslRedirects(false)
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(15, TimeUnit.SECONDS)
            .writeTimeout(15, TimeUnit.SECONDS)
            .build(),
        validateProductionOrigin = true,
    )

    companion object {
        private val JSON_MEDIA_TYPE = "application/json".toMediaType()

        internal fun forLocalTest(issuerOrigin: String, http: OkHttpClient): MikakiIntakeClient =
            MikakiIntakeClient(issuerOrigin.trimEnd('/'), http, validateProductionOrigin = false)
    }

    suspend fun submitPassportLinkOnly(requestJson: String): MikakiPassportLinkOnlyResponse =
        withContext(Dispatchers.IO) {
            val hasDg11 = MikakiIntakeContract.validateRequestJson(requestJson)
            val bodyBytes = requestJson.toByteArray(Charsets.UTF_8)
            val response = try {
                val request = Request.Builder()
                    .url(intakeUrl)
                    .post(bodyBytes.toRequestBody(JSON_MEDIA_TYPE))
                    .header("Content-Type", "application/json")
                    .build()
                http.newCall(request).execute()
            } catch (_: IOException) {
                throw MikakiIntakeException(MikakiIntakeErrorReason.TRANSPORT)
            } finally {
                bodyBytes.fill(0)
            }

            response.use { res ->
                when (res.code) {
                    200 -> {}
                    400 -> throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_EVIDENCE, 400)
                    404 -> throw MikakiIntakeException(MikakiIntakeErrorReason.FEATURE_UNAVAILABLE, 404)
                    422 -> throw MikakiIntakeException(MikakiIntakeErrorReason.VERIFICATION_FAILED, 422)
                    429 -> throw MikakiIntakeException(MikakiIntakeErrorReason.RATE_LIMITED, 429)
                    503 -> throw MikakiIntakeException(MikakiIntakeErrorReason.SERVICE_UNAVAILABLE, 503)
                    else -> throw MikakiIntakeException(MikakiIntakeErrorReason.UNEXPECTED_STATUS, res.code)
                }
                val stream = res.body.byteStream()
                val buf = ByteArray(MikakiIntakeContract.MAX_RESPONSE_BYTES + 1)
                var total = 0
                try {
                    while (true) {
                        val read = stream.read(buf, total, buf.size - total)
                        if (read <= 0) break
                        total += read
                        if (total > MikakiIntakeContract.MAX_RESPONSE_BYTES) {
                            throw MikakiIntakeException(MikakiIntakeErrorReason.INVALID_RESPONSE)
                        }
                    }
                    MikakiIntakeContract.parseAndValidateResponse(
                        origin = origin,
                        rawBody = buf.copyOf(total),
                        hasDg11 = hasDg11,
                    )
                } catch (_: IOException) {
                    throw MikakiIntakeException(MikakiIntakeErrorReason.TRANSPORT)
                } finally {
                    buf.fill(0)
                }
            }
        }
}
