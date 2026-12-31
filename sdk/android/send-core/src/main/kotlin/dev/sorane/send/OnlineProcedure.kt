// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.*
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import uniffi.send_crypto_ffi.SealedEnvelope
import uniffi.send_crypto_ffi.sealProcedureResponseWithForm
import uniffi.send_crypto_ffi.verifyProcedureForm
import java.net.URI
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.time.LocalDate
import java.util.Base64

private const val sendHost = "send.sorane.dev"
private const val relay = "https://$sendHost/api/delivery/v1"

/** Only the signed Send online form route is eligible to request Wallet or SIM input. */
fun onlineProcedureId(url: String): String? = runCatching {
    val uri = URI(url.trim())
    val id = uri.rawFragment.orEmpty()
    if (uri.scheme == "https" && uri.rawAuthority == sendHost && uri.rawPath == "/app/form/" &&
        uri.rawQuery == null && id.matches(Regex("[A-Za-z0-9_-]{86}")) &&
        base64(decode(id)) == id
    ) id else null
}.getOrNull()

data class ProcedureQuestion(
    val id: String,
    val label: String,
    val type: String,
    val required: Boolean,
    val help: String?,
    val inputHint: String?,
    val options: List<String>,
    val fromIdClaim: String? = null,
) {
    fun validate(value: JsonElement?): JsonElement? {
        val answer = when (type) {
            "text", "textarea" -> (value as? JsonPrimitive)?.takeIf { it.isString }
                ?.content?.trim()?.takeIf { it.isNotEmpty() && it.length <= 2048 }?.let(::JsonPrimitive)
            "date" -> (value as? JsonPrimitive)?.takeIf { it.isString }?.let {
                if (runCatching { LocalDate.parse(it.content) }.getOrNull() != null &&
                    it.content.matches(Regex("[0-9]{4}-[0-9]{2}-[0-9]{2}"))
                ) it else null
            }
            "number" -> (value as? JsonPrimitive)?.content?.let { raw ->
                raw.toLongOrNull()?.let(::JsonPrimitive)
                    ?: raw.toDoubleOrNull()?.takeIf { it.isFinite() }?.let(::JsonPrimitive)
            }
            "boolean" -> (value as? JsonPrimitive)?.takeUnless { it.isString }
                ?.booleanOrNull?.let(::JsonPrimitive)
            "select" -> (value as? JsonPrimitive)?.takeIf { it.isString && it.content in options }
            "multiselect" -> (value as? JsonArray)?.takeIf { array ->
                array.isNotEmpty() && array.distinct().size == array.size &&
                    array.all { it is JsonPrimitive && it.isString && it.content in options }
            }
            else -> null
        }
        val blank = value == null || value == JsonArray(emptyList()) ||
            (value is JsonPrimitive && value.isString && value.content.isBlank())
        require(answer != null || (!required && blank)) { "「$label」の回答を確認してください。" }
        return answer
    }
}

data class ProcedureFaq(val question: String, val answer: String)

class OpenOnlineProcedure internal constructor(
    val title: String,
    val version: String,
    val organizerCode: String,
    val guidance: Map<String, String>,
    val faq: List<ProcedureFaq>,
    val questions: List<ProcedureQuestion>,
    internal val owner: String,
    internal val formDigest: String,
    internal val rosterId: String,
    internal val manifest: String,
    internal val verifiedFormJson: String,
) {
    fun normalize(answers: Map<String, JsonElement>): JsonObject = buildJsonObject {
        for (question in questions) {
            question.validate(answers[question.id])?.let { put(question.id, it) }
        }
    }
}

class OnlineProcedureClient(
    httpClient: OkHttpClient = OkHttpClient(),
    private val relayBase: String = relay,
) {
    private val baseUrl = relayBase.trimEnd('/')
    private val http = httpClient.newBuilder().followRedirects(false).followSslRedirects(false).build()
    private val sendClient = SendClient(baseUrl, http)

    suspend fun open(id: String): OpenOnlineProcedure = open(id, expectedOwnerHash = null)

    suspend fun open(id: String, expectedOwnerHash: String?): OpenOnlineProcedure = withContext(Dispatchers.IO) {
        require(onlineProcedureId("https://$sendHost/app/form/#$id") == id)
        val link = decode(id)
        val owner = link.copyOfRange(0, 32).toHex()
        require(expectedOwnerHash == null || owner == expectedOwnerHash) {
            "フォーム発行者がポータルで委任された担当課と一致しません。"
        }
        val record = requestJson(Request.Builder().url("$baseUrl/forms/$id").build(), 70 * 1024)
        val did = record.string("did")
        val token = record.string("token")
        require(token.length <= 64 * 1024 && token.toByteArray().sha256().contentEquals(link.copyOfRange(32, 64)))
        require(SendIdentity.keyHashFromDid(did) == owner)
        parseVerifiedForm(token, did, owner)
    }

    suspend fun openInline(token: String, expectedDid: String): OpenOnlineProcedure = withContext(Dispatchers.IO) {
        require(token.length <= 64 * 1024)
        val owner = SendIdentity.keyHashFromDid(expectedDid)
        parseVerifiedForm(token, expectedDid, owner)
    }

    private suspend fun parseVerifiedForm(token: String, did: String, owner: String): OpenOnlineProcedure {
        val payload = verifyProcedureForm(token, did)
        val form = Json.parseToJsonElement(payload).jsonObject
        require(form.string("schema") == "sorane.spot.form.v2" &&
            form.string("receiverDid") == did && form.string("relay") == baseUrl)
        val expiry = form["expiresAt"]?.jsonPrimitive?.long
        require(expiry == null || Instant.now().epochSecond <= expiry) { "このフォームの有効期限が切れています。" }
        val fields = form.getValue("fields").jsonArray
        require(fields.size in 1..24)
        val questions = fields.map { item ->
            val f = item.jsonObject
            val type = f.string("type")
            require(type in setOf("text", "textarea", "date", "number", "boolean", "select", "multiselect") &&
                f["sensitivity"]?.jsonPrimitive?.content != "restricted") {
                "このフォームの回答項目はアプリ版でまだ利用できません。"
            }
            ProcedureQuestion(
                id = f.string("id"),
                label = f.string("label"),
                type = type,
                required = f["required"]?.jsonPrimitive?.booleanOrNull == true,
                help = f["input_help"]?.jsonPrimitive?.content,
                inputHint = f["input_hint"]?.jsonPrimitive?.content?.takeIf { type == "text" },
                options = f["options"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty(),
                fromIdClaim = f["from_id_claim"]?.jsonPrimitive?.content?.takeIf { it.isNotBlank() },
            )
        }
        require(questions.map { it.id }.distinct().size == questions.size)
        val procedure = form.getValue("procedure").jsonObject
        val guide = procedure["guidance"]?.jsonObject.orEmpty()
        val manifest = sendClient.getManifestJson(owner)
        val manifestJson = Json.parseToJsonElement(manifest).jsonObject
        val route = manifestJson.getValue("relays").jsonArray.single().jsonObject
        require(manifestJson.string("subject_did") == did && route.string("url") == baseUrl &&
            route.string("provider") in setOf("cloudflare", "custom"))
        return OpenOnlineProcedure(
            title = form.string("title"),
            version = procedure.string("version"),
            organizerCode = "${owner.take(8)}-${owner.substring(8, 16)}".uppercase(),
            guidance = guide.filterKeys { it in setOf("overview", "purpose", "instructions", "documents", "deadline", "contact") }
                .mapValues { it.value.jsonPrimitive.content },
            faq = guide["faq"]?.jsonArray?.map {
                ProcedureFaq(it.jsonObject.string("question"), it.jsonObject.string("answer"))
            }.orEmpty(),
            questions = questions,
            owner = owner,
            // The issuer signs the compact canonical JSON used as the Web roster's form digest.
            formDigest = base64(payload.toByteArray().sha256()),
            rosterId = form.string("rosterId"),
            manifest = manifest,
            verifiedFormJson = payload,
        )
    }

    suspend fun seal(form: OpenOnlineProcedure, answers: JsonObject): SealedEnvelope =
        withContext(Dispatchers.Default) {
            val payload = form.normalize(answers).toString()
            require(payload.toByteArray().size <= 8192) { "回答が長すぎます。" }
            val entry = "ent_${base64(ByteArray(12).also(SecureRandom()::nextBytes))}"
            sealProcedureResponseWithForm(
                form.manifest,
                form.verifiedFormJson,
                form.formDigest,
                form.rosterId,
                entry,
                payload,
                Instant.now().epochSecond.toULong(),
            )
        }

    suspend fun submit(form: OpenOnlineProcedure, sealed: SealedEnvelope) = withContext(Dispatchers.IO) {
        val request = Request.Builder().url("$baseUrl/submit")
            .header("x-delivery-recipient-bucket", form.owner)
            .post(sealed.coseBytes.toRequestBody("application/cose".toMediaType()))
            .build()
        val response = requestJson(request, 16 * 1024)
        require(listOf("accepted", "duplicates").any { key ->
            response[key]?.jsonArray?.any { it.jsonPrimitive.content == sealed.envelopeId } == true
        })
    }

    private fun requestJson(request: Request, limit: Int): JsonObject =
        http.newCall(request).execute().use { result ->
            require(result.isSuccessful) { "受付に接続できませんでした（HTTP ${result.code}）。" }
            val source = requireNotNull(result.body).source()
            require(!source.request((limit + 1).toLong())) { "受付からの応答が長すぎます。" }
            Json.parseToJsonElement(source.readUtf8()).jsonObject
        }
}

private fun JsonObject.string(key: String): String = getValue(key).jsonPrimitive
    .also { require(it.isString) }.content
private fun ByteArray.sha256(): ByteArray = MessageDigest.getInstance("SHA-256").digest(this)
private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
private fun base64(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
private fun decode(value: String): ByteArray = Base64.getUrlDecoder().decode(value)
