package dev.sorane.send

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import uniffi.send_crypto_ffi.ChunkDecryptorSession
import uniffi.send_crypto_ffi.buildAndSignManifest
import uniffi.send_crypto_ffi.issueDeliveryReceipt
import uniffi.send_crypto_ffi.openEnvelope
import uniffi.send_crypto_ffi.sealEnvelope
import uniffi.send_crypto_ffi.signChallenge
import uniffi.send_crypto_ffi.verifyManifest
import uniffi.send_crypto_ffi.verifyWellKnownDescriptorJson
import java.security.SecureRandom
import java.time.Instant
import java.time.format.DateTimeFormatter
import java.util.Base64

class SendClient(
    relayBaseUrl: String,
    private val httpClient: OkHttpClient = OkHttpClient(),
) {
    val relayBase: String = relayBaseUrl.trimEnd('/')

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = false
        explicitNulls = false
    }

    private val secureRandom = SecureRandom()

    private fun nowSec(): Long = Instant.now().epochSecond

    private fun randomHex(bytesLen: Int): String {
        val buf = ByteArray(bytesLen)
        secureRandom.nextBytes(buf)
        return buf.joinToString("") { "%02x".format(it) }
    }

    private fun decodeBase64Url(input: String): ByteArray =
        Base64.getUrlDecoder().decode(input)

    private fun encodeBase64Url(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private suspend fun authHeaders(identity: SendIdentity): Map<String, String> =
        withContext(Dispatchers.IO) {
            val url = "$relayBase/challenge?recipient_bucket=${identity.keyHash}"
            val req = Request.Builder().url(url).get().build()
            val bodyStr = httpClient.newCall(req).execute().use { resp ->
                val text = resp.body?.string().orEmpty()
                if (!resp.isSuccessful) {
                    throw RelayStatusException(resp.code, text)
                }
                text
            }
            val ch = json.parseToJsonElement(bodyStr).jsonObject
            val nonce = ch["nonce"]?.jsonPrimitive?.content
                ?: throw SendException("Missing challenge nonce")
            val sigB64 = signChallenge(identity.identityJson, nonce, identity.keyHash)
            mapOf(
                "x-delivery-did" to identity.did,
                "x-delivery-nonce" to nonce,
                "x-delivery-sig" to sigB64,
            )
        }

    suspend fun publishManifest(
        identity: SendIdentity,
        seq: Long = 1L,
        ttlSec: Long = 86_400L * 30L,
    ): String = withContext(Dispatchers.IO) {
        val relaysJson = json.encodeToString(
            listOf(
                RelayEndpoint(
                    priority = 1,
                    url = relayBase,
                    provider = "custom",
                )
            )
        )
        val manifestJson = buildAndSignManifest(
            identityJson = identity.identityJson,
            seq = seq.toULong(),
            relaysJson = relaysJson,
            nowSec = nowSec().toULong(),
            ttlSec = ttlSec.toULong(),
        )
        val url = "$relayBase/manifests/${identity.keyHash}"
        val req = Request.Builder()
            .url(url)
            .put(manifestJson.toRequestBody(JSON_MEDIA_TYPE))
            .build()
        httpClient.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) {
                throw RelayStatusException(resp.code, resp.body?.string().orEmpty())
            }
        }
        manifestJson
    }

    suspend fun getManifestJson(keyHash: String): String = withContext(Dispatchers.IO) {
        val url = "$relayBase/manifests/$keyHash"
        val req = Request.Builder().url(url).get().build()
        val manifestJson = httpClient.newCall(req).execute().use { resp ->
            val text = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw RelayStatusException(resp.code, text)
            }
            text
        }
        verifyManifest(manifestJson, nowSec().toULong())
        manifestJson
    }

    suspend fun sendText(
        sender: SendIdentity,
        recipientKeyHash: String,
        text: String,
    ): SendResult {
        val payload = DeliveryPayload(
            kind = "text",
            body = DeliveryBody.Text(text = text),
        )
        return sendPayload(sender, recipientKeyHash, payload, "text/plain; charset=utf-8")
    }

    suspend fun sendInline(
        sender: SendIdentity,
        recipientKeyHash: String,
        bytes: ByteArray,
        contentType: String = "application/octet-stream",
        filename: String? = null,
    ): SendResult {
        val payload = DeliveryPayload(
            kind = "inline",
            filename = filename,
            body = DeliveryBody.Inline(bytesB64 = encodeBase64Url(bytes)),
        )
        return sendPayload(sender, recipientKeyHash, payload, contentType)
    }

    suspend fun sendOid4vpRequest(
        sender: SendIdentity,
        recipientKeyHash: String,
        request: Oid4vpRequestPayload,
    ): SendResult {
        val payload = DeliveryPayload(
            kind = "oid4vp.request",
            body = DeliveryBody.Text(text = json.encodeToString(request)),
        )
        return sendPayload(sender, recipientKeyHash, payload, "application/json; charset=utf-8")
    }

    suspend fun sendOid4vpResponse(
        sender: SendIdentity,
        recipientKeyHash: String,
        response: Oid4vpResponsePayload,
    ): SendResult {
        val payload = DeliveryPayload(
            kind = "oid4vp.response",
            body = DeliveryBody.Text(text = json.encodeToString(response)),
        )
        return sendPayload(sender, recipientKeyHash, payload, "application/json; charset=utf-8")
    }

    suspend fun sendPayload(
        sender: SendIdentity,
        recipientKeyHash: String,
        payload: DeliveryPayload,
        contentType: String,
        docId: String = "doc_${randomHex(12)}",
    ): SendResult = withContext(Dispatchers.IO) {
        val manifestJson = getManifestJson(recipientKeyHash)
        val payloadJson = json.encodeToString(payload)
        val now = nowSec().toULong()
        val sealed = sealEnvelope(
            senderIdentityJson = sender.identityJson,
            recipientManifestJson = manifestJson,
            docId = docId,
            contentType = contentType,
            payloadJson = payloadJson,
            docSha256 = null,
            nowSec = now,
        )

        val manifestObj = json.parseToJsonElement(manifestJson).jsonObject
        val relayUrls = manifestObj["relays"]?.jsonArray
            ?.mapNotNull { el ->
                val obj = el.jsonObject
                val prio = obj["priority"]?.jsonPrimitive?.content?.toIntOrNull() ?: Int.MAX_VALUE
                val url = obj["url"]?.jsonPrimitive?.content?.trimEnd('/') ?: return@mapNotNull null
                prio to url
            }
            ?.sortedBy { it.first }
            ?.map { it.second }
            ?.ifEmpty { listOf(relayBase) }
            ?: listOf(relayBase)

        var lastError: Throwable? = null
        for (base in relayUrls) {
            try {
                val req = Request.Builder()
                    .url("$base/submit")
                    .post(sealed.coseBytes.toRequestBody(COSE_MEDIA_TYPE))
                    .header("x-delivery-recipient-bucket", recipientKeyHash)
                    .build()
                httpClient.newCall(req).execute().use { resp ->
                    val text = resp.body?.string().orEmpty()
                    if (resp.isSuccessful) {
                        val obj = json.parseToJsonElement(text).jsonObject
                        return@withContext SendResult(
                            envelopeId = sealed.envelopeId,
                            submissionReceipt = obj["submission_receipt"],
                        )
                    }
                    lastError = RelayStatusException(resp.code, text)
                }
            } catch (t: Throwable) {
                lastError = t
            }
        }
        throw lastError ?: SendException("No relay available")
    }

    suspend fun fetchInbox(recipient: SendIdentity): List<InboxItem> =
        withContext(Dispatchers.IO) {
            val out = mutableListOf<InboxItem>()
            var cursor: String? = null
            val seenCursors = mutableSetOf<String>()
            val now = nowSec().toULong()

            while (true) {
                val headers = authHeaders(recipient)
                val urlBuilder = "$relayBase/inbox".toHttpUrl().newBuilder()
                if (cursor != null) {
                    urlBuilder.addQueryParameter("cursor", cursor)
                }
                val reqBuilder = Request.Builder().url(urlBuilder.build()).get()
                headers.forEach { (k, v) -> reqBuilder.header(k, v) }

                val bodyStr = httpClient.newCall(reqBuilder.build()).execute().use { resp ->
                    val text = resp.body?.string().orEmpty()
                    if (!resp.isSuccessful) {
                        throw RelayStatusException(resp.code, text)
                    }
                    text
                }
                val body = json.parseToJsonElement(bodyStr).jsonObject
                val items = body["items"]?.jsonArray
                    ?: throw SendException("Missing inbox items array")

                for (itemEl in items) {
                    val item = itemEl.jsonObject
                    val envelopeId = item["envelope_id"]?.jsonPrimitive?.content
                        ?: throw SendException("Missing envelope_id")
                    val envStr = item["envelope"]?.jsonPrimitive?.content
                        ?: throw SendException("Missing envelope")
                    if (!envStr.startsWith("sdd1:")) {
                        throw SendException("Expected sdd1: envelope prefix")
                    }
                    val coseBytes = decodeBase64Url(envStr.removePrefix("sdd1:"))
                    val opened = openEnvelope(
                        coseBytes = coseBytes,
                        recipientIdentityJson = recipient.identityJson,
                        docSha256 = null,
                        nowSec = now,
                    )
                    val payload = json.decodeFromString<DeliveryPayload>(opened.payloadJson)
                    val receivedAt = item["received_at"]?.jsonPrimitive?.longOrNull ?: 0L
                    out.add(
                        InboxItem(
                            envelopeId = envelopeId,
                            senderDid = opened.senderDid,
                            docId = opened.docId,
                            contentType = opened.contentType,
                            payload = payload,
                            receivedAt = receivedAt,
                        )
                    )
                }

                val nextCursor = body["next_cursor"]?.jsonPrimitive?.content
                    ?.takeIf { it.isNotEmpty() }
                    ?: break
                if (nextCursor.length > 81 || seenCursors.size >= 128 || !seenCursors.add(nextCursor)) {
                    throw SendException("Invalid or excessive inbox pagination")
                }
                cursor = nextCursor
            }
            out
        }

    suspend fun ackEnvelope(
        recipient: SendIdentity,
        envelopeId: String,
    ): JsonObject = withContext(Dispatchers.IO) {
        val headers = authHeaders(recipient)
        val nowIso = DateTimeFormatter.ISO_INSTANT.format(Instant.now())
        val subjectJson = json.encodeToString(
            buildJsonObject {
                put("id", recipient.did)
                put("envelope_id", envelopeId)
                put("status", "received")
            }
        )
        val vcJson = issueDeliveryReceipt(
            identityJson = recipient.identityJson,
            receiptType = "RecipientReceiptCredential",
            subjectJson = subjectJson,
            createdIso = nowIso,
        )
        val vcElement = json.parseToJsonElement(vcJson)
        val reqBody = buildJsonObject {
            put("envelope_ids", JsonArray(listOf(kotlinx.serialization.json.JsonPrimitive(envelopeId))))
            put(
                "recipient_receipts",
                buildJsonObject {
                    put(envelopeId, vcElement)
                },
            )
        }
        val reqBuilder = Request.Builder()
            .url("$relayBase/inbox/ack")
            .post(json.encodeToString(reqBody).toRequestBody(JSON_MEDIA_TYPE))
        headers.forEach { (k, v) -> reqBuilder.header(k, v) }

        val text = httpClient.newCall(reqBuilder.build()).execute().use { resp ->
            val body = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw RelayStatusException(resp.code, body)
            }
            body
        }
        json.parseToJsonElement(text).jsonObject
    }

    suspend fun bindAlias(
        identity: SendIdentity,
        alias: String,
        displayName: String? = null,
    ): AliasBindingRecord = withContext(Dispatchers.IO) {
        val headers = authHeaders(identity)
        val body = buildJsonObject {
            put("alias", alias)
            if (displayName != null) {
                put("display_name", displayName)
            }
        }
        val reqBuilder = Request.Builder()
            .url("$relayBase/aliases/bind")
            .post(json.encodeToString(body).toRequestBody(JSON_MEDIA_TYPE))
        headers.forEach { (k, v) -> reqBuilder.header(k, v) }

        val respStr = httpClient.newCall(reqBuilder.build()).execute().use { resp ->
            val text = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw RelayStatusException(resp.code, text)
            }
            text
        }
        json.decodeFromString(respStr)
    }

    suspend fun resolveAlias(
        alias: String,
        bearerToken: String? = null,
    ): AliasBindingRecord = withContext(Dispatchers.IO) {
        val url = "$relayBase/aliases/resolve".toHttpUrl().newBuilder()
            .addQueryParameter("alias", alias)
            .build()
        val reqBuilder = Request.Builder().url(url).get()
        if (bearerToken != null) {
            reqBuilder.header("Authorization", "Bearer $bearerToken")
        }
        val respStr = httpClient.newCall(reqBuilder.build()).execute().use { resp ->
            val text = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw RelayStatusException(resp.code, text)
            }
            text
        }
        json.decodeFromString(respStr)
    }

    suspend fun resolveWellKnown(domain: String): WellKnownSendDescriptor =
        withContext(Dispatchers.IO) {
            val trimmed = domain.trim().removePrefix("web:")
            val url = "https://$trimmed/.well-known/sorane-send.json"
            SsrfGuard.validateHttpsUrl(url)
            val ssrfClient = httpClient.newBuilder().dns(SsrfGuard.createSafeDns()).build()
            val req = Request.Builder().url(url).get().build()
            val descStr = ssrfClient.newCall(req).execute().use { resp ->
                val text = resp.body?.string().orEmpty()
                if (!resp.isSuccessful) {
                    throw RelayStatusException(resp.code, text)
                }
                text
            }
            verifyWellKnownDescriptorJson(descStr)
            json.decodeFromString(descStr)
        }

    suspend fun downloadBlobFromRef(
        recipient: SendIdentity,
        blobRef: BlobRef,
        docId: String,
        policy: PullPolicy? = null,
        senderTrust: TrustLevel = TrustLevel.UNKNOWN,
    ): ByteArray = withContext(Dispatchers.IO) {
        if (policy != null &&
            policy.quarantineUnknownSenders &&
            senderTrust.rank < policy.minTrustLevel.rank
        ) {
            throw QuarantinedException()
        }

        val isSenderHosted = (blobRef.hostingMode ?: BlobHostingMode.RELAY_HOSTED) == BlobHostingMode.SENDER_HOSTED
        val downloadUrl = when (blobRef.hostingMode ?: BlobHostingMode.RELAY_HOSTED) {
            BlobHostingMode.SENDER_HOSTED -> {
                val raw = blobRef.blobUrl
                    ?: throw SendException("sender_hosted ref missing blob_url")
                SsrfGuard.validateHttpsUrl(raw)
                raw
            }
            BlobHostingMode.RELAY_HOSTED -> {
                val headers = authHeaders(recipient)
                val reqBuilder = Request.Builder()
                    .url("$relayBase/blobs/${blobRef.blobId}/presign-download")
                    .get()
                headers.forEach { (k, v) -> reqBuilder.header(k, v) }
                val presignStr = httpClient.newCall(reqBuilder.build()).execute().use { resp ->
                    val text = resp.body?.string().orEmpty()
                    if (!resp.isSuccessful) {
                        throw RelayStatusException(resp.code, text)
                    }
                    text
                }
                val presignObj = json.parseToJsonElement(presignStr).jsonObject
                presignObj["download_url"]?.jsonPrimitive?.content
                    ?: throw SendException("Missing download_url")
            }
        }

        val dlClient = if (isSenderHosted) {
            httpClient.newBuilder().dns(SsrfGuard.createSafeDns()).build()
        } else {
            httpClient
        }
        val encBytes = dlClient.newCall(Request.Builder().url(downloadUrl).get().build())
            .execute()
            .use { resp ->
                if (!resp.isSuccessful) {
                    throw RelayStatusException(resp.code, resp.body?.string().orEmpty())
                }
                resp.body?.bytes() ?: ByteArray(0)
            }

        if ((blobRef.chunkCount ?: 0L) != 1L) {
            throw SendException("Multi-chunk single-blob download requires chunk framing")
        }
        val blobRefJson = json.encodeToString(blobRef)
        val dec = ChunkDecryptorSession.fromBlobRefJson(blobRefJson, docId)
        val plain = dec.decryptChunk(encBytes)
        dec.finish()
        plain
    }

    companion object {
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
        private val COSE_MEDIA_TYPE = "application/cose".toMediaType()
    }
}
