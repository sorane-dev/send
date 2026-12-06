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
import uniffi.send_crypto_ffi.ChunkEncryptorSession
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.delay
import uniffi.send_crypto_ffi.buildAndSignManifest
import uniffi.send_crypto_ffi.issueDeliveryReceipt
import uniffi.send_crypto_ffi.keyHashFromDidStr
import uniffi.send_crypto_ffi.openEnvelopeWithManifest
import uniffi.send_crypto_ffi.sealEnvelope
import uniffi.send_crypto_ffi.signChallenge
import uniffi.send_crypto_ffi.verifyManifest
import uniffi.send_crypto_ffi.verifyWellKnownDescriptorJson
import java.net.URI
import java.security.SecureRandom
import java.time.Instant
import java.time.format.DateTimeFormatter
import java.util.Base64

class SendClient(
    relayBaseUrl: String,
    private val httpClient: OkHttpClient = OkHttpClient(),
) {
    val relayBase: String = relayBaseUrl.trimEnd('/')

    private val noRedirectClient: OkHttpClient = httpClient.newBuilder()
        .followRedirects(false)
        .followSslRedirects(false)
        .build()

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = false
        explicitNulls = false
    }

    private val secureRandom = SecureRandom()

    private fun nowSec(): Long = Instant.now().epochSecond

    private fun validateHex64(value: String, label: String) {
        if (!HEX_64_LOWER_REGEX.matches(value)) {
            throw SendException("Invalid $label: must match ^[0-9a-f]{64}$")
        }
    }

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
            validateHex64(identity.keyHash, "keyHash")
            val url = "$relayBase/challenge?recipient_bucket=${identity.keyHash}"
            val req = Request.Builder().url(url).get().build()
            val bodyStr = noRedirectClient.newCall(req).execute().use { resp ->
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
        validateHex64(identity.keyHash, "keyHash")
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
        noRedirectClient.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) {
                throw RelayStatusException(resp.code, resp.body?.string().orEmpty())
            }
        }
        manifestJson
    }

    suspend fun getManifestJson(keyHash: String): String = withContext(Dispatchers.IO) {
        validateHex64(keyHash, "keyHash")
        val url = "$relayBase/manifests/$keyHash"
        val req = Request.Builder().url(url).get().build()
        val manifestJson = noRedirectClient.newCall(req).execute().use { resp ->
            val text = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw RelayStatusException(resp.code, text)
            }
            text
        }
        verifyManifest(manifestJson, nowSec().toULong())
        val manifestObj = json.parseToJsonElement(manifestJson).jsonObject
        val subjectDid = manifestObj["subject_did"]?.jsonPrimitive?.content
            ?: throw SendException("Manifest missing subject_did")
        val derivedKeyHash = keyHashFromDidStr(subjectDid)
        if (derivedKeyHash != keyHash) {
            throw SendException(
                "Manifest subject_did keyHash mismatch: expected $keyHash, got $derivedKeyHash"
            )
        }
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
        blobRelay: String? = null,
    ): SendResult = withContext(Dispatchers.IO) {
        validateHex64(recipientKeyHash, "recipientKeyHash")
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

        require(blobRelay == null || (blobRelay == relayBase && blobRelay in relayUrls)) { "Blob relay is missing from the manifest" }
        val submitAuth = if (blobRelay == null) emptyMap() else authHeaders(sender)
        var lastError: Throwable? = null
        for (base in blobRelay?.let { listOf(it) } ?: relayUrls) {
            try {
                val targetClient = if (base != relayBase) {
                    SsrfGuard.validateHttpsUrl(base)
                    noRedirectClient.newBuilder().dns(SsrfGuard.createSafeDns()).build()
                } else {
                    noRedirectClient
                }
                val req = Request.Builder()
                    .url("$base/submit")
                    .post(sealed.coseBytes.toRequestBody(COSE_MEDIA_TYPE))
                    .header("x-delivery-recipient-bucket", recipientKeyHash)
                    .apply { submitAuth.forEach { (key, value) -> header(key, value) } }
                    .build()
                targetClient.newCall(req).execute().use { resp ->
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

    suspend fun fetchInbox(
        recipient: SendIdentity,
        senderManifestProvider: (suspend (String) -> String?)? = null,
    ): List<InboxItem> =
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

                val bodyStr = noRedirectClient.newCall(reqBuilder.build()).execute().use { resp ->
                    val text = resp.body?.string().orEmpty()
                    if (!resp.isSuccessful) {
                        throw RelayStatusException(resp.code, text)
                    }
                    text
                }
                val body = json.parseToJsonElement(bodyStr).jsonObject
                val items = body["items"]?.jsonArray
                    ?: throw SendException("Missing inbox items array")

                // Isolate per-item open/decode failures so a single poison-pill envelope cannot DoS the inbox.
                for (itemEl in items) {
                    try {
                        val item = itemEl.jsonObject
                        val envelopeId = item["envelope_id"]?.jsonPrimitive?.content ?: continue
                        val envStr = item["envelope"]?.jsonPrimitive?.content ?: continue
                        if (!envStr.startsWith("sdd1:")) continue
                        val coseBytes = decodeBase64Url(envStr.removePrefix("sdd1:"))
                        val senderHint = item["sender_did"]?.jsonPrimitive?.content
                        val senderManifest = if (senderHint != null && senderManifestProvider != null) {
                            senderManifestProvider(senderHint)
                        } else {
                            null
                        }
                        val opened = openEnvelopeWithManifest(
                            coseBytes = coseBytes,
                            recipientIdentityJson = recipient.identityJson,
                            senderManifestJson = senderManifest,
                            recipientAliases = emptyList(),
                            recipientSubmissionPolicyJson = null,
                            requiredAction = null,
                            docSha256 = null,
                            nowSec = now,
                        )
                        if (opened.envelopeId != envelopeId) continue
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
                                verifiedActorJson = opened.verifiedActorJson,
                            )
                        )
                    } catch (_: Throwable) {
                        continue
                    }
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
        blobIds: List<String> = emptyList(),
    ): JsonObject = withContext(Dispatchers.IO) {
        blobIds.forEach { validateHex64(it, "blobId") }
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
            if (blobIds.isNotEmpty()) {
                put("blob_ids", JsonArray(blobIds.map { kotlinx.serialization.json.JsonPrimitive(it) }))
            }
        }
        val reqBuilder = Request.Builder()
            .url("$relayBase/inbox/ack")
            .post(json.encodeToString(reqBody).toRequestBody(JSON_MEDIA_TYPE))
        headers.forEach { (k, v) -> reqBuilder.header(k, v) }

        val text = noRedirectClient.newCall(reqBuilder.build()).execute().use { resp ->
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

        val respStr = noRedirectClient.newCall(reqBuilder.build()).execute().use { resp ->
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
        val respStr = noRedirectClient.newCall(reqBuilder.build()).execute().use { resp ->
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
            val trimmed = domain.trim().removePrefix("web:").trim()
            if (trimmed.isEmpty() || trimmed.any { it in "/#?@\\:" || it.isWhitespace() }) {
                throw SendException("Invalid discovery domain: $domain")
            }
            val url = "https://$trimmed/.well-known/sorane-send.json"
            val parsedHost = try {
                URI(url).host
            } catch (e: Exception) {
                throw SendException("Invalid well-known URL for domain: $trimmed", e)
            }
            if (parsedHost == null || !parsedHost.equals(trimmed, ignoreCase = true)) {
                throw SendException("Well-known domain host mismatch: $trimmed")
            }
            SsrfGuard.validateHttpsUrl(url)
            val ssrfClient = noRedirectClient.newBuilder().dns(SsrfGuard.createSafeDns()).build()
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

    suspend fun storageBuckets(identity: SendIdentity): StorageBuckets =
        json.decodeFromString(storageRequest(identity, "GET"))

    suspend fun registerStorageBucket(identity: SendIdentity, input: StorageBucketRegistration): StorageBucket =
        json.decodeFromString<RegisteredStorageBucket>(storageRequest(identity, "POST", json.encodeToString(input))).bucket

    suspend fun setDefaultStorageBucket(identity: SendIdentity, id: String?) {
        val body = buildJsonObject { put("storage_id", id?.let { kotlinx.serialization.json.JsonPrimitive(it) } ?: kotlinx.serialization.json.JsonNull) }
        storageRequest(identity, "PATCH", body.toString())
    }

    suspend fun disableStorageBucket(identity: SendIdentity, id: String) {
        storageRequest(identity, "DELETE", buildJsonObject { put("storage_id", id) }.toString())
    }

    private suspend fun storageRequest(identity: SendIdentity, method: String, body: String? = null): String =
        withContext(Dispatchers.IO) {
            val request = Request.Builder().url("$relayBase/storage/buckets")
                .method(method, body?.toRequestBody(JSON_MEDIA_TYPE))
            authHeaders(identity).forEach { (key, value) -> request.header(key, value) }
            noRedirectClient.newCall(request.build()).execute().use { response ->
                val text = response.body?.string().orEmpty()
                if (!response.isSuccessful) throw RelayStatusException(response.code, text)
                text
            }
        }

    suspend fun sendFile(
        sender: SendIdentity,
        recipientKeyHash: String,
        source: InputStream,
        size: Long,
        filename: String,
        mimeType: String = "application/octet-stream",
        storageId: String? = null,
    ): SendResult = withContext(Dispatchers.IO) {
        validateHex64(recipientKeyHash, "recipientKeyHash")
        require(size in 0..10_000_000_000L) { "Invalid attachment size" }
        val manifest = getManifestJson(recipientKeyHash)
        val target = json.parseToJsonElement(manifest).jsonObject["relays"]?.jsonArray
            ?.minByOrNull { it.jsonObject["priority"]?.jsonPrimitive?.longOrNull ?: Long.MAX_VALUE }
            ?.jsonObject?.get("url")?.jsonPrimitive?.content?.trimEnd('/') ?: relayBase
        require(target == relayBase) { "Select the recipient relay before sending a file" }
        val docId = "doc_${randomHex(12)}"
        val chunkSize = 5 * 1024 * 1024
        val count = maxOf(1L, (size + chunkSize - 1) / chunkSize).toInt()
        val blobId = randomHex(32)
        suspend fun multipart(operation: String, body: JsonObject, authenticate: Boolean = true): JsonObject {
            val request = Request.Builder().url("$relayBase/blobs/multipart/$operation")
                .post(body.toString().toRequestBody(JSON_MEDIA_TYPE))
            if (authenticate) authHeaders(sender).forEach { (key, value) -> request.header(key, value) }
            return noRedirectClient.newCall(request.build()).execute().use { response ->
                val text = response.body?.string().orEmpty()
                if (!response.isSuccessful) throw RelayStatusException(response.code, text)
                json.parseToJsonElement(text).jsonObject
            }
        }
        val initialized = multipart("initiate", buildJsonObject {
            put("blob_id", blobId)
            put("total_size_bytes", size + 16L * count)
            put("part_size_bytes", chunkSize + 16)
            put("recipients", JsonArray(listOf(kotlinx.serialization.json.JsonPrimitive(recipientKeyHash))))
            storageId?.let { put("storage_id", it) }
        })
        val uploadId = initialized.getValue("upload_id").jsonPrimitive.content
        var grant = initialized["part_grant"]?.jsonPrimitive?.content
        suspend fun presign(body: JsonObject): JsonObject {
            val token = grant
            var signed = if (token == null) null else try {
                multipart("presign-part", buildJsonObject {
                    body.forEach { (key, value) -> put(key, value) }
                    put("part_grant", token)
                }, authenticate = false)
            } catch (error: RelayStatusException) {
                if (error.status != 401) throw error
                grant = null
                null
            }
            if (signed == null) signed = multipart("presign-part", body)
            signed["part_grant"]?.let { grant = it.jsonPrimitive.content }
            return signed
        }
        val storage = noRedirectClient
        val completed = mutableListOf<JsonObject>()
        val input = DataInputStream(source)
        val ref = try {
            ChunkEncryptorSession(docId, chunkSize.toULong()).use { encryptor ->
                var remaining = size
                repeat(count) { index ->
                    ensureActive()
                    val plain = ByteArray(minOf(remaining, chunkSize.toLong()).toInt())
                    input.readFully(plain)
                    remaining -= plain.size
                    val part = index + 1
                    val encrypted = encryptor.encryptChunk(plain, part == count)
                    val checksum = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(encrypted))
                    var etag: String? = null
                    for (attempt in 0..2) {
                        val signed = presign(buildJsonObject {
                            put("blob_id", blobId)
                            put("upload_id", uploadId)
                            put("part_number", part)
                            put("part_size_bytes", encrypted.size)
                            put("sha256_base64", checksum)
                        })
                        val uploadUrl = signed.getValue("upload_url").jsonPrimitive.content
                        val useSsrf = validatePresignedUrl(uploadUrl)
                        val request = Request.Builder().url(uploadUrl)
                            .put(encrypted.toRequestBody())
                        signed["required_headers"]?.jsonObject?.forEach { (key, value) ->
                            request.header(key, value.jsonPrimitive.content)
                        }
                        val partClient = if (useSsrf) {
                            storage.newBuilder().dns(SsrfGuard.createSafeDns()).build()
                        } else {
                            storage
                        }
                        try {
                            etag = partClient.newCall(request.build()).execute().use { response ->
                                if (!response.isSuccessful) throw RelayStatusException(response.code, "")
                                response.header("etag") ?: throw SendException("Storage response is missing ETag")
                            }
                            break
                        } catch (error: Exception) {
                            val retry = error is java.io.IOException ||
                                (error is RelayStatusException && (error.status == 403 || error.status == 429 || error.status >= 500))
                            if (!retry || attempt == 2) throw error
                            delay(200L shl attempt)
                        }
                    }
                    completed += buildJsonObject {
                        put("part_number", part)
                        put("etag", checkNotNull(etag))
                    }
                }
                if (input.read() != -1) throw SendException("Attachment size changed")
                val hashed = json.decodeFromString<BlobRef>(encryptor.finish(filename, mimeType))
                val completion = buildJsonObject {
                    put("blob_id", blobId)
                    put("upload_id", uploadId)
                    put("parts", JsonArray(completed))
                }
                for (attempt in 0..2) {
                    try {
                        multipart("complete", completion)
                        break
                    } catch (error: Exception) {
                        val retry = error is java.io.IOException || (error is RelayStatusException && error.status == 502)
                        if (!retry || attempt == 2) throw error
                        delay(250L shl attempt)
                    }
                }
                hashed.copy(blobId = blobId, cipherSha256 = hashed.blobId)
            }
        } catch (error: Exception) {
            withContext(NonCancellable) {
                runCatching {
                    multipart("abort", buildJsonObject {
                        put("blob_id", blobId)
                        put("upload_id", uploadId)
                    })
                }
            }
            throw error
        }
        sendPayload(sender, recipientKeyHash, DeliveryPayload("document", filename, DeliveryBody.Blob(ref)),
            "application/json", docId, relayBase)
    }

    suspend fun downloadBlobFromRef(
        recipient: SendIdentity,
        blobRef: BlobRef,
        docId: String,
        policy: PullPolicy? = null,
        senderTrust: TrustLevel = TrustLevel.UNKNOWN,
    ): ByteArray {
        val output = ByteArrayOutputStream()
        downloadBlobTo(recipient, blobRef, docId, output, policy, senderTrust)
        return output.toByteArray()
    }

    /** Publish the output only after all chunks and hashes verify. */
    suspend fun downloadBlobTo(
        recipient: SendIdentity,
        blobRef: BlobRef,
        docId: String,
        destination: OutputStream,
        policy: PullPolicy? = null,
        senderTrust: TrustLevel = TrustLevel.UNKNOWN,
    ) = withContext(Dispatchers.IO) {
        if (policy != null &&
            policy.quarantineUnknownSenders &&
            senderTrust.rank < policy.minTrustLevel.rank
        ) {
            throw QuarantinedException()
        }

        validateHex64(blobRef.blobId, "blobId")

        val isSenderHosted = (blobRef.hostingMode ?: BlobHostingMode.RELAY_HOSTED) == BlobHostingMode.SENDER_HOSTED
        var isPresignedSsrfGuarded = false
        var downloadAuthHeaders: Map<String, String> = emptyMap()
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
                val presignResult = noRedirectClient.newCall(reqBuilder.build()).execute().use { resp ->
                    val text = resp.body?.string().orEmpty()
                    if (resp.code == 404 || resp.code == 501) {
                        null
                    } else if (!resp.isSuccessful) {
                        throw RelayStatusException(resp.code, text)
                    } else {
                        text
                    }
                }
                if (presignResult == null) {
                    downloadAuthHeaders = authHeaders(recipient)
                    "$relayBase/blobs/${blobRef.blobId}"
                } else {
                    val presignObj = json.parseToJsonElement(presignResult).jsonObject
                    val presigned = presignObj["download_url"]?.jsonPrimitive?.content
                        ?: throw SendException("Missing download_url")
                    if (validatePresignedUrl(presigned)) {
                        isPresignedSsrfGuarded = true
                    }
                    presigned
                }
            }
        }

        val dlClientBuilder = noRedirectClient.newBuilder()
        if (isSenderHosted || isPresignedSsrfGuarded) {
            dlClientBuilder.dns(SsrfGuard.createSafeDns())
        }
        val dlClient = dlClientBuilder.build()

        fun buildDownloadRequest(): Request {
            val builder = Request.Builder().url(downloadUrl).get()
            downloadAuthHeaders.forEach { (k, v) -> builder.header(k, v) }
            return builder.build()
        }

        if (blobRef.chunkSize == null && blobRef.chunkCount == null && blobRef.cipherSha256 == null) {
            require(blobRef.size in 0L..(64 * 1024 * 1024L)) { "Invalid single-shot blob size" }
            val rawKey = decodeBase64Url(blobRef.blobKey)
            val rawIv = decodeBase64Url(blobRef.blobIv)
            try {
                if (rawKey.size != 32 || rawIv.size != 12) {
                    throw SendException("Invalid single-shot AES-GCM key or IV length")
                }
                dlClient.newCall(buildDownloadRequest()).execute().use { response ->
                    if (!response.isSuccessful) throw RelayStatusException(response.code, "")
                    val source = DataInputStream(response.body?.byteStream() ?: throw SendException("Missing blob body"))
                    val encrypted = ByteArray(blobRef.size.toInt() + 16)
                    source.readFully(encrypted)
                    if (source.read() != -1) throw SendException("Unexpected trailing blob bytes")
                    fun hash(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
                    if (hash(encrypted) != blobRef.blobId) throw SendException("Encrypted blob hash mismatch")
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(
                        Cipher.DECRYPT_MODE,
                        SecretKeySpec(rawKey, "AES"),
                        GCMParameterSpec(128, rawIv),
                    )
                    val plain = cipher.doFinal(encrypted)
                    if (hash(plain) != blobRef.plainSha256) throw SendException("Plaintext hash mismatch")
                    destination.write(plain)
                }
            } finally {
                rawKey.fill(0)
            }
            destination.flush()
            return@withContext
        }
        val size = blobRef.chunkSize ?: throw SendException("Missing blob chunk size")
        if (size !in 1L..(64 * 1024 * 1024L) || blobRef.size < 0) throw SendException("Invalid blob size")
        val count = maxOf(1L, blobRef.size / size + if (blobRef.size % size == 0L) 0 else 1)
        if (count > Int.MAX_VALUE.toLong() || blobRef.chunkCount != count) throw SendException("Invalid chunk count")
        val blobRefJson = json.encodeToString(blobRef)
        ChunkDecryptorSession.fromBlobRefJson(blobRefJson, docId).use { dec ->
            dlClient.newCall(buildDownloadRequest()).execute().use { response ->
                if (!response.isSuccessful) throw RelayStatusException(response.code, "")
                val source = DataInputStream(response.body?.byteStream() ?: throw SendException("Missing blob body"))
                var remaining = blobRef.size
                repeat(count.toInt()) {
                    ensureActive()
                    val partSize = minOf(remaining, size).toInt()
                    val encrypted = ByteArray(partSize + 16)
                    source.readFully(encrypted)
                    destination.write(dec.decryptChunk(encrypted))
                    remaining -= partSize
                }
                if (source.read() != -1) throw SendException("Unexpected trailing blob bytes")
            }
            dec.finish()
        }
        destination.flush()
    }

    private fun isLoopbackHttpUrl(raw: String): Boolean {
        val uri = try {
            java.net.URI(raw)
        } catch (_: Exception) {
            return false
        }
        val scheme = uri.scheme?.lowercase() ?: return false
        if (scheme != "http" && scheme != "https") return false
        val host = uri.host?.lowercase() ?: return false
        return host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]"
    }

    private fun validatePresignedUrl(rawUrl: String): Boolean {
        if (isLoopbackHttpUrl(relayBase) && isLoopbackHttpUrl(rawUrl)) {
            return false
        }
        SsrfGuard.validateHttpsUrl(rawUrl)
        return true
    }

    companion object {
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
        private val COSE_MEDIA_TYPE = "application/cose".toMediaType()
        private val HEX_64_LOWER_REGEX = Regex("^[0-9a-f]{64}$")
    }
}
