// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import android.app.Application
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import dev.sorane.send.DcqlClaimDto
import dev.sorane.send.DeliveryBody
import dev.sorane.send.DeliveryPayload
import dev.sorane.send.InboxItem
import dev.sorane.send.Oid4vpDcApiBridge
import dev.sorane.send.Oid4vpRequestPayload
import dev.sorane.send.Oid4vpResponsePayload
import dev.sorane.send.PullPolicy
import dev.sorane.send.SendClient
import dev.sorane.send.SendIdentity
import dev.sorane.send.StatutoryBasisDto
import dev.sorane.send.StorageBucketRegistration
import dev.sorane.send.StorageBuckets
import dev.sorane.send.TofuEntry
import dev.sorane.send.TofuVault
import dev.sorane.send.TrustLevel
import dev.sorane.send.X5ChainVerifier
import dev.sorane.send.android.PhysicalCardKind
import dev.sorane.send.android.AndroidSendStorage
import dev.sorane.send.android.DigitalCredentialPresenter
import dev.sorane.send.android.PasskeyPortraitStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.util.Base64
import java.util.UUID

@Serializable
data class StoredOid4vpSession(
    val sessionId: String,
    val expectedHolderDid: String,
    val sessionJson: String,
    val jweKeyJson: String,
    val queryId: String = "mdl",
)

data class SendUiState(
    val relayUrl: String = DEFAULT_RELAY_URL,
    val did: String = "",
    val keyHash: String = "",
    val appOrigin: String = "",
    val manifestSeq: Long = 0L,
    val myDisplayName: String = "Sorane ユーザー",
    val myAlias: String? = null,
    val trustedIacaPem: String = "",
    val hasPendingOid4vpSession: Boolean = false,
    val threads: List<ConversationThread> = emptyList(),
    val activePeerId: String? = null,
    val inboxById: Map<String, InboxItem> = emptyMap(),
    val tofuEntries: List<TofuEntry> = emptyList(),
    val buckets: StorageBuckets? = null,
    val storedCardSummaries: List<PasskeyPortraitStore.StoredCardSummary> = emptyList(),
    val hasWalletVaultFile: Boolean = false,
    val isLoading: Boolean = false,
    val statusMessage: String? = null,
    val errorMessage: String? = null,
) {
    val totalUnreadCount: Int get() = threads.sumOf { it.unreadCount }
    val activeThread: ConversationThread? get() = activePeerId?.let { id -> threads.find { it.peer.peerId == id } }

    companion object {
        const val DEFAULT_RELAY_URL = BuildConfig.RELAY_URL
    }
}

class SendViewModel(application: Application) : AndroidViewModel(application) {
    private val prefs = application.getSharedPreferences("sorane_send_app_prefs", Context.MODE_PRIVATE)
    private val storage = AndroidSendStorage(application)
    private val threadStore = AndroidThreadStore(storage)
    private val walletStore = PasskeyPortraitStore(application)
    private lateinit var identity: SendIdentity
    private lateinit var tofuVault: TofuVault
    private var client: SendClient

    private var peersMap: MutableMap<String, ThreadPeer> = linkedMapOf()
    private var messagesList: MutableList<ThreadMessage> = mutableListOf()
    private var unreadMap: MutableMap<String, Int> = mutableMapOf()

    private val _uiState = MutableStateFlow(SendUiState())
    val uiState: StateFlow<SendUiState> = _uiState.asStateFlow()

    init {
        val savedRelay = prefs.getString(KEY_RELAY_URL, null)
            ?.takeIf { BuildConfig.DEBUG || it.startsWith("https://", ignoreCase = true) }
            ?: SendUiState.DEFAULT_RELAY_URL
        val savedSeq = prefs.getLong(KEY_MANIFEST_SEQ, 0L)
        val savedPem = prefs.getString(KEY_TRUSTED_IACA_PEM, "") ?: ""
        val savedAlias = prefs.getString(KEY_MY_ALIAS, null)?.takeIf { it.isNotBlank() }
        val savedDisplayName = prefs.getString(KEY_MY_DISPLAY_NAME, null)?.takeIf { it.isNotBlank() } ?: "Sorane ユーザー"
        val hasSession = loadStoredOid4vpSessions().isNotEmpty()
        val computedOrigin = computeAndroidAppOrigin(application)
        client = SendClient(savedRelay)

        identity = storage.loadOrCreateIdentity()
        tofuVault = storage.loadTofuVault()

        val loadedSnapshot = threadStore.load()
        peersMap = loadedSnapshot.peers.toMutableMap()
        messagesList = loadedSnapshot.messages.toMutableList()
        unreadMap = loadedSnapshot.unreadCounts.toMutableMap()

        _uiState.update {
            it.copy(
                relayUrl = savedRelay,
                did = identity.did,
                keyHash = identity.keyHash,
                appOrigin = computedOrigin,
                manifestSeq = savedSeq,
                myDisplayName = savedDisplayName,
                myAlias = savedAlias,
                trustedIacaPem = savedPem,
                hasPendingOid4vpSession = hasSession,
                threads = buildConversationThreads(),
                tofuEntries = tofuVault.allEntries(),
                storedCardSummaries = walletStore.storedCardIndex(),
                hasWalletVaultFile = walletStore.hasVaultFile(),
            )
        }
    }

    fun refreshWalletIndex() {
        _uiState.update {
            it.copy(
                storedCardSummaries = walletStore.storedCardIndex(),
                hasWalletVaultFile = walletStore.hasVaultFile(),
            )
        }
    }

    fun buildShareLink(): String {
        val alias = _uiState.value.myAlias
        return if (!alias.isNullOrBlank()) {
            "@$alias"
        } else {
            identity.keyHash
        }
    }

    fun openThread(peerId: String) {
        unreadMap.remove(peerId)
        persistThreads()
        _uiState.update {
            it.copy(
                activePeerId = peerId,
                threads = buildConversationThreads(),
            )
        }
    }

    fun closeThread() {
        _uiState.update { it.copy(activePeerId = null) }
    }

    fun openOrCreateThread(recipientInput: String, customDisplayName: String?) {
        val trimmed = recipientInput.trim()
        if (trimmed.isEmpty()) return
        runAction("トークを開始しました") {
            val (did, keyHash) = resolveRecipientDidAndKeyHash(trimmed)
            val isSelf = keyHash == identity.keyHash
            val existing = peersMap[keyHash]
            val alias = when {
                isSelf -> "self"
                trimmed.startsWith("web:") || trimmed.startsWith("@") || !HEX_64_REGEX.matches(trimmed) && !trimmed.startsWith("did:") -> trimmed
                else -> existing?.alias
            }
            val label = customDisplayName?.takeIf { it.isNotBlank() }
                ?: existing?.displayName
                ?: when {
                    isSelf -> "自分へのメモ (Self)"
                    !alias.isNullOrBlank() -> alias
                    else -> "連絡先 (${keyHash.take(8)}...)"
                }
            val trustLevel = when {
                isSelf -> "self"
                trimmed.startsWith("web:") -> "verified"
                else -> existing?.trustLevel ?: "tofu"
            }
            peersMap[keyHash] = ThreadPeer(
                peerId = keyHash,
                did = did,
                displayName = label,
                alias = alias,
                trustLevel = trustLevel,
            )
            unreadMap.remove(keyHash)
            persistThreads()
            _uiState.update {
                it.copy(
                    activePeerId = keyHash,
                    threads = buildConversationThreads(),
                )
            }
        }
    }

    private val pullPolicy = PullPolicy(quarantineUnknownSenders = true, minTrustLevel = TrustLevel.TOFU)

    private fun trustLevelForSender(senderDid: String): TrustLevel {
        if (senderDid == identity.did) return TrustLevel.VERIFIED
        if (tofuVault.allEntries().any { it.did == senderDid }) return TrustLevel.TOFU
        return TrustLevel.UNKNOWN
    }

    fun updateTrustedIacaPem(pem: String) {
        val trimmed = pem.trim()
        viewModelScope.launch {
            try {
                val count = withContext(Dispatchers.IO) {
                    val parsedCount = if (trimmed.isEmpty()) {
                        0
                    } else {
                        val parsed = X5ChainVerifier.parseX509Pem(trimmed)
                        if (parsed.isEmpty()) {
                            throw IllegalArgumentException("有効な PEM CERTIFICATE ブロックが見つかりません")
                        }
                        parsed.size
                    }
                    prefs.edit().putString(KEY_TRUSTED_IACA_PEM, trimmed).apply()
                    parsedCount
                }
                _uiState.update {
                    it.copy(
                        trustedIacaPem = trimmed,
                        statusMessage = "IACAルート証明書を${count}件保存しました",
                        errorMessage = null,
                    )
                }
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        errorMessage = "IACA PEMが不正です: ${t.message ?: t.javaClass.simpleName}",
                        statusMessage = null,
                    )
                }
            }
        }
    }

    fun updateRelayUrl(newUrl: String) {
        val trimmed = newUrl.trim().trimEnd('/')
        if (trimmed.isEmpty()) return
        if (!BuildConfig.DEBUG && !trimmed.startsWith("https://", ignoreCase = true)) {
            _uiState.update { it.copy(errorMessage = "HTTPSのRelay URLを入力してください。") }
            return
        }
        prefs.edit().putString(KEY_RELAY_URL, trimmed).apply()
        client = SendClient(trimmed)
        _uiState.update {
            it.copy(
                relayUrl = trimmed,
                buckets = null,
                statusMessage = "Relay URLを更新しました",
                errorMessage = null,
            )
        }
    }

    fun clearBanner() {
        _uiState.update { it.copy(statusMessage = null, errorMessage = null) }
    }

    fun publishManifest() {
        runAction("マニフェストを公開しました") {
            val nextSeq = _uiState.value.manifestSeq + 1L
            client.publishManifest(identity, seq = nextSeq)
            prefs.edit().putLong(KEY_MANIFEST_SEQ, nextSeq).apply()
            _uiState.update { it.copy(manifestSeq = nextSeq) }
        }
    }

    fun bindAlias(alias: String, displayName: String?) {
        val cleanAlias = alias.trim().removePrefix("@")
        if (cleanAlias.isEmpty()) return
        val cleanName = displayName?.trim()?.takeIf { it.isNotEmpty() }
        runAction("エイリアス '@$cleanAlias' を登録しました") {
            client.bindAlias(identity, cleanAlias, cleanName)
            prefs.edit()
                .putString(KEY_MY_ALIAS, cleanAlias)
                .apply {
                    if (cleanName != null) putString(KEY_MY_DISPLAY_NAME, cleanName)
                }
                .apply()
            _uiState.update {
                it.copy(
                    myAlias = cleanAlias,
                    myDisplayName = cleanName ?: it.myDisplayName,
                )
            }
        }
    }

    fun sendTextToPeer(peerId: String, text: String) {
        if (text.isEmpty()) return
        runAction("メッセージを送信しました") {
            val result = client.sendText(identity, peerId, text)
            appendMessage(
                ThreadMessage(
                    id = result.envelopeId,
                    peerId = peerId,
                    direction = "out",
                    kind = "text",
                    text = text,
                    timestampMs = System.currentTimeMillis(),
                ),
            )
        }
    }

    fun sendFileToPeer(peerId: String, uri: Uri, storageId: String?) {
        runAction("暗号化ファイルを送信しました") {
            val resolver = getApplication<Application>().contentResolver
            val mimeType = resolver.getType(uri) ?: "application/octet-stream"
            val filename = queryFileName(uri) ?: "attachment.bin"
            var fileSize = 0L
            val result = withContext(Dispatchers.IO) {
                val size = resolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)?.use {
                    if (it.moveToFirst() && !it.isNull(0)) it.getLong(0) else null
                } ?: resolver.openAssetFileDescriptor(uri, "r")?.use { it.length }
                require(size != null && size >= 0) { "ファイルサイズを取得できませんでした" }
                fileSize = size
                resolver.openInputStream(uri)?.use { source ->
                    client.sendFile(identity, peerId, source, size, filename, mimeType, storageId)
                } ?: error("ファイルを開けませんでした")
            }
            appendMessage(
                ThreadMessage(
                    id = result.envelopeId,
                    peerId = peerId,
                    direction = "out",
                    kind = "blob",
                    filename = filename,
                    contentType = mimeType,
                    fileSize = fileSize,
                    timestampMs = System.currentTimeMillis(),
                    saved = true,
                ),
            )
        }
    }

    fun saveAttachment(item: InboxItem, destination: Uri) = runAction("添付ファイルを復号保存しました") {
        val app = getApplication<Application>()
        val senderTrust = trustLevelForSender(item.senderDid)
        withContext(Dispatchers.IO) {
            try {
                when (val body = item.payload.body) {
                    is DeliveryBody.Inline -> app.contentResolver.openOutputStream(destination, "wt")?.use {
                        it.write(Base64.getUrlDecoder().decode(body.bytesB64))
                    } ?: error("保存先を開けませんでした")
                    is DeliveryBody.Blob -> {
                        val temp = File.createTempFile("send-attachment-", ".tmp", app.cacheDir)
                        try {
                            temp.outputStream().use {
                                client.downloadBlobTo(
                                    recipient = identity,
                                    blobRef = body.blobRef,
                                    docId = item.docId,
                                    destination = it,
                                    policy = pullPolicy,
                                    senderTrust = senderTrust,
                                )
                            }
                            app.contentResolver.openOutputStream(destination, "wt")?.use { output ->
                                temp.inputStream().use { it.copyTo(output) }
                            } ?: error("保存先を開けませんでした")
                        } finally {
                            temp.delete()
                        }
                    }
                    else -> error("添付ファイルが見つかりませんでした")
                }
            } catch (error: Exception) {
                runCatching { app.contentResolver.delete(destination, null, null) }
                throw error
            }
        }
        updateMessage(item.envelopeId) { it.copy(saved = true) }
    }

    fun loadStorageBuckets() = runAction("ストレージ設定を更新しました") { reloadStorageBuckets() }

    fun addStorageBucket(input: StorageBucketRegistration) = runAction("S3バケットを登録しました") {
        client.registerStorageBucket(identity, input)
        reloadStorageBuckets()
    }

    fun setDefaultStorageBucket(id: String?) = runAction("デフォルトバケットを更新しました") {
        client.setDefaultStorageBucket(identity, id)
        reloadStorageBuckets()
    }

    fun disableStorageBucket(id: String) = runAction("S3バケットを無効化しました") {
        client.disableStorageBucket(identity, id)
        reloadStorageBuckets()
    }

    private suspend fun reloadStorageBuckets() {
        val buckets = client.storageBuckets(identity)
        _uiState.update { it.copy(buckets = buckets) }
    }

    fun refreshInbox() {
        runAction("受信箱を更新しました") {
            val items = client.fetchInbox(identity)
            val inboxMap = _uiState.value.inboxById.toMutableMap()
            var newCount = 0
            val activePeer = _uiState.value.activePeerId

            for (item in items) {
                inboxMap[item.envelopeId] = item
                val peerKeyHash = runCatching { SendIdentity.keyHashFromDid(item.senderDid) }
                    .getOrDefault(item.senderDid)
                ensurePeer(peerKeyHash, item.senderDid)

                if (messagesList.none { it.id == item.envelopeId }) {
                    val body = item.payload.body
                    val msg = when {
                        item.payload.kind == CredentialPayloadCodec.KIND_SELECTIVE_DISCLOSURE && body is DeliveryBody.Text -> {
                            val (source, claims) = CredentialPayloadCodec.decodeSelectiveDisclosure(body.text)
                            val includesNumber = claims.keys.any(CredentialPayloadCodec::isSensitiveClaimKey)
                            ThreadMessage(
                                id = item.envelopeId,
                                peerId = peerKeyHash,
                                direction = "in",
                                kind = CredentialPayloadCodec.KIND_SELECTIVE_DISCLOSURE,
                                rawPayloadJson = body.text.takeUnless { includesNumber },
                                disclosedClaims = if (includesNumber) emptyMap() else claims,
                                disclosureSource = if (includesNumber) "個人番号の提出記録" else source,
                                timestampMs = normalizeTimestampMs(item.receivedAt),
                            )
                        }
                        item.payload.kind == "oid4vp.request" && body is DeliveryBody.Text -> ThreadMessage(
                            id = item.envelopeId,
                            peerId = peerKeyHash,
                            direction = "in",
                            kind = "oid4vp.request",
                            rawPayloadJson = body.text,
                            timestampMs = normalizeTimestampMs(item.receivedAt),
                        )
                        item.payload.kind == "oid4vp.response" && body is DeliveryBody.Text -> ThreadMessage(
                            id = item.envelopeId,
                            peerId = peerKeyHash,
                            direction = "in",
                            kind = "oid4vp.response",
                            rawPayloadJson = body.text,
                            timestampMs = normalizeTimestampMs(item.receivedAt),
                        )
                        body is DeliveryBody.Text -> ThreadMessage(
                            id = item.envelopeId,
                            peerId = peerKeyHash,
                            direction = "in",
                            kind = "text",
                            text = body.text,
                            timestampMs = normalizeTimestampMs(item.receivedAt),
                        )
                        body is DeliveryBody.Inline -> ThreadMessage(
                            id = item.envelopeId,
                            peerId = peerKeyHash,
                            direction = "in",
                            kind = "inline",
                            filename = item.payload.filename ?: item.docId,
                            contentType = item.contentType,
                            docId = item.docId,
                            timestampMs = normalizeTimestampMs(item.receivedAt),
                        )
                        body is DeliveryBody.Blob -> ThreadMessage(
                            id = item.envelopeId,
                            peerId = peerKeyHash,
                            direction = "in",
                            kind = "blob",
                            filename = body.blobRef.filename,
                            contentType = body.blobRef.mimeType,
                            fileSize = body.blobRef.size,
                            docId = item.docId,
                            timestampMs = normalizeTimestampMs(item.receivedAt),
                        )
                        else -> null
                    }
                    if (msg != null) {
                        messagesList.add(msg)
                        newCount++
                        if (peerKeyHash != activePeer) {
                            unreadMap[peerKeyHash] = (unreadMap[peerKeyHash] ?: 0) + 1
                        }
                    }
                }
            }
            persistThreads()
            _uiState.update {
                it.copy(
                    inboxById = inboxMap,
                    threads = buildConversationThreads(),
                    statusMessage = if (newCount > 0) "新着メッセージ ${newCount}件を受信しました" else "受信箱は最新です",
                )
            }
        }
    }

    fun ackEnvelope(envelopeId: String) {
        runAction("受領確認レシートを送信しました") {
            val matching = _uiState.value.inboxById[envelopeId]
            val blobIds = when (val body = matching?.payload?.body) {
                is DeliveryBody.Blob -> listOf(body.blobRef.blobId)
                else -> emptyList()
            }
            client.ackEnvelope(identity, envelopeId, blobIds)
            updateMessage(envelopeId) { it.copy(acked = true) }
        }
    }

    fun sendOid4vpRequestToPeer(
        peerId: String,
        docType: String,
        namespace: String,
        claimNames: List<String>,
        expectedOriginInput: String? = null,
        statutoryBasis: StatutoryBasisDto? = null,
    ) {
        val cleanClaims = claimNames.map { it.trim() }.filter { it.isNotEmpty() }
        if (cleanClaims.isEmpty()) return
        runAction("証明書提示リクエストを送信しました") {
            val peer = peersMap[peerId]
            val holderDid = peer?.did ?: resolveRecipientDidAndKeyHash(peerId).first
            val origin = expectedOriginInput?.trim()?.takeIf { it.isNotEmpty() }
                ?: _uiState.value.appOrigin
            val queryId = "mdl"
            val claims = cleanClaims.map { DcqlClaimDto(namespace = namespace.trim(), claimName = it) }
            val req = withContext(Dispatchers.IO) {
                val dcql = Oid4vpDcApiBridge.buildMinimalDcqlQuery(
                    queryId = queryId,
                    docType = docType.trim(),
                    claims = claims,
                    statutoryBasis = statutoryBasis,
                )
                val saltBytes = ByteArray(16).also { SecureRandom().nextBytes(it) }
                val saltHex = saltBytes.joinToString("") { "%02x".format(it) }
                val sessionId = "sess-${UUID.randomUUID()}"
                val nowSec = Instant.now().epochSecond
                val expiresAt = nowSec + 600L

                val sessionJson = Oid4vpDcApiBridge.createVerifierSessionJson(
                    sessionId = sessionId,
                    verifierDid = identity.did,
                    expectedHolderDid = holderDid,
                    expectedOrigin = origin,
                    clientId = origin,
                    saltHex = saltHex,
                    allowedClaims = claims,
                    statutoryBasis = statutoryBasis,
                    expiresAtSec = expiresAt,
                )
                val sessionObj = Json.parseToJsonElement(sessionJson).jsonObject
                val boundNonce = sessionObj["bound_nonce"]?.jsonPrimitive?.content
                    ?: throw IllegalStateException("Session missing bound_nonce")
                val jweKeyObj = sessionObj["ephemeral_jwe_key"]?.jsonObject
                    ?: throw IllegalStateException("Session missing ephemeral_jwe_key")
                val jweKeyJson = Json.encodeToString(jweKeyObj)
                val ephPubJwkJson = Json.encodeToString(
                    jweKeyObj["public_jwk"] ?: throw IllegalStateException("Session missing public_jwk"),
                )

                val signedRequestJwt = Oid4vpDcApiBridge.signRequestJwt(
                    identity = identity,
                    clientId = origin,
                    nonce = boundNonce,
                    dcqlQueryJson = dcql,
                    ephemeralPublicJwkJson = ephPubJwkJson,
                    iat = nowSec,
                    exp = expiresAt,
                )

                val existing = loadStoredOid4vpSessions().toMutableList()
                existing.add(
                    StoredOid4vpSession(
                        sessionId = sessionId,
                        expectedHolderDid = holderDid,
                        sessionJson = sessionJson,
                        jweKeyJson = jweKeyJson,
                        queryId = queryId,
                    ),
                )
                saveStoredOid4vpSessions(existing.takeLast(20))

                Oid4vpRequestPayload(
                    protocol = "openid4vp-v1-signed",
                    nonce = boundNonce,
                    clientId = origin,
                    dcqlQueryJson = dcql,
                    signedRequestJwt = signedRequestJwt,
                    ephemeralPublicJwkJson = ephPubJwkJson,
                    statutoryBasis = statutoryBasis,
                )
            }
            val result = client.sendOid4vpRequest(identity, peerId, req)
            appendMessage(
                ThreadMessage(
                    id = result.envelopeId,
                    peerId = peerId,
                    direction = "out",
                    kind = "oid4vp.request",
                    rawPayloadJson = Json.encodeToString(req),
                    timestampMs = System.currentTimeMillis(),
                ),
            )
            _uiState.update { it.copy(hasPendingOid4vpSession = true) }
        }
    }

    fun presentAndRespondOid4vp(
        activityContext: Context,
        requestEnvelopeId: String,
        senderDid: String,
        requestJsonText: String,
    ) {
        runAction("OS Walletから証明書を提示しました") {
            val req = Json { ignoreUnknownKeys = true }
                .decodeFromString<Oid4vpRequestPayload>(requestJsonText)
            require(!CredentialPayloadCodec.parseOid4vpRequest(requestJsonText).requestsIndividualNumber) {
                "個人番号を受領できる法定手続の確認が必要です。"
            }
            val presenter = DigitalCredentialPresenter(getApplication())
            val response = presenter.presentCredential(activityContext, req)
            val recipientKeyHash = SendIdentity.keyHashFromDid(senderDid)
            val res = client.sendOid4vpResponse(identity, recipientKeyHash, response)
            updateMessage(requestEnvelopeId) { it.copy(fulfilled = true) }
            appendMessage(
                ThreadMessage(
                    id = res.envelopeId,
                    peerId = recipientKeyHash,
                    direction = "out",
                    kind = "oid4vp.response",
                    verifiedSummary = "OS Wallet (Digital Credentials API) により提示送信完了",
                    timestampMs = System.currentTimeMillis(),
                ),
            )
        }
    }

    fun sendSelectiveDisclosure(
        peerId: String,
        requestEnvelopeId: String?,
        sourceLabel: String,
        documentKind: String,
        selectedClaims: Map<String, String>,
    ) {
        if (selectedClaims.isEmpty()) return
        runAction("選択した証明書項目をE2EE送信しました") {
            val request = requestEnvelopeId?.let { id ->
                messagesList.firstOrNull {
                    it.id == id && it.peerId == peerId && it.direction == "in" &&
                        it.kind == "oid4vp.request" && !it.fulfilled
                } ?: error("この相手からの有効な提示依頼が見つかりません。")
            }
            val parsedRequest = CredentialPayloadCodec.parseOid4vpRequest(request?.rawPayloadJson)
            require(!parsedRequest.requestsIndividualNumber &&
                selectedClaims.keys.none(CredentialPayloadCodec::isSensitiveClaimKey)) {
                "個人番号を受領できる法定手続の確認が必要です。"
            }
            val permitted = if (documentKind == PhysicalCardKind.MY_NUMBER_CARD.name ||
                parsedRequest.docType == "jp.go.digital.mynumber.1") {
                check(documentKind == PhysicalCardKind.MY_NUMBER_CARD.name) { "依頼された書類を選択してください。" }
                CredentialPayloadCodec.myNumberDisclosureKeys(parsedRequest)
            } else {
                CredentialPayloadCodec.ordinaryClaimKeys
            }
            require(permitted.containsAll(selectedClaims.keys)) { "提示依頼で許可された項目を選択してください。" }
            val encoded = CredentialPayloadCodec.encodeSelectiveDisclosure(
                source = sourceLabel,
                documentKind = documentKind,
                claims = selectedClaims,
                requestEnvelopeId = requestEnvelopeId,
            )
            val payload = DeliveryPayload(
                kind = CredentialPayloadCodec.KIND_SELECTIVE_DISCLOSURE,
                body = DeliveryBody.Text(text = encoded),
            )
            val result = client.sendPayload(
                sender = identity,
                recipientKeyHash = peerId,
                payload = payload,
                contentType = "application/json; charset=utf-8",
            )
            if (requestEnvelopeId != null) {
                updateMessage(requestEnvelopeId) { it.copy(fulfilled = true) }
            }
            appendMessage(
                ThreadMessage(
                    id = result.envelopeId,
                    peerId = peerId,
                    direction = "out",
                    kind = CredentialPayloadCodec.KIND_SELECTIVE_DISCLOSURE,
                    disclosedClaims = selectedClaims,
                    disclosureSource = sourceLabel,
                    timestampMs = System.currentTimeMillis(),
                ),
            )
        }
    }

    fun verifyOid4vpResponse(
        envelopeId: String,
        senderDid: String,
        responseJsonText: String,
    ) {
        runAction("mdoc 署名を検証しました") {
            val pem = _uiState.value.trustedIacaPem
            val (ok, summary) = withContext(Dispatchers.IO) {
                val sessions = loadStoredOid4vpSessions()
                if (sessions.isEmpty()) {
                    throw IllegalStateException("検証待機中のOID4VPセッションが見つかりません")
                }
                val roots = if (pem.isNotBlank()) X5ChainVerifier.parseX509Pem(pem) else emptyList()
                if (roots.isEmpty()) {
                    throw IllegalStateException("設定 ＞ 開発者・暗号詳細 から Trusted IACA Root PEM を登録してください")
                }

                val resp = Json { ignoreUnknownKeys = true }
                    .decodeFromString<Oid4vpResponsePayload>(responseJsonText)

                val candidates = sessions.asReversed().let { rev ->
                    val matchingSender = rev.filter { it.expectedHolderDid == senderDid }
                    matchingSender.ifEmpty { rev }
                }
                var verified: uniffi.send_crypto_ffi.VerifiedSessionResult? = null
                var matchedSessionId: String? = null
                var lastError: Throwable? = null

                for (candidate in candidates) {
                    try {
                        verified = Oid4vpDcApiBridge.verifySessionResponseWithIacaRoots(
                            sessionJson = candidate.sessionJson,
                            actualSenderDid = senderDid,
                            credentialJson = resp.credentialJson,
                            jweKeyJson = candidate.jweKeyJson,
                            trustedIacaRoots = roots,
                            queryId = candidate.queryId,
                        )
                        matchedSessionId = candidate.sessionId
                        break
                    } catch (t: Throwable) {
                        lastError = t
                    }
                }
                val verifiedOk = verified ?: throw (lastError ?: IllegalStateException("OID4VP検証に失敗しました"))
                val updated = sessions.map { s ->
                    if (s.sessionId == matchedSessionId) s.copy(sessionJson = verifiedOk.updatedSessionJson) else s
                }
                saveStoredOid4vpSessions(updated)

                val docSummary = verifiedOk.documents.joinToString("\n") { doc ->
                    "${doc.docType} (${doc.validFrom ?: "?"} .. ${doc.validUntil ?: "?"})\n${doc.claimsJson}"
                }
                verifiedOk to docSummary
            }
            _uiState.update { state ->
                state.copy(
                    statusMessage = "mdoc ${ok.documents.size}件の署名を検証しました",
                )
            }
            updateMessage(envelopeId) { it.copy(verifiedSummary = summary) }
        }
    }

    private fun ensurePeer(peerKeyHash: String, senderDid: String) {
        val existing = peersMap[peerKeyHash]
        val isSelf = peerKeyHash == identity.keyHash
        val tofuMatch = tofuVault.allEntries().find { it.keyHash == peerKeyHash }
        val resolvedName = existing?.displayName ?: when {
            isSelf -> "自分へのメモ (Self)"
            tofuMatch != null -> tofuMatch.alias
            else -> "連絡先 (${peerKeyHash.take(8)}...)"
        }
        val trust = when {
            isSelf -> "self"
            tofuMatch?.alias?.startsWith("web:") == true -> "verified"
            tofuMatch != null -> "tofu"
            else -> existing?.trustLevel ?: "unverified"
        }
        peersMap[peerKeyHash] = ThreadPeer(
            peerId = peerKeyHash,
            did = senderDid,
            displayName = resolvedName,
            alias = existing?.alias ?: tofuMatch?.alias,
            trustLevel = trust,
        )
    }

    private fun appendMessage(msg: ThreadMessage) {
        messagesList.add(msg)
        persistThreads()
        _uiState.update { it.copy(threads = buildConversationThreads()) }
    }

    private fun updateMessage(id: String, transform: (ThreadMessage) -> ThreadMessage) {
        val idx = messagesList.indexOfFirst { it.id == id }
        if (idx >= 0) {
            messagesList[idx] = transform(messagesList[idx])
            persistThreads()
            _uiState.update { it.copy(threads = buildConversationThreads()) }
        }
    }

    private fun buildConversationThreads(): List<ConversationThread> {
        val grouped = messagesList.groupBy { it.peerId }
        val allPeerIds = (peersMap.keys + grouped.keys).distinct()
        return allPeerIds.map { peerId ->
            val peer = peersMap[peerId] ?: ThreadPeer(
                peerId = peerId,
                displayName = if (peerId == identity.keyHash) "自分へのメモ (Self)" else "連絡先 (${peerId.take(8)}...)",
                trustLevel = if (peerId == identity.keyHash) "self" else "tofu",
            )
            val msgs = grouped[peerId].orEmpty().sortedBy { it.timestampMs }
            ConversationThread(
                peer = peer,
                messages = msgs,
                unreadCount = unreadMap[peerId] ?: 0,
            )
        }.sortedByDescending { it.lastTimestampMs }
    }

    private fun persistThreads() {
        threadStore.save(
            AndroidThreadStore.Snapshot(
                peers = peersMap.toMap(),
                messages = messagesList.toList(),
                unreadCounts = unreadMap.toMap(),
            ),
        )
    }

    private fun normalizeTimestampMs(raw: Long): Long =
        if (raw in 1L..99_999_999_999L) raw * 1000L else raw

    private fun loadStoredOid4vpSessions(): List<StoredOid4vpSession> {
        val encryptedRaw = storage.loadOid4vpSessionsJson()
        if (!encryptedRaw.isNullOrBlank()) {
            clearLegacyPlaintextOid4vpPrefs()
            return runCatching {
                Json { ignoreUnknownKeys = true }.decodeFromString<List<StoredOid4vpSession>>(encryptedRaw)
            }.getOrDefault(emptyList())
        }
        // One-time migration from legacy plaintext SharedPreferences into EncryptedSharedPreferences.
        val legacyRaw = prefs.getString(KEY_OID4VP_SESSIONS, null)
        val migrated: List<StoredOid4vpSession> = if (!legacyRaw.isNullOrBlank()) {
            runCatching {
                Json { ignoreUnknownKeys = true }.decodeFromString<List<StoredOid4vpSession>>(legacyRaw)
            }.getOrDefault(emptyList())
        } else {
            val legacySession = prefs.getString(KEY_OID4VP_SESSION_JSON, null)
            val legacyJwe = prefs.getString(KEY_OID4VP_JWE_KEY_JSON, null)
            val legacyQueryId = prefs.getString(KEY_OID4VP_QUERY_ID, "mdl") ?: "mdl"
            if (legacySession != null && legacyJwe != null) {
                listOf(
                    StoredOid4vpSession(
                        sessionId = "legacy",
                        expectedHolderDid = "",
                        sessionJson = legacySession,
                        jweKeyJson = legacyJwe,
                        queryId = legacyQueryId,
                    ),
                )
            } else {
                emptyList()
            }
        }
        if (migrated.isNotEmpty()) {
            saveStoredOid4vpSessions(migrated)
        }
        clearLegacyPlaintextOid4vpPrefs()
        return migrated
    }

    private fun saveStoredOid4vpSessions(sessions: List<StoredOid4vpSession>) {
        storage.saveOid4vpSessionsJson(Json.encodeToString(sessions))
        clearLegacyPlaintextOid4vpPrefs()
    }

    private fun clearLegacyPlaintextOid4vpPrefs() {
        if (prefs.contains(KEY_OID4VP_SESSIONS) ||
            prefs.contains(KEY_OID4VP_SESSION_JSON) ||
            prefs.contains(KEY_OID4VP_JWE_KEY_JSON) ||
            prefs.contains(KEY_OID4VP_QUERY_ID)
        ) {
            prefs.edit()
                .remove(KEY_OID4VP_SESSIONS)
                .remove(KEY_OID4VP_SESSION_JSON)
                .remove(KEY_OID4VP_JWE_KEY_JSON)
                .remove(KEY_OID4VP_QUERY_ID)
                .apply()
        }
    }

    private suspend fun resolveRecipientDidAndKeyHash(input: String): Pair<String, String> {
        if (input.isEmpty() || input.equals("self", ignoreCase = true)) {
            return identity.did to identity.keyHash
        }
        if (input.startsWith("did:jwk:")) {
            return input to SendIdentity.keyHashFromDid(input)
        }
        if (HEX_64_REGEX.matches(input)) {
            val keyHash = input.lowercase()
            if (keyHash == identity.keyHash) return identity.did to keyHash
            val manifestJson = client.getManifestJson(keyHash)
            val did = Json.parseToJsonElement(manifestJson).jsonObject["subject_did"]?.jsonPrimitive?.content
                ?: throw IllegalStateException("Manifest missing subject_did")
            return did to keyHash
        }
        if (input.startsWith("web:")) {
            val desc = client.resolveWellKnown(input)
            tofuVault.pinOrVerify(input, desc.did, desc.keyHash, desc.relays)
            storage.saveTofuVault(tofuVault)
            _uiState.update { it.copy(tofuEntries = tofuVault.allEntries()) }
            return desc.did to desc.keyHash
        }
        val cleanAlias = input.removePrefix("@")
        val record = client.resolveAlias(cleanAlias)
        tofuVault.pinOrVerify(cleanAlias, record.did, record.keyHash, record.relays)
        storage.saveTofuVault(tofuVault)
        _uiState.update { it.copy(tofuEntries = tofuVault.allEntries()) }
        return record.did to record.keyHash
    }

    @Suppress("DEPRECATION")
    private fun computeAndroidAppOrigin(app: Application): String {
        return try {
            val pm = app.packageManager
            val certBytes: ByteArray? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val info = pm.getPackageInfo(app.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                val sigs = info.signingInfo?.apkContentsSigners
                sigs?.firstOrNull()?.toByteArray()
            } else {
                val info = pm.getPackageInfo(app.packageName, PackageManager.GET_SIGNATURES)
                info.signatures?.firstOrNull()?.toByteArray()
            }
            if (certBytes == null) {
                "android:apk-key-hash:unknown"
            } else {
                val digest = MessageDigest.getInstance("SHA-256").digest(certBytes)
                val b64 = Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
                "android:apk-key-hash:$b64"
            }
        } catch (_: Throwable) {
            "android:apk-key-hash:unknown"
        }
    }

    private fun queryFileName(uri: Uri): String? {
        val resolver = getApplication<Application>().contentResolver
        resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0) return cursor.getString(idx)
            }
        }
        return null
    }

    private fun runAction(defaultSuccessMsg: String, block: suspend () -> Unit) {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null, statusMessage = null) }
            try {
                block()
                _uiState.update { state ->
                    state.copy(
                        isLoading = false,
                        statusMessage = state.statusMessage ?: defaultSuccessMsg,
                    )
                }
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        errorMessage = t.message ?: t.javaClass.simpleName,
                    )
                }
            }
        }
    }

    companion object {
        private const val KEY_RELAY_URL = "relay_url"
        private const val KEY_MANIFEST_SEQ = "manifest_seq"
        private const val KEY_MY_ALIAS = "my_alias"
        private const val KEY_MY_DISPLAY_NAME = "my_display_name"
        private const val KEY_TRUSTED_IACA_PEM = "trusted_iaca_pem"
        private const val KEY_OID4VP_SESSIONS = "oid4vp_sessions"
        private const val KEY_OID4VP_SESSION_JSON = "oid4vp_session_json"
        private const val KEY_OID4VP_JWE_KEY_JSON = "oid4vp_jwe_key_json"
        private const val KEY_OID4VP_QUERY_ID = "oid4vp_query_id"
        private val HEX_64_REGEX = Regex("^[0-9a-fA-F]{64}$")
    }
}
