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
import dev.sorane.send.InboxItem
import dev.sorane.send.DeliveryBody
import dev.sorane.send.Oid4vpDcApiBridge
import dev.sorane.send.StorageBuckets
import dev.sorane.send.StorageBucketRegistration
import java.io.File
import dev.sorane.send.Oid4vpRequestPayload
import dev.sorane.send.Oid4vpResponsePayload
import dev.sorane.send.SendClient
import dev.sorane.send.SendIdentity
import dev.sorane.send.TofuEntry
import dev.sorane.send.TofuVault
import dev.sorane.send.X5ChainVerifier
import dev.sorane.send.android.AndroidSendStorage
import dev.sorane.send.android.DigitalCredentialPresenter
import kotlinx.coroutines.Dispatchers
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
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
    val trustedIacaPem: String = "",
    val hasPendingOid4vpSession: Boolean = false,
    val verifiedOid4vpResults: Map<String, String> = emptyMap(),
    val inbox: List<InboxItem> = emptyList(),
    val ackedIds: Set<String> = emptySet(),
    val tofuEntries: List<TofuEntry> = emptyList(),
    val buckets: StorageBuckets? = null,
    val savedAttachments: Set<String> = emptySet(),
    val isLoading: Boolean = false,
    val statusMessage: String? = null,
    val errorMessage: String? = null,
) {
    companion object {
        const val DEFAULT_RELAY_URL = BuildConfig.RELAY_URL
    }
}

class SendViewModel(application: Application) : AndroidViewModel(application) {
    private val prefs = application.getSharedPreferences("sorane_send_app_prefs", Context.MODE_PRIVATE)
    private val storage = AndroidSendStorage(application)
    private lateinit var identity: SendIdentity
    private lateinit var tofuVault: TofuVault
    private var client: SendClient

    private val _uiState = MutableStateFlow(SendUiState())
    val uiState: StateFlow<SendUiState> = _uiState.asStateFlow()

    init {
        val savedRelay = prefs.getString(KEY_RELAY_URL, null)
            ?.takeIf { BuildConfig.DEBUG || it.startsWith("https://", ignoreCase = true) }
            ?: SendUiState.DEFAULT_RELAY_URL
        val savedSeq = prefs.getLong(KEY_MANIFEST_SEQ, 0L)
        val savedPem = prefs.getString(KEY_TRUSTED_IACA_PEM, "") ?: ""
        val hasSession = loadStoredOid4vpSessions().isNotEmpty()
        val computedOrigin = computeAndroidAppOrigin(application)
        client = SendClient(savedRelay)

        identity = storage.loadOrCreateIdentity()
        tofuVault = storage.loadTofuVault()

        _uiState.update {
            it.copy(
                relayUrl = savedRelay,
                did = identity.did,
                keyHash = identity.keyHash,
                appOrigin = computedOrigin,
                manifestSeq = savedSeq,
                trustedIacaPem = savedPem,
                hasPendingOid4vpSession = hasSession,
                tofuEntries = tofuVault.allEntries(),
            )
        }
    }

    fun updateTrustedIacaPem(pem: String) {
        val trimmed = pem.trim()
        prefs.edit().putString(KEY_TRUSTED_IACA_PEM, trimmed).apply()
        val count = if (trimmed.isEmpty()) 0 else X5ChainVerifier.parseX509Pem(trimmed).size
        _uiState.update {
            it.copy(
                trustedIacaPem = trimmed,
                statusMessage = "Saved $count IACA root certificate(s)",
                errorMessage = null,
            )
        }
    }

    fun updateRelayUrl(newUrl: String) {
        val trimmed = newUrl.trim().trimEnd('/')
        if (trimmed.isEmpty()) return
        if (!BuildConfig.DEBUG && !trimmed.startsWith("https://", ignoreCase = true)) {
            _uiState.update { it.copy(errorMessage = "Enter an HTTPS URL for the relay.") }
            return
        }
        prefs.edit().putString(KEY_RELAY_URL, trimmed).apply()
        client = SendClient(trimmed)
        _uiState.update {
            it.copy(
                relayUrl = trimmed,
                buckets = null,
                statusMessage = "Relay URL updated",
                errorMessage = null,
            )
        }
    }

    fun clearBanner() {
        _uiState.update { it.copy(statusMessage = null, errorMessage = null) }
    }

    fun publishManifest() {
        runAction("Manifest published") {
            val nextSeq = _uiState.value.manifestSeq + 1L
            client.publishManifest(identity, seq = nextSeq)
            prefs.edit().putLong(KEY_MANIFEST_SEQ, nextSeq).apply()
            _uiState.update { it.copy(manifestSeq = nextSeq) }
        }
    }

    fun bindAlias(alias: String, displayName: String?) {
        val cleanAlias = alias.trim()
        if (cleanAlias.isEmpty()) return
        runAction("Alias '$cleanAlias' bound") {
            client.bindAlias(identity, cleanAlias, displayName?.trim()?.takeIf { it.isNotEmpty() })
        }
    }

    fun sendText(recipientInput: String, text: String) {
        val target = recipientInput.trim()
        if (target.isEmpty() || text.isEmpty()) return
        runAction("Message sent") {
            val keyHash = resolveRecipientKeyHash(target)
            val result = client.sendText(identity, keyHash, text)
            _uiState.update {
                it.copy(statusMessage = "Sent (envelope ${result.envelopeId.take(12)}...)")
            }
        }
    }

    fun sendUriAttachment(recipientInput: String, uri: Uri, storageId: String?) {
        val target = recipientInput.trim()
        if (target.isEmpty()) return
        runAction("Attachment sent") {
            val resolver = getApplication<Application>().contentResolver
            val keyHash = resolveRecipientKeyHash(target)
            val mimeType = resolver.getType(uri) ?: "application/octet-stream"
            val filename = queryFileName(uri) ?: "attachment.bin"
            withContext(Dispatchers.IO) {
                val size = resolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)?.use {
                    if (it.moveToFirst() && !it.isNull(0)) it.getLong(0) else null
                } ?: resolver.openAssetFileDescriptor(uri, "r")?.use { it.length }
                require(size != null && size >= 0) { "Could not determine the file size" }
                resolver.openInputStream(uri)?.use { source ->
                    client.sendFile(identity, keyHash, source, size, filename, mimeType, storageId)
                } ?: error("Could not open the file")
            }
        }
    }

    fun saveAttachment(item: InboxItem, destination: Uri) = runAction("Attachment saved") {
        val app = getApplication<Application>()
        withContext(Dispatchers.IO) {
            try {
                when (val body = item.payload.body) {
                    is DeliveryBody.Inline -> app.contentResolver.openOutputStream(destination, "wt")?.use {
                        it.write(java.util.Base64.getUrlDecoder().decode(body.bytesB64))
                    } ?: error("Could not open the destination")
                    is DeliveryBody.Blob -> {
                        val temp = File.createTempFile("send-attachment-", ".tmp", app.cacheDir)
                        try {
                            temp.outputStream().use { client.downloadBlobTo(identity, body.blobRef, item.docId, it) }
                            app.contentResolver.openOutputStream(destination, "wt")?.use { output ->
                                temp.inputStream().use { it.copyTo(output) }
                            } ?: error("Could not open the destination")
                        } finally {
                            temp.delete()
                        }
                    }
                    else -> error("No attachment found")
                }
            } catch (error: Exception) {
                runCatching { app.contentResolver.delete(destination, null, null) }
                throw error
            }
        }
        _uiState.update { it.copy(savedAttachments = it.savedAttachments + item.envelopeId) }
    }

    fun loadStorageBuckets() = runAction("Storage buckets updated") { reloadStorageBuckets() }

    fun addStorageBucket(input: StorageBucketRegistration) = runAction("Storage bucket registered") {
        client.registerStorageBucket(identity, input)
        reloadStorageBuckets()
    }

    fun setDefaultStorageBucket(id: String?) = runAction("Default storage bucket updated") {
        client.setDefaultStorageBucket(identity, id)
        reloadStorageBuckets()
    }

    fun disableStorageBucket(id: String) = runAction("Storage bucket disabled") {
        client.disableStorageBucket(identity, id)
        reloadStorageBuckets()
    }

    private suspend fun reloadStorageBuckets() {
        val buckets = client.storageBuckets(identity)
        _uiState.update { it.copy(buckets = buckets) }
    }

    fun refreshInbox() {
        runAction("Inbox refreshed") {
            val items = client.fetchInbox(identity)
            _uiState.update { it.copy(inbox = items) }
        }
    }

    fun ackEnvelope(envelopeId: String) {
        runAction("Receipt sent") {
            client.ackEnvelope(identity, envelopeId)
            _uiState.update { it.copy(ackedIds = it.ackedIds + envelopeId) }
        }
    }

    fun sendOid4vpRequest(
        recipientInput: String,
        docType: String,
        namespace: String,
        claimNames: List<String>,
        expectedOriginInput: String? = null,
    ) {
        val cleanClaims = claimNames.map { it.trim() }.filter { it.isNotEmpty() }
        if (cleanClaims.isEmpty()) return
        runAction("OID4VP request sent") {
            val (holderDid, keyHash) = resolveRecipientDidAndKeyHash(recipientInput.trim())
            val origin = expectedOriginInput?.trim()?.takeIf { it.isNotEmpty() }
                ?: _uiState.value.appOrigin
            val queryId = "mdl"
            val claims = cleanClaims.map { DcqlClaimDto(namespace = namespace.trim(), claimName = it) }
            val dcql = Oid4vpDcApiBridge.buildMinimalDcqlQuery(
                queryId = queryId,
                docType = docType.trim(),
                claims = claims,
            )
            val saltBytes = ByteArray(16).also { SecureRandom().nextBytes(it) }
            val saltHex = saltBytes.joinToString("") { "%02x".format(it) }
            val sessionId = "sess-${UUID.randomUUID()}"
            val expiresAt = Instant.now().epochSecond + 600L

            val sessionJson = Oid4vpDcApiBridge.createVerifierSessionJson(
                sessionId = sessionId,
                verifierDid = identity.did,
                expectedHolderDid = holderDid,
                expectedOrigin = origin,
                clientId = origin,
                saltHex = saltHex,
                allowedClaims = claims,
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

            val req = Oid4vpRequestPayload(
                protocol = "openid4vp-v1-unsigned",
                nonce = boundNonce,
                clientId = origin,
                dcqlQueryJson = dcql,
                ephemeralPublicJwkJson = ephPubJwkJson,
            )
            val result = client.sendOid4vpRequest(identity, keyHash, req)
            _uiState.update {
                it.copy(
                    hasPendingOid4vpSession = true,
                    statusMessage = "Sent OID4VP request (${result.envelopeId.take(12)}...)",
                )
            }
        }
    }

    fun verifyOid4vpResponse(
        envelopeId: String,
        senderDid: String,
        responseJsonText: String,
    ) {
        runAction("OID4VP response verified") {
            val sessions = loadStoredOid4vpSessions()
            if (sessions.isEmpty()) {
                throw IllegalStateException("No pending OID4VP Verifier session stored")
            }
            val pem = _uiState.value.trustedIacaPem
            val roots = if (pem.isNotBlank()) X5ChainVerifier.parseX509Pem(pem) else emptyList()
            if (roots.isEmpty()) {
                throw IllegalStateException("Configure Trusted IACA Root PEM in Identity tab before verifying")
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
            val ok = verified ?: throw (lastError ?: IllegalStateException("OID4VP verification failed"))
            val updated = sessions.map { s ->
                if (s.sessionId == matchedSessionId) s.copy(sessionJson = ok.updatedSessionJson) else s
            }
            saveStoredOid4vpSessions(updated)

            val summary = ok.documents.joinToString("\n") { doc ->
                "${doc.docType} (${doc.validFrom ?: "?"} .. ${doc.validUntil ?: "?"}): ${doc.claimsJson}"
            }
            _uiState.update { state ->
                state.copy(
                    verifiedOid4vpResults = state.verifiedOid4vpResults + (envelopeId to summary),
                    statusMessage = "Verified ${ok.documents.size} mdoc document(s)",
                )
            }
        }
    }

    private fun loadStoredOid4vpSessions(): List<StoredOid4vpSession> {
        val raw = prefs.getString(KEY_OID4VP_SESSIONS, null)
        if (!raw.isNullOrBlank()) {
            return runCatching {
                Json { ignoreUnknownKeys = true }.decodeFromString<List<StoredOid4vpSession>>(raw)
            }.getOrDefault(emptyList())
        }
        val legacySession = prefs.getString(KEY_OID4VP_SESSION_JSON, null) ?: return emptyList()
        val legacyJwe = prefs.getString(KEY_OID4VP_JWE_KEY_JSON, null) ?: return emptyList()
        val legacyQueryId = prefs.getString(KEY_OID4VP_QUERY_ID, "mdl") ?: "mdl"
        return listOf(
            StoredOid4vpSession(
                sessionId = "legacy",
                expectedHolderDid = "",
                sessionJson = legacySession,
                jweKeyJson = legacyJwe,
                queryId = legacyQueryId,
            ),
        )
    }

    private fun saveStoredOid4vpSessions(sessions: List<StoredOid4vpSession>) {
        prefs.edit()
            .putString(KEY_OID4VP_SESSIONS, Json.encodeToString(sessions))
            .apply()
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
        val record = client.resolveAlias(input)
        tofuVault.pinOrVerify(input, record.did, record.keyHash, record.relays)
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

    private suspend fun resolveRecipientKeyHash(input: String): String {
        if (HEX_64_REGEX.matches(input)) {
            return input.lowercase()
        }
        if (input.startsWith("web:")) {
            val desc = client.resolveWellKnown(input)
            tofuVault.pinOrVerify(input, desc.did, desc.keyHash, desc.relays)
            storage.saveTofuVault(tofuVault)
            _uiState.update { it.copy(tofuEntries = tofuVault.allEntries()) }
            return desc.keyHash
        }
        val record = client.resolveAlias(input)
        tofuVault.pinOrVerify(input, record.did, record.keyHash, record.relays)
        storage.saveTofuVault(tofuVault)
        _uiState.update { it.copy(tofuEntries = tofuVault.allEntries()) }
        return record.keyHash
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

    fun presentAndRespondOid4vp(
        activityContext: Context,
        senderDid: String,
        requestJsonText: String,
    ) {
        runAction("Digital Credential presented") {
            val req = Json { ignoreUnknownKeys = true }
                .decodeFromString<Oid4vpRequestPayload>(requestJsonText)
            val presenter = DigitalCredentialPresenter(getApplication())
            val response = presenter.presentCredential(activityContext, req)
            val recipientKeyHash = SendIdentity.keyHashFromDid(senderDid)
            client.sendOid4vpResponse(identity, recipientKeyHash, response)
        }
    }

    companion object {
        private const val KEY_RELAY_URL = "relay_url"
        private const val KEY_MANIFEST_SEQ = "manifest_seq"
        private const val KEY_TRUSTED_IACA_PEM = "trusted_iaca_pem"
        private const val KEY_OID4VP_SESSIONS = "oid4vp_sessions"
        private const val KEY_OID4VP_SESSION_JSON = "oid4vp_session_json"
        private const val KEY_OID4VP_JWE_KEY_JSON = "oid4vp_jwe_key_json"
        private const val KEY_OID4VP_QUERY_ID = "oid4vp_query_id"
        private val HEX_64_REGEX = Regex("^[0-9a-fA-F]{64}$")
    }
}
