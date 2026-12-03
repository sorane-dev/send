package dev.sorane.send.app

import android.app.Application
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import dev.sorane.send.InboxItem
import dev.sorane.send.DeliveryBody
import dev.sorane.send.StorageBuckets
import dev.sorane.send.StorageBucketRegistration
import java.io.File
import dev.sorane.send.Oid4vpRequestPayload
import dev.sorane.send.SendClient
import dev.sorane.send.SendIdentity
import dev.sorane.send.TofuEntry
import dev.sorane.send.TofuVault
import dev.sorane.send.android.AndroidSendStorage
import dev.sorane.send.android.DigitalCredentialPresenter
import kotlinx.coroutines.Dispatchers
import kotlinx.serialization.json.Json
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class SendUiState(
    val relayUrl: String = DEFAULT_RELAY_URL,
    val did: String = "",
    val keyHash: String = "",
    val manifestSeq: Long = 0L,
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
        client = SendClient(savedRelay)

        identity = storage.loadOrCreateIdentity()
        tofuVault = storage.loadTofuVault()

        _uiState.update {
            it.copy(
                relayUrl = savedRelay,
                did = identity.did,
                keyHash = identity.keyHash,
                manifestSeq = savedSeq,
                tofuEntries = tofuVault.allEntries(),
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

    companion object {
        private const val KEY_RELAY_URL = "relay_url"
        private const val KEY_MANIFEST_SEQ = "manifest_seq"
        private val HEX_64_REGEX = Regex("^[0-9a-fA-F]{64}$")
    }
}
