package dev.sorane.send.app

import android.app.Application
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import dev.sorane.send.InboxItem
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
            _uiState.update { it.copy(errorMessage = "リレーには HTTPS の URL を指定してください。") }
            return
        }
        prefs.edit().putString(KEY_RELAY_URL, trimmed).apply()
        client = SendClient(trimmed)
        _uiState.update {
            it.copy(
                relayUrl = trimmed,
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

    fun sendUriAttachment(recipientInput: String, uri: Uri) {
        val target = recipientInput.trim()
        if (target.isEmpty()) return
        runAction("Attachment sent") {
            val resolver = getApplication<Application>().contentResolver
            val mimeType = resolver.getType(uri) ?: "application/octet-stream"
            val filename = queryFileName(uri) ?: "attachment.bin"
            val bytes = withContext(Dispatchers.IO) {
                resolver.openInputStream(uri)?.use { it.readBytes() }
                    ?: throw IllegalStateException("Cannot open selected file")
            }
            val keyHash = resolveRecipientKeyHash(target)
            val result = client.sendInline(
                sender = identity,
                recipientKeyHash = keyHash,
                bytes = bytes,
                contentType = mimeType,
                filename = filename,
            )
            _uiState.update {
                it.copy(statusMessage = "Sent '$filename' (${result.envelopeId.take(12)}...)")
            }
        }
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
