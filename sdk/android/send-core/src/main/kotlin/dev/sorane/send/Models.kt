package dev.sorane.send

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement

@Serializable
data class RelayEndpoint(
    val priority: Int,
    val url: String,
    val provider: String,
)

@Serializable
enum class BlobHostingMode {
    @SerialName("relay_hosted")
    RELAY_HOSTED,

    @SerialName("sender_hosted")
    SENDER_HOSTED,
}

@Serializable
data class BlobRef(
    @SerialName("blob_id") val blobId: String,
    @SerialName("plain_sha256") val plainSha256: String,
    @SerialName("blob_key") val blobKey: String,
    @SerialName("blob_iv") val blobIv: String,
    val filename: String,
    @SerialName("mime_type") val mimeType: String,
    val size: Long,
    @SerialName("chunk_size") val chunkSize: Long? = null,
    @SerialName("chunk_count") val chunkCount: Long? = null,
    @SerialName("hosting_mode") val hostingMode: BlobHostingMode? = null,
    @SerialName("blob_url") val blobUrl: String? = null,
)

@Serializable
sealed class DeliveryBody {
    @Serializable
    @SerialName("text")
    data class Text(val text: String) : DeliveryBody()

    @Serializable
    @SerialName("inline")
    data class Inline(@SerialName("bytes_b64") val bytesB64: String) : DeliveryBody()

    @Serializable
    @SerialName("blob")
    data class Blob(@SerialName("blob_ref") val blobRef: BlobRef) : DeliveryBody()
}

@Serializable
data class DeliveryPayload(
    val kind: String,
    val filename: String? = null,
    val body: DeliveryBody,
    @SerialName("expires_at") val expiresAt: Long? = null,
)

@Serializable
data class SendResult(
    @SerialName("envelope_id") val envelopeId: String,
    @SerialName("submission_receipt") val submissionReceipt: JsonElement? = null,
)

data class InboxItem(
    val envelopeId: String,
    val senderDid: String,
    val docId: String,
    val contentType: String,
    val payload: DeliveryPayload,
    val receivedAt: Long,
)

@Serializable
data class AliasBindingRecord(
    val alias: String,
    val did: String,
    @SerialName("key_hash") val keyHash: String,
    @SerialName("display_name") val displayName: String? = null,
    val relays: List<RelayEndpoint> = emptyList(),
)

@Serializable
data class WellKnownSendDescriptor(
    val schema: String,
    val did: String,
    @SerialName("key_hash") val keyHash: String,
    val relays: List<RelayEndpoint> = emptyList(),
    val proof: String? = null,
)

@Serializable
enum class TrustLevel(val rank: Int) {
    @SerialName("unknown")
    UNKNOWN(0),

    @SerialName("unverified")
    UNVERIFIED(1),

    @SerialName("tofu")
    TOFU(2),

    @SerialName("verified")
    VERIFIED(3),
}

data class PullPolicy(
    val quarantineUnknownSenders: Boolean = true,
    val minTrustLevel: TrustLevel = TrustLevel.TOFU,
)

class SendException(message: String, cause: Throwable? = null) : Exception(message, cause)

class RelayStatusException(val status: Int, val body: String) :
    Exception("Relay returned status $status: $body")

class QuarantinedException :
    Exception("Blob quarantined: sender trust level below policy")
