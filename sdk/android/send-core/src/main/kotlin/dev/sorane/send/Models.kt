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
    @SerialName("cipher_sha256") val cipherSha256: String? = null,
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
data class ApprovalAttestationDto(
    val schema: String = "sorane.delivery.approval.v1",
    @SerialName("approved_by_did") val approvedByDid: String,
    @SerialName("recipient_did") val recipientDid: String,
    @SerialName("doc_sha256") val docSha256: String,
    @SerialName("delegation_digest") val delegationDigest: String,
    @SerialName("approved_at") val approvedAt: Long,
    val proof: String,
)

@Serializable
data class ActorRuntimeMetaDto(
    val client: String? = null,
    val skill: String? = null,
    @SerialName("task_id") val taskId: String? = null,
)

@Serializable
data class ActorClaimDto(
    @SerialName("actor_type") val actorType: String,
    @SerialName("actor_did") val actorDid: String,
    @SerialName("on_behalf_of") val onBehalfOf: String,
    @SerialName("signing_key_id") val signingKeyId: String,
    @SerialName("delegation_digest") val delegationDigest: String,
    @SerialName("delegation_vc") val delegationVc: JsonElement? = null,
    val runtime: ActorRuntimeMetaDto? = null,
    @SerialName("human_approval") val humanApproval: ApprovalAttestationDto? = null,
)

@Serializable
data class AgentApprovalRequestDto(
    val kind: String = "agent.approval.request",
    @SerialName("request_id") val requestId: String? = null,
    @SerialName("draft_id") val draftId: String? = null,
    @SerialName("agent_did") val agentDid: String? = null,
    @SerialName("recipient_did") val recipientDid: String,
    @SerialName("recipient_label") val recipientLabel: String? = null,
    @SerialName("doc_sha256") val docSha256: String,
    @SerialName("delegation_digest") val delegationDigest: String,
    @SerialName("agent_label") val agentLabel: String? = null,
    val summary: String? = null,
    @SerialName("requested_at") val requestedAt: Long? = null,
    @SerialName("reply_to_did") val replyToDid: String? = null,
)

@Serializable
data class DeliveryPayload(
    val kind: String,
    val filename: String? = null,
    val body: DeliveryBody,
    @SerialName("expires_at") val expiresAt: Long? = null,
    val act: ActorClaimDto? = null,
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

@Serializable
data class StorageBucket(
    val id: String,
    val label: String,
    val endpoint: String,
    val bucket: String,
    val region: String,
    val forcePathStyle: Boolean,
    val maxFileBytes: Long,
    val active: Boolean,
)

@Serializable
data class StorageBuckets(
    val buckets: List<StorageBucket>,
    @SerialName("default_id") val defaultId: String? = null,
)

@Serializable
internal data class RegisteredStorageBucket(val bucket: StorageBucket)

@Serializable
data class StorageBucketRegistration(
    val label: String,
    val endpoint: String,
    val bucket: String,
    val region: String,
    @SerialName("force_path_style") val forcePathStyle: Boolean? = null,
    @SerialName("access_key_id") val accessKeyId: String,
    @SerialName("secret_access_key") val secretAccessKey: String,
)
