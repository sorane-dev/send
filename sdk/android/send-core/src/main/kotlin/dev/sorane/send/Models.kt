package dev.sorane.send

import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.descriptors.buildClassSerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonEncoder
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put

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

/**
 * Serializer for [DeliveryPayload] that emits the canonical flat JSON Schema format
 * (`{ kind, filename?, text?, body_bytes?, blob_ref?, call_id?, expires_at?, act? }`)
 * and accepts both flat JSON Schema payloads and legacy nested `{ body: { type, ... } }` payloads.
 */
object DeliveryPayloadSerializer : KSerializer<DeliveryPayload> {
    override val descriptor: SerialDescriptor = buildClassSerialDescriptor("dev.sorane.send.DeliveryPayload")

    override fun serialize(encoder: Encoder, value: DeliveryPayload) {
        val jsonEncoder = encoder as? JsonEncoder
            ?: throw SerializationException("DeliveryPayloadSerializer only supports JSON encoding")
        val json = jsonEncoder.json
        val obj = buildJsonObject {
            put("kind", value.kind)
            value.filename?.let { put("filename", it) }
            when (val body = value.body) {
                is DeliveryBody.Text -> put("text", body.text)
                is DeliveryBody.Inline -> put("body_bytes", body.bytesB64)
                is DeliveryBody.Blob -> put("blob_ref", json.encodeToJsonElement(BlobRef.serializer(), body.blobRef))
            }
            value.callId?.let { put("call_id", it) }
            value.expiresAt?.let { put("expires_at", it) }
            value.act?.let { put("act", json.encodeToJsonElement(ActorClaimDto.serializer(), it)) }
        }
        jsonEncoder.encodeJsonElement(obj)
    }

    override fun deserialize(decoder: Decoder): DeliveryPayload {
        val jsonDecoder = decoder as? JsonDecoder
            ?: throw SerializationException("DeliveryPayloadSerializer only supports JSON decoding")
        val json = jsonDecoder.json
        val obj = jsonDecoder.decodeJsonElement().jsonObject
        val kind = obj["kind"]?.jsonPrimitive?.contentOrNull
            ?: throw SerializationException("DeliveryPayload missing required field 'kind'")
        val filename = obj["filename"]?.jsonPrimitive?.contentOrNull
        val callId = obj["call_id"]?.jsonPrimitive?.contentOrNull
        val expiresAt = obj["expires_at"]?.jsonPrimitive?.longOrNull
        val act = obj["act"]?.let { json.decodeFromJsonElement(ActorClaimDto.serializer(), it) }

        val body: DeliveryBody = when {
            obj.containsKey("body") && obj["body"] is JsonObject -> {
                val bodyObj = obj["body"]!!.jsonObject
                when (val type = bodyObj["type"]?.jsonPrimitive?.contentOrNull) {
                    "text" -> DeliveryBody.Text(
                        text = bodyObj["text"]?.jsonPrimitive?.contentOrNull
                            ?: throw SerializationException("DeliveryBody.Text missing 'text'"),
                    )
                    "inline" -> DeliveryBody.Inline(
                        bytesB64 = bodyObj["bytes_b64"]?.jsonPrimitive?.contentOrNull
                            ?: bodyObj["data_b64"]?.jsonPrimitive?.contentOrNull
                            ?: throw SerializationException("DeliveryBody.Inline missing 'bytes_b64'"),
                    )
                    "blob" -> {
                        val refEl = bodyObj["blob_ref"]
                            ?: throw SerializationException("DeliveryBody.Blob missing 'blob_ref'")
                        DeliveryBody.Blob(json.decodeFromJsonElement(BlobRef.serializer(), refEl))
                    }
                    else -> throw SerializationException("Unsupported legacy DeliveryBody type: $type")
                }
            }
            obj["blob_ref"] != null -> {
                DeliveryBody.Blob(json.decodeFromJsonElement(BlobRef.serializer(), obj["blob_ref"]!!))
            }
            obj["body_bytes"] != null -> {
                DeliveryBody.Inline(
                    bytesB64 = obj["body_bytes"]!!.jsonPrimitive.contentOrNull
                        ?: throw SerializationException("DeliveryPayload 'body_bytes' must be a string"),
                )
            }
            obj["text"] != null -> {
                DeliveryBody.Text(
                    text = obj["text"]!!.jsonPrimitive.contentOrNull
                        ?: throw SerializationException("DeliveryPayload 'text' must be a string"),
                )
            }
            else -> DeliveryBody.Text("")
        }

        return DeliveryPayload(
            kind = kind,
            filename = filename,
            body = body,
            expiresAt = expiresAt,
            act = act,
            callId = callId,
        )
    }
}

@Serializable(with = DeliveryPayloadSerializer::class)
data class DeliveryPayload(
    val kind: String,
    val filename: String? = null,
    val body: DeliveryBody,
    @SerialName("expires_at") val expiresAt: Long? = null,
    val act: ActorClaimDto? = null,
    @SerialName("call_id") val callId: String? = null,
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
    val verifiedActorJson: String? = null,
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
