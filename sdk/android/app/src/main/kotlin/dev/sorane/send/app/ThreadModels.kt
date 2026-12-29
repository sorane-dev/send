// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import dev.sorane.send.android.AndroidSendStorage
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.json.JSONArray
import org.json.JSONObject

internal const val MY_NUMBER_MDOC_TYPE = "jp.go.digital.mynumber.1"

data class ThreadPeer(
    val peerId: String,
    val did: String? = null,
    val displayName: String,
    val alias: String? = null,
    val trustLevel: String = "tofu", // "self" | "verified" | "tofu" | "unverified"
)

data class ThreadMessage(
    val id: String,
    val peerId: String,
    val direction: String, // "in" | "out"
    val kind: String, // "text" | "inline" | "blob" | "oid4vp.request" | "oid4vp.response" | "credential.disclosure"
    val text: String? = null,
    val filename: String? = null,
    val contentType: String? = null,
    val fileSize: Long? = null,
    val docId: String? = null,
    val rawPayloadJson: String? = null,
    val verifiedSummary: String? = null,
    val disclosedClaims: Map<String, String> = emptyMap(),
    val disclosureSource: String? = null,
    val timestampMs: Long,
    val acked: Boolean = false,
    val saved: Boolean = false,
    val fulfilled: Boolean = false,
)

data class ConversationThread(
    val peer: ThreadPeer,
    val messages: List<ThreadMessage>,
    val unreadCount: Int = 0,
) {
    val lastMessage: ThreadMessage? get() = messages.lastOrNull()
    val lastTimestampMs: Long get() = lastMessage?.timestampMs ?: 0L
    val hasPendingCredentialRequest: Boolean
        get() = messages.any { it.direction == "in" && it.kind == "oid4vp.request" && !it.fulfilled }
}

data class RequestedClaimSpec(
    val key: String,
    val label: String,
    val sensitive: Boolean,
    val namespace: String? = null,
)

data class ParsedCredentialRequest(
    val docType: String?,
    val claims: List<RequestedClaimSpec>,
    val requestsIndividualNumber: Boolean,
    val statutoryLawName: String? = null,
    val statutoryPurpose: String? = null,
)

object CredentialPayloadCodec {
    const val KIND_SELECTIVE_DISCLOSURE = "credential.disclosure"

    fun parseOid4vpRequest(rawJson: String?, documentType: String? = null): ParsedCredentialRequest {
        if (rawJson.isNullOrBlank()) {
            return ParsedCredentialRequest(null, emptyList(), false)
        }
        return runCatching {
            val root = Json.parseToJsonElement(rawJson) as JsonObject
            val basis = root["statutory_basis"] as? JsonObject
            val dcql = root["dcql_query_json"].queryObject() ?: root["dcql_query"].queryObject() ?: root
            val credentials = (dcql["credentials"] as? JsonArray).orEmpty().filterIsInstance<JsonObject>()
            fun docType(credential: JsonObject): String? = (credential["meta"] as? JsonObject)?.string("doctype_value")
            val selected = if (documentType == null) {
                credentials.take(1)
            } else {
                credentials.filter { docType(it) == documentType }
            }
            val specs = selected.flatMap { credential ->
                (credential["claims"] as? JsonArray).orEmpty().mapNotNull { element ->
                    val claim = element as JsonObject
                    val path = claim["path"] as? JsonArray
                    val key = path?.lastOrNull()?.stringValue() ?: claim.string("claim_name")
                    key?.let {
                        RequestedClaimSpec(
                            key = it,
                            label = friendlyClaimLabel(it),
                            sensitive = isSensitiveClaimKey(it),
                            namespace = path?.takeIf { p -> p.size == 2 }?.get(0)?.stringValue(),
                        )
                    }
                }
            }
            val requestsIndividualNumber = credentials.any { credential ->
                (credential["claims"] as? JsonArray).orEmpty().any { element ->
                    val claim = element as? JsonObject ?: return@any false
                    val path = claim["path"] as? JsonArray
                    isSensitiveClaimKey(claim.string("claim_name").orEmpty()) ||
                        (path?.drop(1).orEmpty().any { isSensitiveClaimKey(it.stringValue().orEmpty()) })
                }
            }
            ParsedCredentialRequest(
                docType = selected.firstOrNull()?.let(::docType),
                claims = specs,
                requestsIndividualNumber = requestsIndividualNumber,
                statutoryLawName = basis?.string("law_name"),
                statutoryPurpose = basis?.string("purpose"),
            )
        }.getOrDefault(ParsedCredentialRequest(null, emptyList(), false))
    }

    private fun JsonObject.string(key: String): String? = get(key).stringValue()

    private fun JsonElement?.stringValue(): String? =
        (this as? JsonPrimitive)?.takeIf { it.isString && it.content.isNotBlank() }?.content

    private fun JsonElement?.queryObject(): JsonObject? =
        (this as? JsonObject) ?: stringValue()?.let { Json.parseToJsonElement(it) as JsonObject }

    fun encodeSelectiveDisclosure(
        source: String,
        documentKind: String,
        claims: Map<String, String>,
        requestEnvelopeId: String?,
    ): String {
        val obj = JSONObject()
        obj.put("schema", "sorane.credential.disclosure.v1")
        obj.put("source", source)
        obj.put("document_kind", documentKind)
        requestEnvelopeId?.let { obj.put("in_reply_to", it) }
        val claimsObj = JSONObject()
        claims.forEach { (k, v) -> claimsObj.put(k, v) }
        obj.put("claims", claimsObj)
        return obj.toString()
    }

    fun decodeSelectiveDisclosure(rawJson: String?): Pair<String?, Map<String, String>> {
        if (rawJson.isNullOrBlank()) return null to emptyMap()
        return runCatching {
            val obj = JSONObject(rawJson)
            val source = obj.optString("source").takeIf { it.isNotBlank() }
            val claimsObj = obj.optJSONObject("claims")
            val map = linkedMapOf<String, String>()
            if (claimsObj != null) {
                val keys = claimsObj.keys()
                while (keys.hasNext()) {
                    val key = keys.next()
                    map[key] = claimsObj.optString(key)
                }
            }
            source to map
        }.getOrDefault(null to emptyMap())
    }

    fun friendlyClaimLabel(key: String): String = when (key.lowercase()) {
        "name", "full_name" -> "氏名"
        "family_name" -> "姓"
        "given_name" -> "名"
        "date_of_birth", "birth_date" -> "生年月日"
        "address", "resident_address" -> "住所"
        "sex", "gender" -> "性別"
        "nationality" -> "国籍"
        "expiry_date" -> "有効期限"
        "individual_number", "my_number", "personal_number" -> "個人番号（12桁）"
        "portrait" -> "顔写真"
        else -> key
    }

    internal val ordinaryClaimKeys = setOf("name", "date_of_birth", "address", "sex", "nationality", "expiry_date")

    internal fun myNumberDisclosureKeys(request: ParsedCredentialRequest): Set<String> {
        if (request.docType != MY_NUMBER_MDOC_TYPE || request.requestsIndividualNumber) return emptySet()
        return request.claims.filter { it.namespace == MY_NUMBER_MDOC_TYPE }.mapNotNull { claim ->
            when (claim.key.lowercase()) {
                "name", "full_name" -> "name"
                "date_of_birth", "birth_date" -> "date_of_birth"
                "address", "resident_address" -> "address"
                "sex", "gender" -> "sex"
                else -> null
            }
        }.toSet()
    }

    fun isSensitiveClaimKey(key: String): Boolean {
        val compact = key.trim().lowercase().filter { it.isLetterOrDigit() }
        return listOf("individualnumber", "mynumber", "personalnumber", "kojinbango").any { compact.endsWith(it) }
    }
}

internal data class MyNumberPresentationRequest(
    val peer: ThreadPeer,
    val timestampMs: Long,
    val claims: List<RequestedClaimSpec>,
    val purpose: String?,
)

internal fun pendingMyNumberPresentationRequests(threads: List<ConversationThread>): List<MyNumberPresentationRequest> =
    threads.flatMap { thread ->
        thread.messages.mapNotNull { message ->
            if (message.direction != "in" || message.kind != "oid4vp.request" || message.fulfilled) return@mapNotNull null
            val request = CredentialPayloadCodec.parseOid4vpRequest(message.rawPayloadJson, MY_NUMBER_MDOC_TYPE)
            if (request.docType == null) return@mapNotNull null
            MyNumberPresentationRequest(
                peer = thread.peer,
                timestampMs = message.timestampMs,
                claims = request.claims.distinctBy { it.key },
                purpose = request.statutoryPurpose,
            )
        }
    }.sortedByDescending { it.timestampMs }

/**
 * Keystore-backed encrypted local persistence for conversation peers and message threads.
 */
class AndroidThreadStore(private val storage: AndroidSendStorage) {
    data class Snapshot(
        val peers: Map<String, ThreadPeer>,
        val messages: List<ThreadMessage>,
        val unreadCounts: Map<String, Int>,
    )

    fun load(): Snapshot {
        val raw = storage.loadEncryptedString(KEY_THREADS_V1) ?: return Snapshot(emptyMap(), emptyList(), emptyMap())
        return runCatching {
            val root = JSONObject(raw)
            val peersMap = linkedMapOf<String, ThreadPeer>()
            val peersArr = root.optJSONArray("peers")
            if (peersArr != null) {
                for (i in 0 until peersArr.length()) {
                    val p = peersArr.getJSONObject(i)
                    val peerId = p.getString("peerId")
                    peersMap[peerId] = ThreadPeer(
                        peerId = peerId,
                        did = p.optString("did").takeIf { it.isNotBlank() },
                        displayName = p.getString("displayName"),
                        alias = p.optString("alias").takeIf { it.isNotBlank() },
                        trustLevel = p.optString("trustLevel", "tofu"),
                    )
                }
            }
            val messagesList = mutableListOf<ThreadMessage>()
            val msgArr = root.optJSONArray("messages")
            if (msgArr != null) {
                for (i in 0 until msgArr.length()) {
                    val m = msgArr.getJSONObject(i)
                    val claimsMap = linkedMapOf<String, String>()
                    val claimsObj = m.optJSONObject("disclosedClaims")
                    if (claimsObj != null) {
                        val keys = claimsObj.keys()
                        while (keys.hasNext()) {
                            val k = keys.next()
                            claimsMap[k] = claimsObj.optString(k)
                        }
                    }
                    messagesList.add(
                        ThreadMessage(
                            id = m.getString("id"),
                            peerId = m.getString("peerId"),
                            direction = m.getString("direction"),
                            kind = m.getString("kind"),
                            text = m.optString("text").takeIf { it.isNotEmpty() },
                            filename = m.optString("filename").takeIf { it.isNotEmpty() },
                            contentType = m.optString("contentType").takeIf { it.isNotEmpty() },
                            fileSize = if (m.has("fileSize") && !m.isNull("fileSize")) m.getLong("fileSize") else null,
                            docId = m.optString("docId").takeIf { it.isNotEmpty() },
                            rawPayloadJson = m.optString("rawPayloadJson").takeIf { it.isNotEmpty() },
                            verifiedSummary = m.optString("verifiedSummary").takeIf { it.isNotEmpty() },
                            disclosedClaims = claimsMap,
                            disclosureSource = m.optString("disclosureSource").takeIf { it.isNotEmpty() },
                            timestampMs = m.getLong("timestampMs"),
                            acked = m.optBoolean("acked", false),
                            saved = m.optBoolean("saved", false),
                            fulfilled = m.optBoolean("fulfilled", false),
                        ),
                    )
                }
            }
            val unreadMap = mutableMapOf<String, Int>()
            val unreadObj = root.optJSONObject("unread")
            if (unreadObj != null) {
                val keys = unreadObj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    unreadMap[k] = unreadObj.optInt(k, 0)
                }
            }
            Snapshot(peersMap, messagesList, unreadMap)
        }.getOrDefault(Snapshot(emptyMap(), emptyList(), emptyMap()))
    }

    fun save(snapshot: Snapshot) {
        val root = JSONObject()
        val peersArr = JSONArray()
        snapshot.peers.values.forEach { p ->
            peersArr.put(
                JSONObject().apply {
                    put("peerId", p.peerId)
                    p.did?.let { put("did", it) }
                    put("displayName", p.displayName)
                    p.alias?.let { put("alias", it) }
                    put("trustLevel", p.trustLevel)
                },
            )
        }
        root.put("peers", peersArr)

        val msgArr = JSONArray()
        snapshot.messages.takeLast(500).forEach { m ->
            msgArr.put(
                JSONObject().apply {
                    put("id", m.id)
                    put("peerId", m.peerId)
                    put("direction", m.direction)
                    put("kind", m.kind)
                    m.text?.let { put("text", it) }
                    m.filename?.let { put("filename", it) }
                    m.contentType?.let { put("contentType", it) }
                    m.fileSize?.let { put("fileSize", it) }
                    m.docId?.let { put("docId", it) }
                    m.rawPayloadJson?.let { put("rawPayloadJson", it) }
                    m.verifiedSummary?.let { put("verifiedSummary", it) }
                    if (m.disclosedClaims.isNotEmpty()) {
                        val cObj = JSONObject()
                        m.disclosedClaims.forEach { (k, v) -> cObj.put(k, v) }
                        put("disclosedClaims", cObj)
                    }
                    m.disclosureSource?.let { put("disclosureSource", it) }
                    put("timestampMs", m.timestampMs)
                    put("acked", m.acked)
                    put("saved", m.saved)
                    put("fulfilled", m.fulfilled)
                },
            )
        }
        root.put("messages", msgArr)

        val unreadObj = JSONObject()
        snapshot.unreadCounts.forEach { (k, v) -> if (v > 0) unreadObj.put(k, v) }
        root.put("unread", unreadObj)

        storage.saveEncryptedString(KEY_THREADS_V1, root.toString())
    }

    companion object {
        private const val KEY_THREADS_V1 = "local_threads_store_v1"
    }
}
