package dev.sorane.send

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import uniffi.send_crypto_ffi.keyHashFromDidStr
import uniffi.send_crypto_ffi.verifyKeySuccessionJson

@Serializable
data class TofuEntry(
    val alias: String,
    val did: String,
    val keyHash: String,
    val relays: List<RelayEndpoint> = emptyList(),
)

/**
 * Local Trust-On-First-Use (TOFU) store pinning aliases to cryptographic key hashes.
 */
class TofuVault(
    private val entries: MutableMap<String, TofuEntry> = mutableMapOf(),
) {
    fun get(alias: String): TofuEntry? = entries[alias]

    fun allEntries(): List<TofuEntry> = entries.values.toList()

    fun pinOrVerify(
        alias: String,
        did: String,
        keyHash: String,
        relays: List<RelayEndpoint> = emptyList(),
    ): TofuEntry {
        val existing = entries[alias]
        if (existing != null && (existing.did != did || existing.keyHash != keyHash)) {
            throw SendException(
                "TOFU key mismatch for $alias: pinned ${existing.keyHash}, got $keyHash"
            )
        }
        val mergedRelays = if (relays.isNotEmpty()) relays else (existing?.relays ?: emptyList())
        val updated = TofuEntry(
            alias = alias,
            did = did,
            keyHash = keyHash,
            relays = mergedRelays,
        )
        entries[alias] = updated
        return updated
    }

    fun applyKeySuccession(alias: String, certJson: String): TofuEntry {
        verifyKeySuccessionJson(certJson)
        val obj = Json.parseToJsonElement(certJson).jsonObject
        val oldDid = obj["old_did"]?.jsonPrimitive?.content
            ?: throw SendException("Invalid KeySuccessionCert JSON: missing old_did")
        val newDid = obj["new_did"]?.jsonPrimitive?.content
            ?: throw SendException("Invalid KeySuccessionCert JSON: missing new_did")
        val existing = entries[alias]
            ?: throw SendException("No TOFU entry for $alias")
        if (existing.did != oldDid) {
            throw SendException(
                "TOFU key mismatch for $alias: pinned ${existing.did}, got $oldDid"
            )
        }
        val newHash = keyHashFromDidStr(newDid)
        val updated = existing.copy(did = newDid, keyHash = newHash)
        entries[alias] = updated
        return updated
    }

    fun toJson(): String = Json.encodeToString(entries.values.toList())

    companion object {
        fun fromJson(json: String): TofuVault {
            val list = Json.decodeFromString<List<TofuEntry>>(json)
            return TofuVault(list.associateBy { it.alias }.toMutableMap())
        }
    }
}
