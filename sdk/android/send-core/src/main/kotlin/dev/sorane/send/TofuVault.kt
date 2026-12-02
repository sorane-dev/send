package dev.sorane.send

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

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

    fun toJson(): String = Json.encodeToString(entries.values.toList())

    companion object {
        fun fromJson(json: String): TofuVault {
            val list = Json.decodeFromString<List<TofuEntry>>(json)
            return TofuVault(list.associateBy { it.alias }.toMutableMap())
        }
    }
}
