package dev.sorane.send

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

@Serializable
enum class ChannelKind {
    @SerialName("relationship") RELATIONSHIP,
    @SerialName("thread") THREAD,
}

@Serializable
enum class EstablishmentPrimitive {
    @SerialName("invite") INVITE,
    @SerialName("knock") KNOCK,
}

@Serializable
enum class PrivacyTier {
    @SerialName("standard") STANDARD,
    @SerialName("high") HIGH,
}

@Serializable
enum class ChannelStatus(val rank: Int) {
    @SerialName("invited") INVITED(0),
    @SerialName("pending_verification") PENDING_VERIFICATION(1),
    @SerialName("active") ACTIVE(2),
    @SerialName("muted") MUTED(3),
    @SerialName("archived") ARCHIVED(4),
    @SerialName("revoked") REVOKED(5);

    fun canAcceptDelivery(): Boolean = this == ACTIVE || this == MUTED

    companion object {
        /** Join-Semilattice for multi-device ContactVault sync (Revocation Wins). */
        fun join(a: ChannelStatus, b: ChannelStatus): ChannelStatus =
            if (b.rank > a.rank) b else a
    }
}

@Serializable
enum class SocialTrustLevel {
    @SerialName("self_asserted") SELF_ASSERTED,
    @SerialName("idp_verified") IDP_VERIFIED,
    @SerialName("vc_attested") VC_ATTESTED,
}

@Serializable
data class KeyScope(
    val kind: String, // "personal" | "org_duty" | "role_restricted"
    @SerialName("allowed_roles") val allowedRoles: List<String> = emptyList(),
) {
    companion object {
        val Personal = KeyScope("personal")
        val OrgDuty = KeyScope("org_duty")
        fun roleRestricted(vararg roles: String) = KeyScope("role_restricted", roles.toList())
    }
}

sealed class ChannelActor {
    data class Principal(val did: String) : ChannelActor()
    data class Delegate(val principalDid: String, val actorDid: String) : ChannelActor()
}

enum class ChannelRootOp {
    REVOKE_PRINCIPAL_CHANNEL,
    REMOVE_PRINCIPAL_KEY,
    ADD_OR_REMOVE_DELEGATE_KEY,
}

@Serializable
data class ScopedEncryptionKey(
    val id: String,
    val alg: String,
    val role: String? = null,
    val retiring: Boolean = false,
)

@Serializable
data class InviteStateRecord(
    @SerialName("invite_nonce") val inviteNonce: String,
    @SerialName("expires_at") val expiresAt: Long,
    @SerialName("max_uses") val maxUses: Int = 1,
    @SerialName("used_count") val usedCount: Int = 0,
    @SerialName("requires_verified_anchor") val requiresVerifiedAnchor: Boolean = false,
    @SerialName("anchor_sig_valid") val anchorSigValid: Boolean = false,
    @SerialName("anchor_trust") val anchorTrust: SocialTrustLevel = SocialTrustLevel.SELF_ASSERTED,
    @SerialName("requires_endorsement") val requiresEndorsement: Boolean = false,
    @SerialName("endorser_channel_id") val endorserChannelId: String? = null,
)

@Serializable
data class ChannelDelegationGrantRecord(
    @SerialName("principal_did") val principalDid: String,
    @SerialName("actor_did") val actorDid: String,
    @SerialName("allowed_target_anchor") val allowedTargetAnchor: String,
    @SerialName("allow_channel_establish") val allowChannelEstablish: Boolean,
    @SerialName("valid_from") val validFrom: Long,
    @SerialName("valid_until") val validUntil: Long,
    @SerialName("principal_sig_valid") val principalSigValid: Boolean,
)

@Serializable
data class KnockUpgradeCheck(
    @SerialName("knock_id") val knockId: String,
    @SerialName("response_knock_id") val responseKnockId: String,
    @SerialName("initiator_did") val initiatorDid: String,
    @SerialName("bound_initiator_did") val boundInitiatorDid: String,
    @SerialName("target_anchor_did") val targetAnchorDid: String,
    @SerialName("target_trust") val targetTrust: SocialTrustLevel,
    @SerialName("is_sensitive") val isSensitive: Boolean,
    @SerialName("policy_passed") val policyPassed: Boolean,
    @SerialName("initiator_sig_valid") val initiatorSigValid: Boolean,
    @SerialName("responder_sig_valid") val responderSigValid: Boolean,
    @SerialName("delegation_grant") val delegationGrant: ChannelDelegationGrantRecord? = null,
)

@Serializable
data class ChannelEntry(
    @SerialName("channel_id") val channelId: String,
    @SerialName("contact_id") val contactId: String,
    val did: String,
    val bucket: String,
    val kind: ChannelKind,
    val establishment: EstablishmentPrimitive,
    val status: ChannelStatus,
    @SerialName("privacy_tier") val privacyTier: PrivacyTier,
    @SerialName("key_scope") val keyScope: KeyScope,
    @SerialName("created_at") val createdAt: Long,
    @SerialName("updated_at") val updatedAt: Long,
    @SerialName("revoked_at") val revokedAt: Long? = null,
)

@Serializable
data class PushBinding(
    val bucket: String,
    val endpoint: String,
)

/**
 * Pure policy guards and multi-device Contact/Channel Graph matching
 * `docs/design/did-management-and-social-graph.md` and `DeliverySpec/SocialGraph.lean`.
 */
object SocialGraphPolicy {
    fun acceptInvite(
        invite: InviteStateRecord,
        graph: ContactGraphStore?,
        nowSec: Long,
    ): InviteStateRecord? {
        if (nowSec > invite.expiresAt) return null
        if (invite.usedCount >= invite.maxUses) return null
        if (invite.requiresVerifiedAnchor) {
            if (!invite.anchorSigValid || invite.anchorTrust == SocialTrustLevel.SELF_ASSERTED) {
                return null
            }
        }
        if (invite.requiresEndorsement) {
            val cid = invite.endorserChannelId ?: return null
            if (graph == null || !graph.hasActiveChannel(cid)) return null
        }
        return invite.copy(usedCount = invite.usedCount + 1)
    }

    fun verifyProxyChannelEstablish(
        grant: ChannelDelegationGrantRecord,
        actorDid: String,
        targetAnchorDid: String,
        nowSec: Long,
    ): Boolean =
        grant.principalSigValid &&
            grant.allowChannelEstablish &&
            grant.actorDid == actorDid &&
            grant.allowedTargetAnchor == targetAnchorDid &&
            nowSec >= grant.validFrom &&
            nowSec < grant.validUntil

    fun verifyKnockUpgrade(check: KnockUpgradeCheck, nowSec: Long): Boolean {
        if (!check.policyPassed) return false
        if (check.isSensitive && check.targetTrust == SocialTrustLevel.SELF_ASSERTED) return false
        if (check.knockId != check.responseKnockId) return false
        if (check.initiatorDid != check.boundInitiatorDid) return false
        if (!check.initiatorSigValid || !check.responderSigValid) return false
        val grant = check.delegationGrant
        if (grant != null && !verifyProxyChannelEstablish(grant, check.initiatorDid, check.targetAnchorDid, nowSec)) {
            return false
        }
        return true
    }

    fun trustFromEndorsementOnly(@Suppress("UNUSED_PARAMETER") introducerTrust: SocialTrustLevel): SocialTrustLevel =
        SocialTrustLevel.SELF_ASSERTED

    fun selectScopedWrapKeys(scope: KeyScope, keys: List<ScopedEncryptionKey>): List<ScopedEncryptionKey> =
        keys.filter { key ->
            !key.retiring && when (scope.kind) {
                "role_restricted" -> key.role != null && scope.allowedRoles.contains(key.role)
                else -> true
            }
        }

    fun retireDelegateKey(keys: List<ScopedEncryptionKey>, delegateKid: String): List<ScopedEncryptionKey> =
        keys.map { if (it.id == delegateKid) it.copy(retiring = true) else it }

    fun canRegisterPushSubscription(
        existing: List<PushBinding>,
        channel: ChannelEntry,
        endpoint: String,
    ): Boolean = when (channel.privacyTier) {
        PrivacyTier.STANDARD -> true
        PrivacyTier.HIGH -> existing.none { it.endpoint == endpoint && it.bucket != channel.bucket }
    }

    fun authorizeChannelRootOp(actor: ChannelActor, @Suppress("UNUSED_PARAMETER") op: ChannelRootOp): Boolean =
        actor is ChannelActor.Principal
}

class ContactGraphStore(
    private val channels: MutableMap<String, ChannelEntry> = mutableMapOf(),
) {
    fun addChannel(channel: ChannelEntry) {
        for (existing in channels.values) {
            if (existing.channelId != channel.channelId &&
                existing.bucket == channel.bucket &&
                existing.status.canAcceptDelivery() &&
                channel.status.canAcceptDelivery()
            ) {
                throw SendException("Pairwise bucket ${channel.bucket} is already bound to active channel ${existing.channelId}")
            }
        }
        channels[channel.channelId] = channel
    }

    fun getChannel(channelId: String): ChannelEntry? = channels[channelId]

    fun hasActiveChannel(channelId: String): Boolean = channels[channelId]?.status == ChannelStatus.ACTIVE

    fun revokeChannel(channelId: String, actor: ChannelActor, nowMs: Long): Boolean {
        if (!SocialGraphPolicy.authorizeChannelRootOp(actor, ChannelRootOp.REVOKE_PRINCIPAL_CHANNEL)) {
            return false
        }
        val ch = channels[channelId] ?: return false
        channels[channelId] = ch.copy(status = ChannelStatus.REVOKED, revokedAt = nowMs, updatedAt = nowMs)
        return true
    }

    fun mergeFrom(remote: ContactGraphStore) {
        for ((cid, rch) in remote.channels) {
            val local = channels[cid]
            if (local == null) {
                channels[cid] = rch
            } else {
                val mergedStatus = ChannelStatus.join(local.status, rch.status)
                val mergedUpdated = maxOf(local.updatedAt, rch.updatedAt)
                val mergedRevoked = if (mergedStatus == ChannelStatus.REVOKED) {
                    local.revokedAt ?: rch.revokedAt ?: mergedUpdated
                } else {
                    null
                }
                val winner = if (rch.updatedAt > local.updatedAt) rch else local
                channels[cid] = winner.copy(
                    status = mergedStatus,
                    updatedAt = mergedUpdated,
                    revokedAt = mergedRevoked,
                )
            }
        }
    }

    fun toJson(): String = Json.encodeToString(channels.values.toList())

    companion object {
        fun fromJson(json: String): ContactGraphStore {
            val list = Json.decodeFromString<List<ChannelEntry>>(json)
            return ContactGraphStore(list.associateBy { it.channelId }.toMutableMap())
        }
    }
}
