// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation

public enum ChannelKind: String, Codable, Equatable, Sendable {
    case relationship
    case thread
}

public enum EstablishmentPrimitive: String, Codable, Equatable, Sendable {
    case invite
    case knock
}

public enum PrivacyTier: String, Codable, Equatable, Sendable {
    case standard
    case high
}

public enum ChannelStatus: String, Codable, Equatable, CaseIterable, Sendable {
    case invited
    case pendingVerification = "pending_verification"
    case active
    case muted
    case archived
    case revoked

    public var rank: Int {
        switch self {
        case .invited: return 0
        case .pendingVerification: return 1
        case .active: return 2
        case .muted: return 3
        case .archived: return 4
        case .revoked: return 5
        }
    }

    public var canAcceptDelivery: Bool {
        self == .active || self == .muted
    }

    /// Join-Semilattice for multi-device ContactVault sync (Revocation Wins).
    public static func join(_ a: ChannelStatus, _ b: ChannelStatus) -> ChannelStatus {
        b.rank > a.rank ? b : a
    }
}

public enum SocialTrustLevel: String, Codable, Equatable, Sendable {
    case selfAsserted = "self_asserted"
    case idpVerified = "idp_verified"
    case vcAttested = "vc_attested"
}

public struct KeyScope: Codable, Equatable, Sendable {
    public let kind: String
    public let allowedRoles: [String]

    enum CodingKeys: String, CodingKey {
        case kind
        case allowedRoles = "allowed_roles"
    }

    public init(kind: String, allowedRoles: [String] = []) {
        self.kind = kind
        self.allowedRoles = allowedRoles
    }

    public static let personal = KeyScope(kind: "personal")
    public static let orgDuty = KeyScope(kind: "org_duty")
    public static func roleRestricted(_ roles: [String]) -> KeyScope {
        KeyScope(kind: "role_restricted", allowedRoles: roles)
    }
}

public enum ChannelActor: Equatable, Sendable {
    case principal(did: String)
    case delegate(principalDid: String, actorDid: String)
}

public enum ChannelRootOp: Equatable, Sendable {
    case revokePrincipalChannel
    case removePrincipalKey
    case addOrRemoveDelegateKey
}

public struct ScopedEncryptionKey: Codable, Equatable, Sendable {
    public let id: String
    public let alg: String
    public let role: String?
    public var retiring: Bool

    public init(id: String, alg: String, role: String? = nil, retiring: Bool = false) {
        self.id = id
        self.alg = alg
        self.role = role
        self.retiring = retiring
    }
}

public struct InviteStateRecord: Codable, Equatable, Sendable {
    public let inviteNonce: String
    public let expiresAt: Int64
    public let maxUses: Int
    public var usedCount: Int
    public let requiresVerifiedAnchor: Bool
    public let anchorSigValid: Bool
    public let anchorTrust: SocialTrustLevel
    public let requiresEndorsement: Bool
    public let endorserChannelId: String?

    public init(
        inviteNonce: String,
        expiresAt: Int64,
        maxUses: Int = 1,
        usedCount: Int = 0,
        requiresVerifiedAnchor: Bool = false,
        anchorSigValid: Bool = false,
        anchorTrust: SocialTrustLevel = .selfAsserted,
        requiresEndorsement: Bool = false,
        endorserChannelId: String? = nil
    ) {
        self.inviteNonce = inviteNonce
        self.expiresAt = expiresAt
        self.maxUses = maxUses
        self.usedCount = usedCount
        self.requiresVerifiedAnchor = requiresVerifiedAnchor
        self.anchorSigValid = anchorSigValid
        self.anchorTrust = anchorTrust
        self.requiresEndorsement = requiresEndorsement
        self.endorserChannelId = endorserChannelId
    }
}

public struct ChannelDelegationGrantRecord: Codable, Equatable, Sendable {
    public let principalDid: String
    public let actorDid: String
    public let allowedTargetAnchor: String
    public let allowChannelEstablish: Bool
    public let validFrom: Int64
    public let validUntil: Int64
    public let principalSigValid: Bool

    public init(
        principalDid: String,
        actorDid: String,
        allowedTargetAnchor: String,
        allowChannelEstablish: Bool,
        validFrom: Int64,
        validUntil: Int64,
        principalSigValid: Bool
    ) {
        self.principalDid = principalDid
        self.actorDid = actorDid
        self.allowedTargetAnchor = allowedTargetAnchor
        self.allowChannelEstablish = allowChannelEstablish
        self.validFrom = validFrom
        self.validUntil = validUntil
        self.principalSigValid = principalSigValid
    }
}

public struct KnockUpgradeCheck: Equatable, Sendable {
    public let knockId: String
    public let responseKnockId: String
    public let initiatorDid: String
    public let boundInitiatorDid: String
    public let targetAnchorDid: String
    public let targetTrust: SocialTrustLevel
    public let isSensitive: Bool
    public let policyPassed: Bool
    public let initiatorSigValid: Bool
    public let responderSigValid: Bool
    public let delegationGrant: ChannelDelegationGrantRecord?

    public init(
        knockId: String,
        responseKnockId: String,
        initiatorDid: String,
        boundInitiatorDid: String,
        targetAnchorDid: String,
        targetTrust: SocialTrustLevel,
        isSensitive: Bool,
        policyPassed: Bool,
        initiatorSigValid: Bool,
        responderSigValid: Bool,
        delegationGrant: ChannelDelegationGrantRecord? = nil
    ) {
        self.knockId = knockId
        self.responseKnockId = responseKnockId
        self.initiatorDid = initiatorDid
        self.boundInitiatorDid = boundInitiatorDid
        self.targetAnchorDid = targetAnchorDid
        self.targetTrust = targetTrust
        self.isSensitive = isSensitive
        self.policyPassed = policyPassed
        self.initiatorSigValid = initiatorSigValid
        self.responderSigValid = responderSigValid
        self.delegationGrant = delegationGrant
    }
}

public struct ChannelEntry: Codable, Equatable, Sendable {
    public let channelId: String
    public let contactId: String
    public let did: String
    public let bucket: String
    public let kind: ChannelKind
    public let establishment: EstablishmentPrimitive
    public var status: ChannelStatus
    public let privacyTier: PrivacyTier
    public let keyScope: KeyScope
    public let createdAt: Int64
    public var updatedAt: Int64
    public var revokedAt: Int64?

    public init(
        channelId: String,
        contactId: String,
        did: String,
        bucket: String,
        kind: ChannelKind,
        establishment: EstablishmentPrimitive,
        status: ChannelStatus,
        privacyTier: PrivacyTier,
        keyScope: KeyScope,
        createdAt: Int64,
        updatedAt: Int64,
        revokedAt: Int64? = nil
    ) {
        self.channelId = channelId
        self.contactId = contactId
        self.did = did
        self.bucket = bucket
        self.kind = kind
        self.establishment = establishment
        self.status = status
        self.privacyTier = privacyTier
        self.keyScope = keyScope
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.revokedAt = revokedAt
    }
}

public struct PushBinding: Codable, Equatable, Sendable {
    public let bucket: String
    public let endpoint: String

    public init(bucket: String, endpoint: String) {
        self.bucket = bucket
        self.endpoint = endpoint
    }
}

public enum SocialGraphError: Error, Equatable, Sendable {
    case duplicateActiveBucket(bucket: String, existingChannelId: String)
}

/// Pure policy guards matching `docs/design/did-management-and-social-graph.md`
/// and `DeliverySpec/SocialGraph.lean`.
public enum SocialGraphPolicy {
    public static func acceptInvite(
        _ invite: InviteStateRecord,
        hasActiveEndorser: (String) -> Bool = { _ in false },
        nowSec: Int64
    ) -> InviteStateRecord? {
        guard nowSec <= invite.expiresAt, invite.usedCount < invite.maxUses else { return nil }
        if invite.requiresVerifiedAnchor {
            guard invite.anchorSigValid, invite.anchorTrust != .selfAsserted else { return nil }
        }
        if invite.requiresEndorsement {
            guard let cid = invite.endorserChannelId, hasActiveEndorser(cid) else { return nil }
        }
        var next = invite
        next.usedCount += 1
        return next
    }

    public static func verifyProxyChannelEstablish(
        _ grant: ChannelDelegationGrantRecord,
        actorDid: String,
        targetAnchorDid: String,
        nowSec: Int64
    ) -> Bool {
        grant.principalSigValid
            && grant.allowChannelEstablish
            && grant.actorDid == actorDid
            && grant.allowedTargetAnchor == targetAnchorDid
            && nowSec >= grant.validFrom
            && nowSec < grant.validUntil
    }

    public static func verifyKnockUpgrade(_ check: KnockUpgradeCheck, nowSec: Int64) -> Bool {
        guard check.policyPassed else { return false }
        if check.isSensitive && check.targetTrust == .selfAsserted { return false }
        guard check.knockId == check.responseKnockId,
              check.initiatorDid == check.boundInitiatorDid,
              check.initiatorSigValid,
              check.responderSigValid else { return false }
        if let grant = check.delegationGrant {
            guard verifyProxyChannelEstablish(
                grant,
                actorDid: check.initiatorDid,
                targetAnchorDid: check.targetAnchorDid,
                nowSec: nowSec
            ) else { return false }
        }
        return true
    }

    public static func trustFromEndorsementOnly(_: SocialTrustLevel) -> SocialTrustLevel {
        .selfAsserted
    }

    public static func selectScopedWrapKeys(
        scope: KeyScope,
        keys: [ScopedEncryptionKey]
    ) -> [ScopedEncryptionKey] {
        keys.filter { key in
            guard !key.retiring else { return false }
            if scope.kind == "role_restricted" {
                guard let role = key.role else { return false }
                return scope.allowedRoles.contains(role)
            }
            return true
        }
    }

    public static func retireDelegateKey(
        keys: [ScopedEncryptionKey],
        delegateKid: String
    ) -> [ScopedEncryptionKey] {
        keys.map { key in
            var copy = key
            if copy.id == delegateKid { copy.retiring = true }
            return copy
        }
    }

    public static func canRegisterPushSubscription(
        existing: [PushBinding],
        channel: ChannelEntry,
        endpoint: String
    ) -> Bool {
        switch channel.privacyTier {
        case .standard:
            return true
        case .high:
            return !existing.contains { $0.endpoint == endpoint && $0.bucket != channel.bucket }
        }
    }

    public static func authorizeChannelRootOp(actor: ChannelActor, op _: ChannelRootOp) -> Bool {
        if case .principal = actor { return true }
        return false
    }
}

public actor ContactGraphStore {
    private var channels: [String: ChannelEntry]

    public init(channels: [String: ChannelEntry] = [:]) {
        self.channels = channels
    }

    public func addChannel(_ channel: ChannelEntry) throws {
        for existing in channels.values {
            if existing.channelId != channel.channelId
                && existing.bucket == channel.bucket
                && existing.status.canAcceptDelivery
                && channel.status.canAcceptDelivery {
                throw SocialGraphError.duplicateActiveBucket(
                    bucket: channel.bucket,
                    existingChannelId: existing.channelId
                )
            }
        }
        channels[channel.channelId] = channel
    }

    public func getChannel(_ channelId: String) -> ChannelEntry? {
        channels[channelId]
    }

    public func hasActiveChannel(_ channelId: String) -> Bool {
        channels[channelId]?.status == .active
    }

    @discardableResult
    public func revokeChannel(_ channelId: String, actor: ChannelActor, nowMs: Int64) -> Bool {
        guard SocialGraphPolicy.authorizeChannelRootOp(actor: actor, op: .revokePrincipalChannel),
              var ch = channels[channelId] else {
            return false
        }
        ch.status = .revoked
        ch.revokedAt = nowMs
        ch.updatedAt = nowMs
        channels[channelId] = ch
        return true
    }

    public func allChannels() -> [ChannelEntry] {
        Array(channels.values)
    }

    public func merge(remoteChannels: [ChannelEntry]) {
        for rch in remoteChannels {
            guard let local = channels[rch.channelId] else {
                channels[rch.channelId] = rch
                continue
            }
            let mergedStatus = ChannelStatus.join(local.status, rch.status)
            let mergedUpdated = max(local.updatedAt, rch.updatedAt)
            let mergedRevoked: Int64? = mergedStatus == .revoked
                ? (local.revokedAt ?? rch.revokedAt ?? mergedUpdated)
                : nil
            var winner = rch.updatedAt > local.updatedAt ? rch : local
            winner.status = mergedStatus
            winner.updatedAt = mergedUpdated
            winner.revokedAt = mergedRevoked
            channels[rch.channelId] = winner
        }
    }
}
