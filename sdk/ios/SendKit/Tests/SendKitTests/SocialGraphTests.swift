// SPDX-License-Identifier: MIT OR Apache-2.0
import XCTest
@testable import SendKit

final class SocialGraphTests: XCTestCase {
    func testInviteKnockDelegationRoleScopePushAndRevocationWins() async throws {
        let now: Int64 = 1_800_000_000

        // 1. Anchor-bound Invite (My Number collection)
        let inv = InviteStateRecord(
            inviteNonce: "nonce-1",
            expiresAt: now + 600,
            maxUses: 1,
            usedCount: 0,
            requiresVerifiedAnchor: true,
            anchorSigValid: true,
            anchorTrust: .vcAttested
        )
        let unverified = InviteStateRecord(
            inviteNonce: "nonce-1",
            expiresAt: now + 600,
            maxUses: 1,
            usedCount: 0,
            requiresVerifiedAnchor: true,
            anchorSigValid: true,
            anchorTrust: .selfAsserted
        )
        XCTAssertNil(SocialGraphPolicy.acceptInvite(unverified, nowSec: now))
        let accepted = try XCTUnwrap(SocialGraphPolicy.acceptInvite(inv, nowSec: now))
        XCTAssertNil(SocialGraphPolicy.acceptInvite(accepted, nowSec: now))
        XCTAssertNil(SocialGraphPolicy.acceptInvite(inv, nowSec: now + 601))

        // 2. Proxy Knock + Delegation
        let grant = ChannelDelegationGrantRecord(
            principalDid: "did:jwk:principal",
            actorDid: "did:jwk:advisor",
            allowedTargetAnchor: "did:jwk:nta",
            allowChannelEstablish: true,
            validFrom: now - 10,
            validUntil: now + 3600,
            principalSigValid: true
        )
        let validCheck = KnockUpgradeCheck(
            knockId: "k1",
            responseKnockId: "k1",
            initiatorDid: "did:jwk:advisor",
            boundInitiatorDid: "did:jwk:advisor",
            targetAnchorDid: "did:jwk:nta",
            targetTrust: .vcAttested,
            isSensitive: true,
            policyPassed: true,
            initiatorSigValid: true,
            responderSigValid: true,
            delegationGrant: grant
        )
        XCTAssertTrue(SocialGraphPolicy.verifyKnockUpgrade(validCheck, nowSec: now))

        // 3. Role-restricted keys & delegate retirement
        let keys = [
            ScopedEncryptionKey(id: "#principal", alg: "X-Wing", role: "principal"),
            ScopedEncryptionKey(id: "#delegate", alg: "X-Wing", role: "delegate"),
        ]
        XCTAssertEqual(
            SocialGraphPolicy.selectScopedWrapKeys(scope: .roleRestricted(["principal"]), keys: keys).map(\.id),
            ["#principal"]
        )
        let retired = SocialGraphPolicy.retireDelegateKey(keys: keys, delegateKid: "#delegate")
        XCTAssertEqual(
            SocialGraphPolicy.selectScopedWrapKeys(scope: .roleRestricted(["principal", "delegate"]), keys: retired).map(\.id),
            ["#principal"]
        )

        // 4. Push privacy tier isolation, blast-radius revocation & Revocation-Wins sync
        let chA = ChannelEntry(
            channelId: "ch-a", contactId: "c-a", did: "did:jwk:a", bucket: "bucket-a",
            kind: .relationship, establishment: .invite, status: .active,
            privacyTier: .standard, keyScope: .personal, createdAt: now, updatedAt: now
        )
        let chB = ChannelEntry(
            channelId: "ch-b", contactId: "c-b", did: "did:jwk:b", bucket: "bucket-b",
            kind: .thread, establishment: .knock, status: .active,
            privacyTier: .high, keyScope: .roleRestricted(["counselor"]), createdAt: now, updatedAt: now
        )
        let bindings = [PushBinding(bucket: "bucket-a", endpoint: "https://push.example/1")]
        XCTAssertFalse(SocialGraphPolicy.canRegisterPushSubscription(existing: bindings, channel: chB, endpoint: "https://push.example/1"))
        XCTAssertTrue(SocialGraphPolicy.canRegisterPushSubscription(existing: bindings, channel: chB, endpoint: "https://push.example/unique"))

        let dev1 = ContactGraphStore()
        try await dev1.addChannel(chA)
        try await dev1.addChannel(chB)

        let delRevoked = await dev1.revokeChannel("ch-a", actor: .delegate(principalDid: "did:jwk:p", actorDid: "did:jwk:d"), nowMs: now + 10)
        XCTAssertFalse(delRevoked)
        let okRevoked = await dev1.revokeChannel("ch-a", actor: .principal(did: "did:jwk:p"), nowMs: now + 10)
        XCTAssertTrue(okRevoked)
        let gotA = await dev1.getChannel("ch-a")
        let gotB = await dev1.getChannel("ch-b")
        XCTAssertEqual(gotA?.status.canAcceptDelivery, false)
        XCTAssertEqual(gotB?.status.canAcceptDelivery, true)

        var staleA = chA
        staleA.updatedAt = now + 999
        await dev1.merge(remoteChannels: [staleA])
        let afterMerge = await dev1.getChannel("ch-a")
        XCTAssertEqual(afterMerge?.status, .revoked)
        XCTAssertEqual(SocialGraphPolicy.trustFromEndorsementOnly(.vcAttested), .selfAsserted)
    }
}
