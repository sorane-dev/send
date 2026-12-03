// SPDX-License-Identifier: MIT OR Apache-2.0
import XCTest
@testable import SendKit

final class SocialGraphTests: XCTestCase {
    func testInviteKnockDelegationRoleScopePushAndRevocationWins() async throws {
        let now: Int64 = 1_800_000_000

        // 1. Anchor-bound Invite (My Number collection) + multi-use Pairwise upgrade
        let inv = InviteStateRecord(
            inviteNonce: "nonce-1",
            inviterChannelDid: "did:jwk:rendezvous",
            expiresAt: now + 600,
            maxUses: 1,
            usedCount: 0,
            requiresVerifiedAnchor: true,
            anchorSigValid: true,
            anchorTrust: .vcAttested
        )
        let unverified = InviteStateRecord(
            inviteNonce: "nonce-1",
            inviterChannelDid: "did:jwk:rendezvous",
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

        XCTAssertFalse(SocialGraphPolicy.verifyMultiUseInviteUpgrade(
            inv,
            upgrade: MultiUseInviteUpgradeCheck(
                inviteNonce: "nonce-1",
                inviterChannelDid: "did:jwk:rendezvous",
                upgradedChannelDid: "did:jwk:rendezvous",
                inviterSigValid: true
            )
        ))
        XCTAssertTrue(SocialGraphPolicy.verifyMultiUseInviteUpgrade(
            inv,
            upgrade: MultiUseInviteUpgradeCheck(
                inviteNonce: "nonce-1",
                inviterChannelDid: "did:jwk:rendezvous",
                upgradedChannelDid: "did:jwk:pairwise-1",
                inviterSigValid: true
            )
        ))

        // 2. Proxy Knock + Unified Profile E Delegation + MITM responderDid & principal key guard
        let vc = ProxyChannelDelegationRecord(
            principalDid: "did:jwk:principal",
            actorDid: "did:jwk:advisor",
            scopes: [SocialGraphPolicy.scopeChannelEstablish],
            allowedTargetAnchors: ["did:jwk:nta"],
            validFrom: now - 10,
            validUntil: now + 3600,
            principalSigValid: true,
            principalEncKeyBound: true
        )
        let validCheck = KnockUpgradeCheck(
            knockId: "k1",
            responseKnockId: "k1",
            initiatorDid: "did:jwk:advisor",
            boundInitiatorDid: "did:jwk:advisor",
            targetAnchorDid: "did:jwk:nta",
            responderDid: "did:jwk:nta",
            targetTrust: .vcAttested,
            isSensitive: true,
            policyPassed: true,
            initiatorSigValid: true,
            responderSigValid: true,
            manifestsValid: true,
            delegationVc: vc
        )
        XCTAssertTrue(SocialGraphPolicy.verifyKnockUpgrade(validCheck, nowSec: now))

        let mitmCheck = KnockUpgradeCheck(
            knockId: "k1",
            responseKnockId: "k1",
            initiatorDid: "did:jwk:advisor",
            boundInitiatorDid: "did:jwk:advisor",
            targetAnchorDid: "did:jwk:nta",
            responderDid: "did:jwk:mitm",
            targetTrust: .vcAttested,
            isSensitive: true,
            policyPassed: true,
            initiatorSigValid: true,
            responderSigValid: true,
            manifestsValid: true,
            delegationVc: vc
        )
        XCTAssertFalse(SocialGraphPolicy.verifyKnockUpgrade(mitmCheck, nowSec: now))

        let noPrincipalKeyVc = ProxyChannelDelegationRecord(
            principalDid: "did:jwk:principal",
            actorDid: "did:jwk:advisor",
            scopes: [SocialGraphPolicy.scopeChannelEstablish],
            allowedTargetAnchors: ["did:jwk:nta"],
            validFrom: now - 10,
            validUntil: now + 3600,
            principalSigValid: true,
            principalEncKeyBound: false
        )
        let noPrincipalKeyCheck = KnockUpgradeCheck(
            knockId: "k1",
            responseKnockId: "k1",
            initiatorDid: "did:jwk:advisor",
            boundInitiatorDid: "did:jwk:advisor",
            targetAnchorDid: "did:jwk:nta",
            responderDid: "did:jwk:nta",
            targetTrust: .vcAttested,
            isSensitive: true,
            policyPassed: true,
            initiatorSigValid: true,
            responderSigValid: true,
            manifestsValid: true,
            delegationVc: noPrincipalKeyVc
        )
        XCTAssertFalse(SocialGraphPolicy.verifyKnockUpgrade(noPrincipalKeyCheck, nowSec: now))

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

        // 4. Push privacy tier isolation, endorsement sig, reversible LWW mute & Revocation-Wins sync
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

        // Endorsement requires valid signature AND active introducer
        let badEndorsement = InviteStateRecord(
            inviteNonce: "nonce-end",
            expiresAt: now + 600,
            requiresEndorsement: true,
            endorserChannelId: "ch-a",
            endorsementSigValid: false
        )
        XCTAssertNil(SocialGraphPolicy.acceptInvite(badEndorsement, hasActiveEndorser: { $0 == "ch-a" }, nowSec: now))
        let goodEndorsement = InviteStateRecord(
            inviteNonce: "nonce-end",
            expiresAt: now + 600,
            requiresEndorsement: true,
            endorserChannelId: "ch-a",
            endorsementSigValid: true
        )
        XCTAssertNotNil(SocialGraphPolicy.acceptInvite(goodEndorsement, hasActiveEndorser: { $0 == "ch-a" }, nowSec: now))

        // Reversible LWW mute toggle on active channel
        await dev1.setChannelMuted("ch-b", muted: true, nowMs: now + 5)
        var unmutedB = chB
        unmutedB.mute = MuteState(muted: false, updatedAt: now + 20)
        unmutedB.updatedAt = now + 20
        await dev1.merge(remoteChannels: [unmutedB])
        let afterMute = await dev1.getChannel("ch-b")
        XCTAssertEqual(afterMute?.status, .active)
        XCTAssertEqual(afterMute?.mute.muted, false)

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
