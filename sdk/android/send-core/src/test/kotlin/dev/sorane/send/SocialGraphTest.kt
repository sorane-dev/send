package dev.sorane.send

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SocialGraphTest {
    @Test
    fun inviteKnockDelegationRoleScopePushAndRevocationWins() {
        val now = 1_800_000_000L

        // 1. Anchor-bound Invite (My Number collection) + multi-use Pairwise upgrade + endorsement signature
        val inv = InviteStateRecord(
            inviteNonce = "nonce-1",
            inviterChannelDid = "did:jwk:rendezvous",
            expiresAt = now + 600,
            maxUses = 1,
            usedCount = 0,
            requiresVerifiedAnchor = true,
            anchorSigValid = true,
            anchorTrust = SocialTrustLevel.VC_ATTESTED,
        )
        assertNull(SocialGraphPolicy.acceptInvite(inv.copy(anchorTrust = SocialTrustLevel.SELF_ASSERTED), null, now))
        val accepted = SocialGraphPolicy.acceptInvite(inv, null, now)
        assertNotNull(accepted)
        assertNull(SocialGraphPolicy.acceptInvite(accepted!!, null, now))
        assertNull(SocialGraphPolicy.acceptInvite(inv, null, now + 601))

        assertFalse(
            SocialGraphPolicy.verifyMultiUseInviteUpgrade(
                inv,
                MultiUseInviteUpgradeCheck("nonce-1", "did:jwk:rendezvous", "did:jwk:rendezvous", true),
            ),
        )
        assertTrue(
            SocialGraphPolicy.verifyMultiUseInviteUpgrade(
                inv,
                MultiUseInviteUpgradeCheck("nonce-1", "did:jwk:rendezvous", "did:jwk:pairwise-1", true),
            ),
        )

        // 2. Proxy Knock + Unified Profile E Delegation + MITM responder_did & principal key guard
        val vc = ProxyChannelDelegationRecord(
            principalDid = "did:jwk:principal",
            actorDid = "did:jwk:advisor",
            scopes = listOf(SocialGraphPolicy.SCOPE_CHANNEL_ESTABLISH),
            allowedTargetAnchors = listOf("did:jwk:nta"),
            validFrom = now - 10,
            validUntil = now + 3600,
            principalSigValid = true,
            principalEncKeyBound = true,
        )
        val check = KnockUpgradeCheck(
            knockId = "k1",
            responseKnockId = "k1",
            initiatorDid = "did:jwk:advisor",
            boundInitiatorDid = "did:jwk:advisor",
            targetAnchorDid = "did:jwk:nta",
            responderDid = "did:jwk:nta",
            targetTrust = SocialTrustLevel.VC_ATTESTED,
            isSensitive = true,
            policyPassed = true,
            initiatorSigValid = true,
            responderSigValid = true,
            manifestsValid = true,
            delegationVc = vc,
        )
        assertTrue(SocialGraphPolicy.verifyKnockUpgrade(check, now))
        assertFalse(SocialGraphPolicy.verifyKnockUpgrade(check.copy(responderDid = "did:jwk:mitm"), now))
        assertFalse(SocialGraphPolicy.verifyKnockUpgrade(check.copy(manifestsValid = false), now))
        assertFalse(SocialGraphPolicy.verifyKnockUpgrade(check.copy(targetTrust = SocialTrustLevel.SELF_ASSERTED), now))
        assertFalse(SocialGraphPolicy.verifyKnockUpgrade(check.copy(targetAnchorDid = "did:jwk:other", responderDid = "did:jwk:other"), now))
        assertFalse(SocialGraphPolicy.verifyKnockUpgrade(check.copy(delegationVc = vc.copy(principalEncKeyBound = false)), now))

        // 3. Role-restricted keys & delegate retirement
        val keys = listOf(
            ScopedEncryptionKey("#principal", "X-Wing", role = "principal"),
            ScopedEncryptionKey("#delegate", "X-Wing", role = "delegate"),
        )
        assertEquals(
            listOf("#principal"),
            SocialGraphPolicy.selectScopedWrapKeys(KeyScope.roleRestricted("principal"), keys).map { it.id },
        )
        val retired = SocialGraphPolicy.retireDelegateKey(keys, "#delegate")
        assertEquals(
            listOf("#principal"),
            SocialGraphPolicy.selectScopedWrapKeys(KeyScope.roleRestricted("principal", "delegate"), retired).map { it.id },
        )

        // 4. Push privacy tier isolation, endorsement sig, reversible LWW mute & Revocation-Wins sync
        val chA = ChannelEntry(
            channelId = "ch-a", contactId = "c-a", did = "did:jwk:a", bucket = "bucket-a",
            kind = ChannelKind.RELATIONSHIP, establishment = EstablishmentPrimitive.INVITE,
            status = ChannelStatus.ACTIVE, privacyTier = PrivacyTier.STANDARD,
            keyScope = KeyScope.Personal, createdAt = now, updatedAt = now,
        )
        val chB = ChannelEntry(
            channelId = "ch-b", contactId = "c-b", did = "did:jwk:b", bucket = "bucket-b",
            kind = ChannelKind.THREAD, establishment = EstablishmentPrimitive.KNOCK,
            status = ChannelStatus.ACTIVE, privacyTier = PrivacyTier.HIGH,
            keyScope = KeyScope.roleRestricted("counselor"), createdAt = now, updatedAt = now,
        )
        val bindings = listOf(PushBinding("bucket-a", "https://push.example/1"))
        assertFalse(SocialGraphPolicy.canRegisterPushSubscription(bindings, chB, "https://push.example/1"))
        assertTrue(SocialGraphPolicy.canRegisterPushSubscription(bindings, chB, "https://push.example/unique"))

        val dev1 = ContactGraphStore()
        dev1.addChannel(chA)
        dev1.addChannel(chB)
        val dev2 = ContactGraphStore.fromJson(dev1.toJson())

        // Endorsement requires valid signature AND active channel
        val endorsed = InviteStateRecord(
            inviteNonce = "nonce-end",
            expiresAt = now + 600,
            requiresEndorsement = true,
            endorserChannelId = "ch-a",
            endorsementSigValid = false,
        )
        assertNull(SocialGraphPolicy.acceptInvite(endorsed, dev1, now))
        assertNotNull(SocialGraphPolicy.acceptInvite(endorsed.copy(endorsementSigValid = true), dev1, now))

        // Reversible LWW mute toggle on active channel
        dev1.setChannelMuted("ch-b", true, now + 5)
        dev2.setChannelMuted("ch-b", false, now + 20)
        dev1.mergeFrom(dev2)
        assertEquals(ChannelStatus.ACTIVE, dev1.getChannel("ch-b")!!.status)
        assertFalse(dev1.getChannel("ch-b")!!.mute.muted)

        assertFalse(dev1.revokeChannel("ch-a", ChannelActor.Delegate("did:jwk:p", "did:jwk:d"), now + 10))
        assertTrue(dev1.revokeChannel("ch-a", ChannelActor.Principal("did:jwk:p"), now + 10))
        assertFalse(dev1.getChannel("ch-a")!!.status.canAcceptDelivery())
        assertTrue(dev1.getChannel("ch-b")!!.status.canAcceptDelivery())

        // Stale remote active cannot resurrect revoked
        dev2.addChannel(chA.copy(updatedAt = now + 999))
        dev1.mergeFrom(dev2)
        assertEquals(ChannelStatus.REVOKED, dev1.getChannel("ch-a")!!.status)
        assertEquals(SocialTrustLevel.SELF_ASSERTED, SocialGraphPolicy.trustFromEndorsementOnly(SocialTrustLevel.VC_ATTESTED))
    }
}
