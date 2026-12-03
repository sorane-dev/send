package dev.sorane.send

import uniffi.send_crypto_ffi.DelegationIssueResult
import uniffi.send_crypto_ffi.VerifiedDelegationFfi
import uniffi.send_crypto_ffi.buildAndSignManifestWithAgents
import uniffi.send_crypto_ffi.issueAgentDelegationJson
import uniffi.send_crypto_ffi.issueApprovalAttestationJson
import uniffi.send_crypto_ffi.verifyAgentDelegationJson
import uniffi.send_crypto_ffi.verifyApprovalAttestationJson

/**
 * Profile E mobile Principal bridge enabling Android wallets (biometric-gated) to:
 * - Issue and verify [AgentDelegationCredential] VCs for delegated AI agents
 * - Publish v2 EndpointManifests registering delegated AI agent signing/encryption subkeys
 * - Countersign HITL [ApprovalAttestation] tokens for agent drafts and statutory OID4VP requests
 */
object AgentDelegationBridge {
    fun buildSignedManifestWithAgents(
        principalIdentityJson: String,
        seq: ULong,
        relaysJson: String,
        agentSigningKeysJson: String,
        extraEncryptionKeysJson: String? = null,
        nowSec: ULong = (System.currentTimeMillis() / 1000L).toULong(),
        ttlSec: ULong = 86_400UL * 30UL,
    ): String = buildAndSignManifestWithAgents(
        identityJson = principalIdentityJson,
        seq = seq,
        relaysJson = relaysJson,
        agentSigningKeysJson = agentSigningKeysJson,
        extraEncryptionKeysJson = extraEncryptionKeysJson,
        nowSec = nowSec,
        ttlSec = ttlSec,
    )

    fun issueDelegation(
        principalIdentityJson: String,
        subjectJson: String,
        validFromMs: ULong = System.currentTimeMillis().toULong(),
        validUntilMs: ULong = (System.currentTimeMillis() + 86_400_000L).toULong(),
    ): DelegationIssueResult = issueAgentDelegationJson(
        principalIdentityJson = principalIdentityJson,
        subjectJson = subjectJson,
        validFromMs = validFromMs,
        validUntilMs = validUntilMs,
    )

    fun verifyDelegation(
        delegationVcJson: String,
        nowMs: ULong = System.currentTimeMillis().toULong(),
        expectedPrincipalDid: String? = null,
        expectedActorDid: String? = null,
        expectedSigningKeyId: String? = null,
    ): VerifiedDelegationFfi = verifyAgentDelegationJson(
        delegationVcJson = delegationVcJson,
        nowMs = nowMs,
        expectedPrincipalDid = expectedPrincipalDid,
        expectedActorDid = expectedActorDid,
        expectedSigningKeyId = expectedSigningKeyId,
    )

    fun issueHitlApproval(
        principalIdentityJson: String,
        request: AgentApprovalRequestDto,
        approvedAtSec: ULong = (System.currentTimeMillis() / 1000L).toULong(),
    ): String = issueApprovalAttestationJson(
        principalIdentityJson = principalIdentityJson,
        recipientDid = request.recipientDid,
        docSha256Hex = request.docSha256,
        delegationDigestHex = request.delegationDigest,
        approvedAtSec = approvedAtSec,
    )

    fun verifyHitlApproval(
        approvalJson: String,
        principalDid: String,
        recipientDid: String,
        docSha256Hex: String? = null,
        delegationDigestHex: String,
    ) {
        verifyApprovalAttestationJson(
            approvalJson = approvalJson,
            principalDid = principalDid,
            recipientDid = recipientDid,
            docSha256Hex = docSha256Hex,
            delegationDigestHex = delegationDigestHex,
        )
    }
}
