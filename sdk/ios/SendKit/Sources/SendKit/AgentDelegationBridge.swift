// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation

/// Profile E mobile Principal bridge enabling iOS wallets (Face ID / Touch ID gated) to:
/// - Issue and verify `AgentDelegationCredential` VCs for delegated AI agents
/// - Publish v2 EndpointManifests registering delegated AI agent signing/encryption subkeys
/// - Countersign HITL `ApprovalAttestation` tokens for agent drafts and statutory OID4VP requests
public enum AgentDelegationBridge {
    public static func buildSignedManifestWithAgents(
        principalIdentityJson: String,
        seq: UInt64,
        relaysJson: String,
        agentSigningKeysJson: String,
        extraEncryptionKeysJson: String? = nil,
        nowSec: UInt64 = UInt64(Date().timeIntervalSince1970),
        ttlSec: UInt64 = 86_400 * 30
    ) throws -> String {
        try buildAndSignManifestWithAgents(
            identityJson: principalIdentityJson,
            seq: seq,
            relaysJson: relaysJson,
            agentSigningKeysJson: agentSigningKeysJson,
            extraEncryptionKeysJson: extraEncryptionKeysJson,
            nowSec: nowSec,
            ttlSec: ttlSec
        )
    }

    public static func issueDelegation(
        principalIdentityJson: String,
        subjectJson: String,
        validFromMs: UInt64 = UInt64(Date().timeIntervalSince1970 * 1000),
        validUntilMs: UInt64 = UInt64((Date().timeIntervalSince1970 + 86_400) * 1000)
    ) throws -> DelegationIssueResult {
        try issueAgentDelegationJson(
            principalIdentityJson: principalIdentityJson,
            subjectJson: subjectJson,
            validFromMs: validFromMs,
            validUntilMs: validUntilMs
        )
    }

    public static func verifyDelegation(
        delegationVcJson: String,
        nowMs: UInt64 = UInt64(Date().timeIntervalSince1970 * 1000),
        expectedPrincipalDid: String? = nil,
        expectedActorDid: String? = nil,
        expectedSigningKeyId: String? = nil
    ) throws -> VerifiedDelegationFfi {
        try verifyAgentDelegationJson(
            delegationVcJson: delegationVcJson,
            nowMs: nowMs,
            expectedPrincipalDid: expectedPrincipalDid,
            expectedActorDid: expectedActorDid,
            expectedSigningKeyId: expectedSigningKeyId
        )
    }

    public static func issueHitlApproval(
        principalIdentityJson: String,
        request: AgentApprovalRequest,
        approvedAtSec: UInt64 = UInt64(Date().timeIntervalSince1970)
    ) throws -> String {
        try issueApprovalAttestationJson(
            principalIdentityJson: principalIdentityJson,
            recipientDid: request.recipientDid,
            docSha256Hex: request.docSha256,
            delegationDigestHex: request.delegationDigest,
            approvedAtSec: approvedAtSec
        )
    }

    public static func verifyHitlApproval(
        approvalJson: String,
        principalDid: String,
        recipientDid: String,
        docSha256Hex: String? = nil,
        delegationDigestHex: String
    ) throws {
        try verifyApprovalAttestationJson(
            approvalJson: approvalJson,
            principalDid: principalDid,
            recipientDid: recipientDid,
            docSha256Hex: docSha256Hex,
            delegationDigestHex: delegationDigestHex
        )
    }
}
