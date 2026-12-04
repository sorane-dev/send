---
name: sorane-send-evidence-auditor
description: Cryptographically verify and report on Sorane Send eDelivery 3-layer receipt VCs, AgentDelegationCredential chains, ApprovalAttestations, and tamper-evident OrgOpenAuditEntry v2 hash chains.
---

# Sorane Send Evidence Auditor

Use this skill when auditing who sent, received, opened, or acknowledged a document, including verifying AI agent proxy authority and human approvals.

## Verification Checklist

1. **Export Evidence Bundle**:
   - Call `send_export_audit_bundle` (passing `envelope_id` when auditing a specific transaction) or read `send://audit/recent`.
   - For offline CLI verification of a local agent profile's hash chain, run `npm run send:cli -- audit verify --profile <profile_name>`.
2. **Verify All 4 Cryptographic Layers** via `send_verify_evidence`:
   - **Layer 1 (Delegation & Actor)**: Pass `delegation_vc` and `approval_attestation` (along with `expected_principal_did`, `expected_recipient_did`, `expected_doc_sha256`, `expected_delegation_digest`) to verify `AgentDelegationCredential` signature, validity window (`validFrom` ≤ event time < `validUntil`), monotonic attenuation if re-delegated, and `ApprovalAttestation` binding (`approved_by_did`, `recipient_did`, `doc_sha256`, `delegation_digest`, freshness).
   - **Layer 2 (Relay Receipts — Zero-Knowledge)**: Pass `receipt_vc` and `expected_receipt_issuer` (pinned from `GET /api/delivery/v1/receipt-issuer` → `{"issuer": "did:jwk:..."}` in deployment config) to verify `SubmissionReceiptCredential` and `RelayDeliveryReceiptCredential`. Confirm `actor_key_hash` / `acked_by_actor_key_hash` and `delegation_digest` match the agent's `KeyHash` and VC digest.
   - **Layer 3 (End-to-End Recipient Receipt)**: Verify `RecipientReceiptCredential` and explicitly report `receipt_level`:
     - `principal_confirmed`: Confirmed directly by the Principal's root key.
     - `agent_intake`: Acknowledged by a delegated AI agent (`acted_on_behalf_of`, `actor_did`).
   - **Layer 4 (Local Audit Hash Chain)**: Pass `audit_entries` to verify `OrgOpenAuditEntry` v2 chain continuity (`seq` monotonic, `prev_entry_hash` unbroken from genesis, every entry COSE_Sign1 signature valid).
3. **Report Format**:
   Present a concise, factual audit summary containing:
   - Accountable Principal DID (`principal_did`) and Actor DID (`actor_did` / `agent_label`)
   - Effective delegation scopes, constraints, and expiration
   - Whether human countersignature (`ApprovalAttestation`) was present and valid
   - Verified timestamps for `submitted_at`, `acked_at`, `verified_at`, and local `opened_at`
   - Any anomalies (`failedIndex`, missing receipts, scope mismatch, expired VC) highlighted prominently.
