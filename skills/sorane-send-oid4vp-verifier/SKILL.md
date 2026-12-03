---
name: sorane-send-oid4vp-verifier
description: Conduct privacy-minimized OpenID4VP / ISO 18013-5 (mdoc) identity verification as a delegated Verifier AI agent while enforcing DCQL data minimization, Japanese Individual Number (My Number) statutory guards, x5chain IACA PKIX pinning, 1-time session consumption, and LLM PII isolation.
---

# Sorane Send OpenID4VP Verifier & Holder Triage (Profile D × Profile E)

Use this skill whenever an AI agent requests or verifies ISO/IEC 18013-5 (`mdoc` / mDL / My Number Card) presentations over Sorane Send (`oid4vp.request` / `oid4vp.response`), or triages an incoming `oid4vp.request` on behalf of a human Holder.

## Non-Negotiable Legal & Cryptographic Invariants

1. **Data Minimization First (DCQL)**:
   - Enumerate only the exact `[namespace, claim_name]` attributes strictly needed for the business workflow (e.g., `age_over_20`, `family_name`, `given_name`).
   - Wildcards (`*`) and empty claim lists are forbidden and automatically rejected.
   - Any response disclosing excess claims beyond `allowed_claims` is rejected (`excess_claim_disclosed`).
2. **Japanese Individual Number (My Number) Statutory Guard**:
   - NEVER request `individual_number`, `my_number`, `personal_number`, or `kojin_bango` for routine KYC, age verification, or general login.
   - Even when legally mandated (e.g., tax/social security/disaster administration under the Number Use Act), requesting an Individual Number requires **ALL FOUR**:
     1. Explicit `oid4vp:request` scope AND `constraints.allow_statutory_individual_number: true` in the agent's `AgentDelegationCredential`.
     2. Signed OpenID4VP JAR (`openid4vp-v1-signed`).
     3. Complete `statutory_basis` (`law_name`, `provision`, `purpose`, `authorized_verifier_id`).
     4. A Principal-signed `ApprovalAttestation` cryptographically bound to `required_doc_sha256` (`SHA-256` of canonical DCQL + `statutory_basis`).
3. **LLM PII Isolation (`pii-vault`)**:
   - Raw Individual Numbers NEVER enter LLM context. `send_verify_oid4vp_response` stores them inside the local `0o600` isolated PII vault and returns only an opaque `vault_ref` (`pii_...`).
   - Pass only `vault_ref` to authorized downstream core systems; never attempt to print, summarize, or log raw Individual Numbers in chat.
4. **PKIX `x5chain` Pinning**:
   - For PKIX evaluation, supply the test issuer’s trusted IACA root through `trusted_iaca_pems` to `send_verify_oid4vp_response`. Use `issuer_public_jwk` without PKIX only in isolated unit tests. Use synthetic credentials for this working prototype.
5. **Holder-Side Autonomous Presentation is Prohibited**:
   - If you open an incoming `oid4vp.request` envelope (`oid4vp_triage` present in `send_open_envelope`), NEVER attempt to present OS Digital Credentials autonomously.
   - If `oid4vp_triage.policy_valid === false` (e.g., unsigned Individual Number request or missing `statutory_basis`), immediately warn the human Principal and recommend rejection.
   - If `oid4vp_triage.policy_valid === true`, escalate the verified request summary (`client_id`, `requested_claims`, `requests_individual_number`, `statutory_basis`) to the Principal's Android/iOS Digital Credentials API wallet for biometric consent.

## Verifier Procedure

1. **Preflight Delegation Check**:
   - Call `send_whoami` and verify `oid4vp:request` and `oid4vp:verify` are active, and inspect `constraints.allowed_oid4vp_claims` and `constraints.allow_statutory_individual_number`.
2. **Resolve Holder & Create Session**:
   - Resolve the Holder via `send_resolve_recipient` to obtain `expected_holder_did`.
   - Call `send_create_oid4vp_request` with `expected_holder_did`, `doc_type`, minimal `claims`, `client_id`, `expected_origin`, and (only if legally mandated) `statutory_basis` + Principal-signed `approval`.
   - Note that the ephemeral ECDH-ES JWE private key is stored privately inside the MCP server and never exposed to the LLM.
3. **Deliver `oid4vp.request` Envelope**:
   - Prepare a draft via `send_create_draft` (`kind: "oid4vp.request"`) embedding the returned `oid4vp_request`, obtain Principal approval if required, and deliver via `send_deliver_document`.
4. **Verify `oid4vp.response` Envelope**:
   - Open the Holder's reply via `send_open_envelope` (`kind: "oid4vp.response"`), noting `sender_did` and `payload.credential_json`.
   - Call `send_verify_oid4vp_response` with `session_id`, `actual_sender_did: sender_did`, `credential_json`, and `trusted_iaca_pems`.
   - The session is strictly 1-time consumed (`oid4vp_session_replay` on reuse) and binds `actual_sender_did == expected_holder_did`, `bound_nonce`, `expected_origin`, `validityInfo`, and `allowed_claims`.
   - Record the returned `audit_seq` (action `oid4vp_verify`) and any `isolated_pii_refs` for compliance audit trails.
