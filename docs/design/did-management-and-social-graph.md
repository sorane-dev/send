# DID Management Model, Pairwise Anti-Spam, and Social Graph Design

**English** · [日本語](did-management-and-social-graph-ja.md)

> **Status**: Implemented (2-primitive × 3-axis model implemented across TypeScript `protocol/social-graph.ts`, Rust `crates/send-crypto/src/social_graph.rs`, Go `interop/go/send/social_graph.go`, Android/iOS SDKs, JSON Schema `docs/schemas/delivery-protocol-v2.schema.json`, and 25 zero-`sorry` Lean 4 theorems in `DeliverySpec/SocialGraph.lean`)
> **Related**: [Distributed Document Delivery](distributed-document-delivery.md) · [DID Name Resolution](did-name-resolution.md) · [AI Agent Delegation and MCP](agent-delegation-and-mcp.md) · [Lean 4 Formal Models](../formal/delivery/README.md)

---

## 1. Purpose

Sorane Send uses self-certifying `did:jwk` identifiers and signed `EndpointManifest` documents so delivery does not depend on any single host or directory. To apply this foundation cleanly across interpersonal messaging, e-government applications, organization-initiated sensitive collection (such as Japanese My Number collection), B2B exchanges, anonymous whistleblowing, and shelter/event distribution, this document defines:

1. A **3-tier DID role model** using `did:jwk` uniformly (Public/Anchor, Pairwise Relationship, and Thread/Ephemeral).
2. **Capability-based anti-spam** grounded in Pairwise DIDs, including its limits and relay-layer complements.
3. A **unified local Contact / Channel Graph** that hides DID proliferation behind user-facing contacts and threads, synchronized via Passkey PRF-wrapped vaults with privacy-tiered notifications.
4. A **generalized 2-primitive (`Invite` / `Knock`) × 3-axis** model for establishing channels and growing a Social Graph.
5. **Lean 4 formal verification invariants** (`DeliverySpec/SocialGraph.lean`).

---

## 2. Three-Tier DID Role Model (Uniform `did:jwk`)

Rather than introducing additional DID methods, Sorane Send classifies `did:jwk` + `EndpointManifest` by visibility and lifecycle:

| Tier | Role | Public Directory | Typical Uses | Rotation / Termination |
| :--- | :--- | :--- | :--- | :--- |
| **1. Public / Anchor DID** | Intake entry point & trust anchor (signing identity) | **Yes** (`corp:jp:*`, `web:*`, `github:*`, DNS TXT) | Organization intake, public profile, VC / invitation signer | Long-lived (`KeySuccessionCert`) |
| **2. Pairwise Relationship DID** | Persistent 1-to-1 channel | **No** | Interpersonal messaging, ongoing citizen↔org channels, B2B accounts | Local `revoked` per peer |
| **3. Thread / Ephemeral DID** | Scoped per-case / per-collection channel | **No** | E-applications, inquiries, **My Number collection**, anonymous consultations | `archived` / discarded on close |

- **Public DIDs are entry points and trust anchors, not permanent inbox addresses**: real exchanges upgrade promptly to Pairwise or Thread DIDs.
- **Outer unlinkability, inner attestation**: relay buckets (`sha256(did:jwk)`) remain unlinkable Pairwise/Thread DIDs, while identity or eligibility proofs (SD-JWT / mDOC) travel inside the COSE-encrypted payload.

---

## 3. Pairwise DIDs as Capability-Based Anti-Spam

### Strengths
1. **Structural prevention of unsolicited spam**: an unpublished 256-bit `recipient_bucket` acts as a secret submission capability; directory scraping cannot produce spam targets.
2. **Canary tracing and localized revocation**: spam arriving on a peer-specific bucket identifies the leaked peer/device immediately. Marking that single channel `revoked` cuts off the abuse without affecting any other relationship in the Social Graph.

### Limits and Complements
- **Public Anchor intake remains reachable**: protect public intake DIDs with `EndpointManifest.submission_policy` (`require_oid4vp`, `pow_difficulty`, `min_trust_level`, `quarantine_unknown_senders`), upgrading accepted requests into dedicated Pairwise/Thread channels.
- **Leaked bucket relay retention**: support optional recipient-initiated bucket closure (`410 Gone` tombstone) and, where unlinkability is not the top priority, optional per-bucket single-sender ACLs (forbidden on `privacy_tier = high` channels).
- **Multi-bucket polling/notification overhead**: addressed via lifecycle pruning and privacy-tiered notifications (§4.3).

---

## 4. Low-Overhead Contact / Channel Graph

To prevent DID management overhead, the existing [`AliasVaultStore`](../../protocol/alias-vault.ts) and [`PairwiseIdentityStore`](../../protocol/delivery-client.ts) are unified into a local `ContactVault` encrypted with [`WrappedVaultEnvelope`](../../protocol/findability.ts) (Passkey WebAuthn PRF):

- **`Contact`** (local UUID): logical person or organization (`display_name`, `verified_claims`, `public_anchors[]`, `channels[]`).
- **`ChannelRecord`**: one Pairwise or Thread channel under a `Contact`, carrying `kind` (`relationship` | `thread`), `establishment` (`invite` | `knock`), `status` (`invited` | `pending_verification` | `active` | `archived` | `revoked`), orthogonal `mute: { muted, updated_at }`, `privacy_tier` (`standard` | `high`), `key_scope` (`personal` | `org_duty` | `role_restricted`), `allowed_roles`, `attestations`, `my_identity`, `peer_identity`, and `invite_state` (`invite_nonce`, `expires_at`, `max_uses`, `used_count`).

### Lifecycle and Multi-Device Sync (Revocation Wins + Orthogonal LWW Mute)
- Monotonic lifecycle states: `invited` / `pending_verification` → `active` → terminal `archived` or `revoked`.
- `archived` and `revoked` are **irreversible terminal states**; reconnecting always mints a fresh Pairwise DID.
- Cross-device vault merges use a **5-state Join-Semilattice** ordered `revoked > archived > active > pending_verification > invited`, ensuring a revocation on one device can never be resurrected by stale state on another.
- Reversible notification muting (`mute: { muted, updated_at }`) is decoupled from `status` and merged via orthogonal **Last-Write-Wins (LWW)** (`muteJoin`), so active channels can be muted and unmuted across devices without breaking terminal monotonicity.

### Notification Privacy Tiers
- **`standard`**: multiple Pairwise buckets may share a device Web Push subscription so the client fetches only buckets with new mail (zero background polling).
- **`high`** (anonymous consultation, whistleblowing, strict unlinkability): sharing a Web Push endpoint across buckets is **forbidden**; the client uses independent per-bucket polling (`collectPairwiseInboxes`) or dedicated streams.

---

## 5. Generalized Social Graph Model (2 Primitives × 3 Axes)

All onboarding and channel-establishment flows collapse into **2 wire primitives** parameterized by **2 orthogonal policy/operation axes**:

1. **Axis 1 — Establishment Primitive**:
   - **`Invite`** (bounded capability): one party issues `ChannelInvitation(channel_did, invite_nonce, expires_at, max_uses)` over any transport (QR, link, existing channel, portal, paper); the peer responds with `channel.accept`. `max_uses = 1` covers one-time invites directly; `max_uses > 1` (e.g., shelter boards and event QRs) uses the invite's `inviter_channel_did` strictly as a **bounded rendezvous entry**, upgrading each responder via a signed `channel.invite-upgrade` response onto a **distinct Pairwise channel DID** (`upgraded_channel_did ≠ inviter_channel_did`) so per-peer Canary tracing and revocation remain intact.
   - **`Knock`** (public intake → upgrade): initiator sends `channel.knock(initiator_channel_did)` to a public Anchor DID; after passing `submission_policy`, the responder replies with `channel.accept(responder_channel_did)` to upgrade into a dedicated channel. Verification requires `resp.responder_did == req.target_anchor_did`, matching `knock_id` and peer DIDs, and valid signatures and manifests on both sides (preventing MITM hijack).
2. **Axis 2 — Trust Bootstrap / Attestation** (orthogonal guards):
   - **OOB** (physical presence / existing out-of-band channel)
   - **Anchor Signature** (verified `corp:jp:*` / `web:*` / `github:*` Anchor DID binds the channel DID)
   - **Third-Party Endorsement** (COSE-signed `EndorsementAttestation` from an existing `active` channel's peer DID; peer opens **their own** channel; never escalates trust to `vc_attested`)
   - **Delegation Proof** (unified Profile E `AgentDelegationCredential` carrying scope `channel:establish` and `constraints.allowed_target_anchors`, optionally paired with professional license VC / HITL countersign; delegate establishes or operates a **Principal-owned** channel whose manifest MUST bind an active `role: "principal"` encryption key)
   - **OID4VP / Attribute VC** (full identity verification or selective-disclosure eligibility proof)
3. **Axis 3 — Operational Parameters**:
   - `kind`: `relationship` vs `thread`
   - `key_scope`: `personal` vs `org_duty` vs `role_restricted` (e.g., `pii_officer`, `counselor`, `principal`)
   - `privacy_tier`: `standard` vs `high`

### Complete Scenario Matrix

| Axis 2: Trust Bootstrap | Axis 1 = **`Invite`** (Bounded Capability) | Axis 1 = **`Knock`** (Public Intake → Upgrade) |
| :--- | :--- | :--- |
| **1. OOB / None** | In-person QR (`max_uses = 1`), one-time invite link, shelter/event QR (`max_uses = N` → per-responder Pairwise upgrade) | **Anonymous consultation / whistleblowing / open disaster intake** (Anchor-verified intake + `counselor` keys; sender unverified + `privacy_tier = high`) |
| **2. Anchor Signature** | **Org-initiated sensitive collection: My Number** (`thread`, `role_restricted: ["pii_officer"]`), ongoing org→individual channels (municipal portal, school, clinic) | **E-applications & support** (individual → org, single-sided Anchor), **B2B corporate channels** (mutual `corp:jp:*` Anchor signatures, `relationship`) |
| **3. Third-Party Endorsement** | Friend introduction (Web of Trust), internal org handoff (front desk → specialist department) | **Vouched Knock** (medical referral transfer, partner-referred B2B onboarding, invite-only community intake) |
| **4. Delegation Proof** | Delegated response to Principal-addressed collection (family / guardian / licensed advisor) | **Licensed / family proxy filing** (tax accountant e-Tax, labor consultant e-Gov, patent attorney `Knock` with Profile E `AgentDelegationCredential` + license VC) |
| **5. OID4VP / Attribute VC** | Verified My Number submission (Anchor + OID4VP), **eligibility-only anonymous invite** (licensed professionals / members without real name) | Identity-gated public services & Pull dataset authz, **anonymous eligibility knock** (resident-only comment / clinician consultation, `privacy_tier = high`) |

### Explicitly Guarded / Forbidden Combinations
1. **Unverified (`self_asserted`) `Knock` target for sensitive payloads**: client blocks sensitive submissions / VC presentations to unverified public endpoints (anti-phishing).
2. **Endorsement-only trust escalation**: a third-party introduction requires both an active introducer channel and a valid COSE `EndorsementAttestation` signature, and never escalates a channel to `vc_attested`.
3. **`privacy_tier = high` with shared Push endpoints**: forbidden regardless of establishment primitive.
4. **Delegate-initiated root-only channel operations & missing Principal key**: delegates cannot revoke a Principal's channel, remove Principal decryption keys, or establish a proxy channel without binding an active `role: "principal"` encryption key in the channel manifest.

### Example: Organization-Initiated My Number Collection
Symmetric to citizen-initiated e-applications (`Knock`), a company collecting an employee's or contractor's My Number uses **`Invite` + Anchor Signature + OID4VP + `role_restricted: ["pii_officer"]`**:
1. The company's verified Anchor DID (`corp:jp:<13-digit>`) signs a single-use `ChannelInvitation` pointing to a dedicated Thread DID (`Org_T1`) whose `encryption_keys[]` contain **only** designated PII-handling officer / KMS keys.
2. The individual's client verifies the Anchor signature before opening the submission flow (blocking fake collection sites), generates a disposable `User_T1`, and submits the COSE-encrypted payload + identity VC.
3. Only PII-handling officers can decrypt (`OrgOpenAuditEntry` logs access); the organization returns a `RecipientReceiptCredential` and both sides transition `Org_T1` / `User_T1` to `archived`.

### Delegation Integration and Scope Boundaries
- **Unified Profile E Credential**: proxy channel establishment reuses Profile E `AgentDelegationCredential` directly—with `DelegationScope = "channel:establish"` and `constraints.allowed_target_anchors` (monotonically attenuated on re-delegation)—eliminating any duplicate delegation grant format.
- **Principal Ownership Binding & Asymmetric Routing**: a proxy-established channel's `EndpointManifest.encryption_keys[]` MUST include an active `role: "principal"` key alongside `role: "delegate"`. Routine clarifications wrap to `["principal", "delegate"]`, while critical notices (decisions, refunds, registration tokens) restrict decryption to `["principal"]` only. Replacing or removing a delegate key cleanly hands off the channel without losing history.
- **Explicit Scope Boundaries**: static G2G inter-agency queries (e.g., My Number Information Providing Network) operate over static E2EE graphs outside the dynamic Social Graph state machine; mandatory legal service (opt-out disallowed), pre-opening sealed bids (time-lock/threshold crypto), and public registries (e.g., Official Gazette) sit outside consent-based Pairwise E2EE.

---

## 6. Lean 4 Formal Verification Targets (`DeliverySpec/SocialGraph.lean`)

The 2-primitive × 3-axis model (with unified Profile E Delegation) verifies **25 zero-`sorry` theorems** across **4 layers**:

1. **Establishment soundness**: `invite_bounded_uses`, `invite_single_use_no_replay`, `invite_expired_rejected`, `multi_use_invite_upgrades_to_distinct_channel`, `knock_upgrade_binds_responder_to_target_anchor`, `knock_upgrade_binds_session_and_peer`, `sensitive_knock_rejects_self_asserted_target`.
2. **Orthogonal guards**: `anchor_bound_invite_requires_verified_anchor`, `endorsement_requires_active_introducer`, `endorsement_requires_valid_signature`, `endorsement_no_trust_escalation`, `role_restricted_thread_excludes_other_roles`, `high_privacy_tier_no_shared_push_endpoint`.
3. **Channel state machine & sync convergence**: `revoke_channel_isolates_blast_radius`, `terminated_channel_rejects_delivery`, `channelStatusJoin_idempotent`, `channelStatusJoin_comm`, `channelStatusJoin_assoc`, `channel_sync_revocation_wins`, `channel_sync_archived_cannot_reopen_to_active`, `mute_toggle_reversible_on_active`.
4. **Unified Profile E Delegation × Social Graph**: `proxy_establish_requires_target_and_scope`, `delegate_cannot_perform_channel_root_op`, `principal_only_notification_excludes_delegate`, `removed_delegate_excluded_from_future_wraps`.
