# Roster Management, QR Intake, VC Issuance, and AI Assistance Design

**English** · [日本語](roster-management-ja.md)

> **Status**: M1–M4, Option E Stage 2 (S3 Snapshot Sync), evacuee shelter field operations (PR #93), SD-JWT VC issuance & PWA Roster UI wiring (PR #99), Spot `COSE_Encrypt0` X-Wing PQC KEM (PR #102), declarative Markdown+YAML procedure template compiler (PR #106), and Lean 4 formal specification ([`DeliverySpec/Roster.lean`](../formal/delivery/DeliverySpec/Roster.lean), 16 theorems) implemented across `protocol/roster.ts`, `protocol/spot-intake.ts` v2, `protocol/mdoc-issuer.ts`, `protocol/sdjwt-issuer.ts`, `protocol/procedure-template.ts`, `site/spot/` v2, `site/app/roster-ui.js`, and `mcp/roster-tools.ts`.
> **Priority**: Deeply build out QR-driven roster preparation (evacuee rosters, event attendee rosters, etc.) first while maintaining a shared foundation (`RosterCore`) reusable for employee rosters and employee ID VC issuance. Credential formats prioritize **ISO mdoc with dual SD-JWT VC support**, paired with **AI agent assistance (MCP + Profile E delegation)**.
> **Related documents**: [DID Management & Social Graph Design](did-management-and-social-graph.md) / [KVS Stateless Containers Design](kvs-stateless-containers.md) / [Custom S3 Storage & Large Transfers](custom-s3-storage.md) / [OID4VP / ISO 18013-5 mdoc](oid4vp-mdoc-dc-api.md) / [Agent Delegation, CLI & MCP Design](agent-delegation-and-mcp.md) / [In-App Guidance & AI Assistant Design](ai-assistant-and-byoai.md)

---

## 1. Background and Goals

soraneSend already provides the following building blocks:

- **Social Graph / `ContactVault`** ([`protocol/social-graph.ts`](../../protocol/social-graph.ts)): 3-tier `did:jwk`, multi-use invitations (`max_uses > 1` → `channel.invite-upgrade`), 5-state Join-Semilattice sync, and `role_restricted` key scopes.
- **soraneSpot** ([`protocol/spot-intake.ts`](../../protocol/spot-intake.ts), [`site/spot/`](../../site/spot/index.html)): signed forms, COSE-encrypted responses (supporting X-Wing PQC KEM), offline Base45 QR (`SPOT1:`), and formula-injection-safe CSV export.
- **OpenID4VC / mdoc** ([`protocol/oid4vp-mdoc.ts`](../../protocol/oid4vp-mdoc.ts), [`deploy/oid4vci-wallet/`](../../deploy/oid4vci-wallet/README.md), [`deploy/oid4vp-verifier/`](../../deploy/oid4vp-verifier/server.mjs)): OIDF HAIP 1.0 conformance-tested mdoc Wallet and mdoc/SD-JWT Verifier (including Status List / Identifier List revocation checks).
- **AI Agent Delegation / MCP** ([`mcp/server.ts`](../../mcp/server.ts), [`protocol/agent-delegation.ts`](../../protocol/agent-delegation.ts)): Profile E dynamic scope enforcement, private key isolation, untrusted-data framing, and Draft → Passkey HITL approval.

This design unifies those components into an operational workflow for **safely and efficiently preparing rosters, issuing/revoking/verifying verifiable credentials (VCs), and communicating with roster members**, targeting evacuee and event attendee QR intake first while scaling seamlessly to employee directories and administrative procedures.

### Design Principles
1. **Local-First / Offline Continuity**: Even during disasters or venue connectivity outages, intake, decryption, provisional entry, duplicate detection, and QR handoff complete locally on staff devices.
2. **Zero-Knowledge Storage & Column-Level Access Isolation**: Relays and external object storage only handle ciphertext, and sensitive columns (medical conditions, allergies, Japanese Individual Number / My Number, etc.) are encrypted separately under `role_restricted` keys so general staff cannot decrypt them.
3. **Loose Coupling Between Contacts/Channels and Rosters**: Account-free one-off respondents (evacuees, event attendees) and persistent-channel holders (employees, residents) are represented in the same roster model.
4. **mdoc-First, Dual-Format Credential Abstraction**: ISO 18013-5 mdoc (`mso_mdoc`) and SD-JWT VC (`dc+sd-jwt`) share a single `CredentialTemplate` abstraction.
5. **Strict Safety Boundary for AI Assistance**: AI agents handle form drafting, entity reconciliation, triage, summaries, and VC batch drafts, while commits, signing, revocation, restricted-column decryption, and broadcasts cannot execute without Profile E scopes and Passkey HITL approval.

---

## 2. Common Data Model (`RosterCore`)

Rather than bloating `Contact` (person/organization entities) or `Channel` (pairwise transport), `RosterCore` introduces a 3-layer model with **`Roster`** and **`RosterEntry`** above them:

```mermaid
erDiagram
    Roster ||--o{ RosterField : defines
    Roster ||--o{ RosterEntry : contains
    Roster ||--o{ CredentialTemplate : configures
    Roster ||--o{ RosterEvent : records
    RosterEntry }o--o| Contact : "links (optional)"
    RosterEntry }o--o| Channel : "upgrades (optional)"
    RosterEntry ||--o{ IssuedCredentialRef : holds
```

### 2.1 `Roster` (Roster Definition)
```text
Roster {
  schema: "sorane.roster.v1"
  roster_id: string                        // UUID / ULID
  template_kind: "evacuee" | "attendee" | "employee" | "custom"
  title: string
  owner_anchor_did: string                 // Organizer / organization Anchor DID
  intake_channel_did?: string              // QR intake rendezvous DID (Invite max_uses=N)
  fields: RosterField[]                    // Typed field definitions + sensitivity / allowed_roles
  status_machine: RosterStatusDef[]        // e.g. pending -> admitted -> checked_out -> removed
  retention_policy: {
    expires_at?: number                    // Scheduled automatic disposal (unix sec)
    crypto_shred_key_id: string            // Roster-specific DEK ID (destroy key on disposal)
  }
  credential_templates: CredentialTemplate[]
  staff_roles: Record<string, string[]>    // role -> authorized staff DIDs / public keys
  created_at: number
  updated_at: number
}
```

### 2.2 `RosterField` (Typed Field + Column-Level Protection)
```text
RosterField {
  id: string                               // ^[a-z][a-z0-9_]{0,31}$
  label: string
  type: "text" | "textarea" | "select" | "multiselect" | "boolean" | "number" | "date"
  options?: string[]                       // For select / multiselect
  required: boolean
  sensitivity: "general" | "restricted"    // restricted fields are encrypted separately for allowed_roles
  allowed_roles?: string[]                 // e.g. ["medical_officer"], ["pii_officer"]
  oid4vp_claim_hint?: {                    // OID4VP autofill mapping
    doctype?: string
    namespace?: string
    element?: string
    sd_jwt_claim?: string
  }
  dedup_key?: boolean                      // Included in blind HMAC deduplication digest
  export_mask?: "none" | "partial" | "omit" // Default CSV export masking policy
}
```

### 2.3 `RosterEntry` (Roster Row) and State Transitions
```text
RosterEntry {
  entry_id: string                         // Unique ID within the roster
  roster_id: string
  contact_id?: string                      // Optional link to ContactVault
  channel_id?: string                      // Optional upgraded Pairwise channel
  reply_target?: { did: string; manifest_seq?: number } // Two-way reply / VC delivery target
  trust_level: "self_asserted" | "staff_verified" | "vc_attested"
  status: "pending" | "active" | "temporarily_away" | "checked_out" | "removed"
  household_id?: string                    // Household / group link
  proxy_by?: { entry_id?: string; staff_did?: string; relation?: string }
  general_values: Record<string, unknown>  // General columns (protected by roster general DEK)
  restricted_envelopes: Record<string, string> // role -> COSE ciphertext (sensitive columns)
  dedup_digests: string[]                  // Roster-salted HMAC-SHA256 for duplicate candidate detection
  checkins: CheckinRecord[]                // Entry / supply round / safety check timestamps
  issued_credentials: IssuedCredentialRef[] // Issued VCs and Status List indices
  source_envelope_id?: string              // Initial soraneSpot envelope ID
  created_at: number
  updated_at: number
}
```

### 2.4 Multi-Device Sync State Machine (CRDT)
Following the Join-Semilattice design in [`SocialGraph.lean`](../formal/delivery/DeliverySpec/SocialGraph.lean), multiple staff devices (e.g., shelter entrances A/B, multiple HR officers) converge cleanly even under offline editing:

- **All mutations are recorded as signed append-only events (`RosterEvent`)**: `entry.created`, `entry.updated`, `entry.status_changed`, `entry.checkin`, `entry.credential_issued`, `entry.credential_revoked`, `entry.merged`, `entry.removed`.
- **Monotonic Lifecycle Merge (Removal Wins)**: `removed` is an irreversible terminal state so an older `active` event from an offline device can never revive a removed row. Transient field states such as `active ⇄ temporarily_away` switch reversibly via orthogonal LWW / Lamport-timestamped flags.
- **Attribute Conflict Resolution**: Per-field LWW with lexicographic `(hlc_timestamp, actor_did)` tie-breaking. Overwriting a `vc_attested` field with a `self_asserted` value raises a review flag.

---

## 3. Roster Synchronization Storage Architecture (Pros / Cons Comparison)

How `Roster` definitions and `RosterEvent` delta logs are stored and synchronized across staff devices directly impacts operational cost, offline resilience, data sovereignty, and relay complexity. Five candidate architectures were evaluated:

### 3.1 Candidate Options

#### Option A: Local Device Only (IndexedDB / SQLite) + Manual Offline Sync (QR / Encrypted File)
- **Mechanism**: Local DB on each device is the sole source of truth; sync happens via encrypted delta files (`.sroster`), USB/AirDrop, or staff-to-staff QR scans.
- **Pros**: Zero server/cloud dependency (100% functional during blackouts), zero relay changes, zero external metadata exposure.
- **Cons**: Manual merging becomes cumbersome with 3+ staff devices; no real-time headcount or double-distribution checks; device loss risks data loss without explicit backups; hard to integrate remote MCP/AI agents.

#### Option B: Existing Send Relay COSE Envelopes (Inbox / Profile C Threads)
- **Mechanism**: Staff share a roster channel (`org_duty` multicast key or pairwise delivery) and exchange `RosterEvent` items as standard COSE envelopes (`sdd1:`), applying them to local CRDT stores on inbox fetch.
- **Pros**: Works immediately with **zero relay modifications** across Cloudflare, 5-cloud KVS, and SQLite; full E2EE/zero-knowledge; near-real-time sync via Web Push / WebSocket; native fit with Profile E audit logs.
- **Cons**: Subject to relay inbox quota (256 slots) and TTL, preventing multi-thousand-row rosters or long event histories from living solely in inboxes; late-joining shift staff need catch-up snapshots; $O(M)$ send fanout if sent per-staff.

#### Option C: Custom S3 / Object Storage ([custom-s3-storage.md](custom-s3-storage.md))
- **Mechanism**: Store encrypted snapshots (`snapshot-<seq>.cose`) and append-only event chunks (`events/<actor>/<hlc>.cose`) in an organizer-managed private S3-compatible bucket (AWS S3, GCS, R2, Sakura Object Storage, etc.).
- **Pros**: Scales to tens of thousands of rows and long-term retention without inbox/TTL caps; preserves full data sovereignty (organization-owned bucket / sovereign regions); instant catch-up for shift-change staff by pulling latest snapshot + delta chunks; reuses existing SigV4 presign + chunked AEAD + bucket lifecycle rules.
- **Cons**: Higher initial setup friction for ad-hoc events or sudden disasters; S3 lacks strong conditional CAS/push notifications (requires actor-prefixed append + periodic compaction and polling or relay push pairing).

#### Option D: Dedicated Roster Sync API on Relay KVS ([kvs-stateless-containers.md](kvs-stateless-containers.md) / DO SQLite)
- **Mechanism**: Add dedicated endpoints (e.g. `/api/delivery/v1/rosters/:roster_id/events`) backed by `KvBackend` / DO SQLite.
- **Pros**: Strongest real-time CAS consistency and zero-config multi-device sync; unified TTL and rate-limit controls.
- **Cons**: High cross-stack implementation cost (TS, Rust, OpenAPI, Lean 4, 5-cloud KVS schemas); shifts soraneSend relays away from lightweight ephemeral DTN toward long-term data hosting liability; constrained by per-item KVS size limits (400 KiB–1 MiB).

#### Option E: Hybrid (Local-First + Pluggable Backend by Scale/Phase)
- **Mechanism**: Treat the **device-local `RosterEvent` CRDT store (IndexedDB / SQLite) as the Single Source of Truth**, with a pluggable `RosterSyncAdapter`:
  1. **Offline / Local Adapter (Always On)**: Local DB + encrypted delta file / QR import-export.
  2. **Relay Envelope Adapter (Zero-Config Real-Time)**: Propagate deltas immediately via existing relay COSE envelopes (Option B) for small-to-medium shelters/events.
  3. **Custom S3 Snapshot Adapter (Large-Scale / Long-Term / Sovereign)**: Automatically offload encrypted snapshots and append chunks to Custom S3 (Option C) for large shelters, employee directories, shift-change catch-up, and data sovereignty.

### 3.2 Comparison Matrix

| Criterion | Option A: Local Only | Option B: Relay Envelopes | Option C: Custom S3 | Option D: New Relay KVS API | **Option E: Hybrid (Recommended)** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Full Offline Resilience** | Excellent | Good (w/ local) | Good (w/ local) | Good (w/ local) | **Excellent (Local-First)** |
| **Zero-Config Onboarding** | Excellent | Excellent | Fair (needs bucket) | Excellent | **Excellent (starts on B)** |
| **Real-Time Sync & Push** | None | Good (Push/WS) | Fair (polling) | Excellent | **Good (B push + C bulk)** |
| **Large Scale (1k–10k+) & Retention** | Good | Poor (256 inbox cap) | Excellent | Good (KVS storage cost) | **Excellent (auto-offload to C)** |
| **Data Sovereignty** | Excellent | Fair (transient relay) | Excellent | Poor (relay-held) | **Excellent (full self-host w/ C)** |
| **Zero-Knowledge (No PII Exposure)** | Excellent | Excellent | Excellent | Excellent (metadata only) | **Excellent** |
| **Relay Modification Cost** | **None** | **None** | **Minimal** (existing S3 API) | **High** (TS/Rust/KVS/OpenAPI) | **Minimal (phased)** |
| **Shift-Change Staff Catch-Up** | Fair (manual) | Fair (peer resend) | Excellent | Excellent | **Excellent (w/ C)** |

### 3.3 Adopted Phased Strategy

**Option E (Local-First + `RosterSyncAdapter`)** is adopted:
1. **M1–M2**: Local (IndexedDB/SQLite + file/QR) + Relay Envelope Adapter (Option B) — zero relay changes.
2. **M3+**: Add Custom S3 Snapshot Adapter (Option C) for large/long-lived rosters, using relay envelopes solely as latest-snapshot pointer notifications (matching the Claim Check pattern).
3. **Option D**: Deferred unless high-frequency concurrent check-in contention proves Option B + C insufficient.

---

## 4. QR-Driven Roster Intake (`soraneSpot v2`)

Extends [`protocol/spot-intake.ts`](../../protocol/spot-intake.ts) (`sorane.spot.form.v1`) with `sorane.spot.form.v2` while preserving decryption compatibility with `v1`.

### 4.1 Enhancements Over `v1`
| Dimension | `sorane.spot.form.v1` | `sorane.spot.form.v2` |
| :--- | :--- | :--- |
| Communication | One-way (ephemeral key per submission) | **Optional two-way** (respondent attaches Pairwise DID / Manifest for `invite-upgrade` and VC delivery) |
| Fields | Strings only, max 8 fields | **Typed fields** (`select`/`multiselect`/`boolean`/`number`/`date`/`text`), up to 24 fields with hybrid `sorane-spot-ref:` digest-pinned reference QR for oversized forms |
| Sensitive Fields | Single recipient key for all fields | **Column-level split encryption** (general intake key vs. `role_restricted` keys; X-Wing PQC KEM supported in `COSE_Encrypt0`) |
| Identity Verification | Manual entry (`self_asserted`) | **Optional OID4VP autofill** (mdoc/mDL selective disclosure → `vc_attested`) |
| Households / Proxy | None | **`household_id` / `proxy_by`** (family registration, staff proxy intake) |
| Organizer UX | Respondent page only | **Organizer "Roster" tab** in Web PWA (form builder, invitation QR, continuous camera QR scan, duplicate warnings, DV safety consent, supply rounds, HQ reports, masked CSV) |

### 4.2 Intake → Roster → VC Issuance Sequence

```mermaid
sequenceDiagram
    autonumber
    participant Staff as Organizer / Staff (Web PWA / Device)
    participant Relay as Send Relay (Online only)
    participant User as Evacuee / Attendee (Browser / Wallet)

    Staff->>Staff: 1. Generate Roster & Spot v2 Invitation QR from template (Anchor-signed)
    Note over Staff,User: Display Invitation QR on noticeboard or reception desk
    User->>User: 2. Scan QR → Verify signature → Fill form (optional OID4VP mdoc autofill)
    User->>User: 3. Split-encrypt general & restricted columns + optionally attach reply DID
    alt Online
        User->>Relay: 4a. Submit COSE envelope via /submit
        Relay-->>Staff: 4a'. Fetch inbox & decrypt locally
    else Offline (Disaster / No Signal)
        User->>Staff: 4b. Show encrypted response QR (SPOT1:) → Continuous staff camera scan
    end
    Staff->>Staff: 5. Duplicate check (dedup_digests) & provisional/approved entry (RosterEvent)
    opt VC Issuance Enabled
        Staff->>User: 6. Issue evacuee/attendee mdoc or SD-JWT VC via OID4VCI Offer (Send envelope or in-person QR)
    end
```

### 4.3 Preset Templates
- **Evacuee Roster (`evacuee`)**: Name, kana, DOB, household size, contact (general) + medical conditions/medications, allergies, care/maternity/infant needs (`restricted: ["medical_officer"]`). Statuses: `pending → admitted → temporarily_away → checked_out → removed`.
- **Event Attendee Roster (`attendee`)**: Name, affiliation, email/Send DID, ticket tier (general) + accommodations/emergency contact (`restricted: ["organizer_admin"]`). Statuses: `pending → registered → checked_in → checked_out → cancelled`.
- **Employee Roster (`employee`)**: Employee ID, name, department, title, start date, work DID (general) + Individual Number, emergency contact, health info (`restricted: ["pii_officer"]`). Statuses: `onboarding → active → leave → retired`.

---

## 5. Roster-Linked VC Issuance, Revocation, and Verification (ISO mdoc & SD-JWT VC)

### 5.1 Format-Agnostic `CredentialTemplate`
```text
CredentialTemplate {
  template_id: string
  formats: ("mso_mdoc" | "dc+sd-jwt")[]
  mdoc?: {
    doctype: string                        // e.g. "dev.sorane.evacuee.1", "dev.sorane.employee.1"
    namespace: string                      // e.g. "dev.sorane.evacuee.1"
    validity_days: number
    claim_map: Record<string, string>      // elementIdentifier -> roster field id
  }
  sd_jwt?: {
    vct: string
    claim_map: Record<string, string>
  }
  status_list_url?: string                 // Token Status List / Identifier List URI
  auto_revoke_on_statuses: string[]        // e.g. ["checked_out", "removed", "retired"]
}
```

### 5.2 Signing Keys (IACA / DS) and Delivery Paths
1. **Signing Keys (IACA → Document Signer)**:
   - [`protocol/mdoc-issuer.ts`](../../protocol/mdoc-issuer.ts) generates ISO 18013-5 MSO + X.509 DS certificate chains compatible with [`protocol/oid4vp-mdoc.ts`](../../protocol/oid4vp-mdoc.ts), and [`protocol/sdjwt-issuer.ts`](../../protocol/sdjwt-issuer.ts) provides the SD-JWT VC issuance adapter.
   - Local organizer keys work out of the box for small/field deployments, while a pluggable Signer interface allows delegation to an external Issuer service / KMS (HSM) in production.
2. **Delivery Paths**:
   - **Path 1 (Online Standard / External Wallet Interop)**: Emit an **OID4VCI 1.0 Pre-Authorized Code Credential Offer** directly over the member's Pairwise E2EE channel or as an on-screen QR, receivable by [`deploy/oid4vci-wallet`](../../deploy/oid4vci-wallet/README.md) or any HAIP 1.0 wallet with holder key binding.
   - **Path 2 (Offline Field Fallback)**: In disconnected shelters, the organizer device locally signs an mdoc bound to the respondent's presented public-key QR and hands it over via QR/file, synchronizing the Status List once connectivity returns.
3. **Auto-Revocation & Check-In Closed Loop**:
   - Transitioning a roster entry into any status listed in `auto_revoke_on_statuses` automatically marks its `status_list_index` revoked and re-signs the Status List (enforced directly by [`deploy/oid4vp-verifier/server.mjs`](../../deploy/oid4vp-verifier/server.mjs)).
   - Presenting the issued VC via OID4VP on-site records `entry.checkin` (admission, supply distribution, safety check), preventing duplicate distribution and surfacing unchecked members.

---

## 6. AI Agent Assistance (MCP + Profile E Delegation)

### 6.1 Profile E Roster Scopes and Safety Boundaries
| Scope | Permitted Operations | PII / Sensitive Column Access | HITL Approval |
| :--- | :--- | :--- | :---: |
| `roster:read_summary` | Roster schema, headcounts, attribute aggregates, check-in rates | **None (statistics only)** | Not required |
| `roster:read_general` | Read/search general columns, duplicate candidates, validation triage | General columns only (`restricted` remains opaque ciphertext) | Not required |
| `roster:draft` | **Draft** form designs, reconciliation merges, VC batch issuance, broadcast copy | General columns only | Not required |
| `roster:commit` | Publish forms, commit roster changes, status updates, **VC signing/revocation** | Target action only | **Mandatory (Passkey HITL)** |

- **Indirect Prompt Injection Defense**: Free-text respondent values from QR forms are explicitly marked as `untrusted_external_input`. Drafts produced under `roster:draft` require human review and a signed `ApprovalAttestation` before `roster:commit` can execute.
- **Zero LLM Exposure of Sensitive Columns**: `restricted` columns (medical conditions, My Number, etc.) are never decrypted inside the MCP server; AI agents only see non-sensitive counts/flags.

### 6.2 Implemented MCP Tools ([`mcp/roster-tools.ts`](../../mcp/roster-tools.ts))
1. `roster_draft_form`: Drafts `Roster` / `SpotForm v2` / `CredentialTemplate` JSON from natural-language requirements.
2. `roster_summarize`: Generates headcount, household, special-needs flag count, check-in progress, and shift handoff reports (runs with `roster:read_summary` only).
3. `roster_triage_entries`: Identifies missing fields, spelling/variant discrepancies, and duplicate candidates (combining blind HMAC `dedup_digests` with `crates/send-identity-match` for GJS character variants, Japanese era/Gregorian dates, kana normalization, and address variations).
4. `roster_reconcile_subject`: Reconciles OID4VP-presented attributes against the roster via `send-identity-match` (`send-client match-identity` bridge), returning PII-free `exact` / `hitl_review_required` verdicts so variant/former-name matches always route to human review.
5. `roster_draft_vc_batch`: Collects approved, unissued entries and prepares an mdoc / SD-JWT VC issuance batch draft (`draft_id`).
6. `roster_commit_draft`: Executes only Passkey-HITL-approved `draft_id` items (form publish, roster updates, VC issuance/revocation).

> Note: `roster_draft_broadcast` was considered in early design notes and is not exposed as an MCP tool; broadcast messaging is implemented in the Web PWA Roster UI ([`site/app/roster-ui.js`](../../site/app/roster-ui.js)).

---

## 7. Formally Verified Invariants (Lean 4)

[`docs/formal/delivery/DeliverySpec/Roster.lean`](../formal/delivery/DeliverySpec/Roster.lean) machine-checks 16 zero-`sorry` / zero-`axiom` theorems ([Lean 4 index](../formal/delivery/README.md)):

1. **Column-Level Non-Interference & Masked CSV Safety**: `restricted_field_excludes_unauthorized_roles`, `restricted_field_empty_roles_fail_closed`, `masked_csv_excludes_restricted_without_decrypt`
2. **CRDT Convergence & Removal Dominance**: `removed_entry_never_revives`, `rosterLifecycleJoin_idempotent`, `rosterLifecycleJoin_comm`, `rosterLifecycleJoin_assoc`, `rosterLifecycleJoin_removal_wins_left`, `rosterLifecycleJoin_removal_wins_right`
3. **VC Issuance & Auto-Revocation Consistency**: `removed_entry_cannot_issue_credential`, `auto_revoke_status_blocks_issuance`, `auto_revoke_status_marks_status_list_revoked`
4. **Hybrid Reference QR Digest Binding**: `hybrid_ref_qr_rejects_digest_mismatch`
5. **AI Delegation Boundary & Mandatory HITL Commit**: `roster_commit_requires_hitl_approval`, `roster_commit_requires_commit_scope`, `summary_only_agent_cannot_read_general_or_commit`

---

## 8. Implementation Status, Extensions, and Decided Architecture

### Implementation Status (M1–M4 Complete + Field Operations & Procedure Templates)
- **M1 (Complete — PR #84, #102)**: [`protocol/roster.ts`](../../protocol/roster.ts) (model, CRDT, column-split encryption, deduplication), [`protocol/spot-intake.ts`](../../protocol/spot-intake.ts) v2, and **X-Wing PQC KEM** support in Spot `COSE_Encrypt0` envelopes ([`protocol/cose-envelope.ts`](../../protocol/cose-envelope.ts)).
- **M2 (Complete — PR #84, #93)**: [`site/spot/`](../../site/spot/index.html) v2 and organizer "Roster" tab in [`site/app/roster-ui.js`](../../site/app/roster-ui.js), including **field-ready evacuee shelter operations** (camera QR scanning, proxy intake, DV safety restriction consent, supply rounds, and HQ summary reports).
- **M3 (Complete — PR #84, #99)**: [`protocol/mdoc-issuer.ts`](../../protocol/mdoc-issuer.ts) (ISO 18013-5 mdoc issuance & Status List auto-revocation) and [`protocol/sdjwt-issuer.ts`](../../protocol/sdjwt-issuer.ts) (SD-JWT VC issuance adapter), wired with auto-revocation, broadcast, and S3 snapshot sync in the PWA Roster UI.
- **M4 (Complete — PR #84, #87)**: 6 `roster_*` MCP tools in [`mcp/roster-tools.ts`](../../mcp/roster-tools.ts) bridged to [`crates/send-identity-match`](../../crates/send-identity-match/README.md) via [`mcp/identity-match-bridge.ts`](../../mcp/identity-match-bridge.ts).
- **Declarative Procedure Template Model & Compiler (Complete — PR #106)**: [`protocol/procedure-template.ts`](../../protocol/procedure-template.ts) parses and compiles a single Markdown + YAML Frontmatter file (reference template: [`docs/templates/risai-shomei.procedure.md`](../templates/risai-shomei.procedure.md)) into: (1) an AI guide document, (2) an OID4VP DCQL specification with statutory basis, (3) a `RosterCore` definition (intake + review fields + dual mdoc/SD-JWT `CredentialTemplate`), (4) an applicant-only `SpotFormV2` (automatically excluding internal review fields), and (5) machine-generated ISO mdoc / SD-JWT VC type metadata and JSON Schema.

### Decided Architectural Choices
1. **Sync Storage → Option E (Hybrid)**: Local-First (IndexedDB / SQLite) as Single Source of Truth; Option B (relay COSE envelopes) for zero-config startup and real-time sync; Option C (Custom S3 snapshots) for large-scale, long-term, and data-sovereign deployments.
2. **Oversized QR Forms → Hybrid Self-Contained / Reference QR**: Small forms fitting in a single QR (2,953 bytes) use self-contained `sorane-spot:`; larger forms use signed, SHA-256-digest-pinned `sorane-spot-ref:` references.
3. **VC Signing Keys → Local-First + Pluggable Signer Interface**: Local organizer keys (WebCrypto / CLI) work immediately, while external KMS / Issuer services plug in cleanly behind the Signer abstraction.
